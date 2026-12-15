package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/packetloom/packetloom/internal/bodytext"
	"github.com/packetloom/packetloom/internal/model"
)

// Full-text search (FTS5 contentless). The indexer runs in
// background outside the proxy hot path: it reads terminal captures by
// commit_seq, decodes textual bodies (≤ maxBytes per side) OUTSIDE the
// transaction, and writes small batches in the single writer.

const (
	ftsBatch        = 200
	ftsIdleInterval = 2 * time.Second
	// ftsDebounce groups captures before indexing: under load, one large batch
	// every ~750 ms competes much less for the writer than one per capture.
	ftsDebounce      = 750 * time.Millisecond
	ftsDefaultMax    = int64(16 << 10)
	ftsBytesCacheTTL = 30 * time.Second
)

// IndexerOptions configures the FTS indexer.
type IndexerOptions struct {
	// MaxBytesPerSide bounds the decoded text indexed per side.
	MaxBytesPerSide int64
	Logger          *slog.Logger
}

type ftsState struct {
	wake       chan struct{}
	bytesAt    atomic.Int64
	bytesValue atomic.Int64
}

func (s *Store) fts() *ftsState {
	s.ftsOnce.Do(func() { s.ftsSt = &ftsState{wake: make(chan struct{}, 1)} })
	return s.ftsSt
}

// signalIndexer wakes the indexer without blocking (called after Finalize).
func (s *Store) signalIndexer() {
	select {
	case s.fts().wake <- struct{}{}:
	default:
	}
}

// RunIndexer indexes until ctx is canceled. Transient errors are logged
// and retried on the next cycle; it never degrades the capture.
func (s *Store) RunIndexer(ctx context.Context, opts IndexerOptions) {
	if opts.MaxBytesPerSide <= 0 {
		opts.MaxBytesPerSide = ftsDefaultMax
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	st := s.fts()
	var lastErr time.Time
	for {
		n, err := s.indexBatch(ctx, opts.MaxBytesPerSide)
		if err != nil && ctx.Err() == nil && time.Since(lastErr) > 10*time.Second {
			logger.Warn("search indexer batch failed", "error", err)
			lastErr = time.Now()
		}
		if n >= ftsBatch && err == nil {
			// Backlog: continue immediately, with a minimal pause to yield to the writer.
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-st.wake:
			select {
			case <-ctx.Done():
				return
			case <-time.After(ftsDebounce):
			}
		case <-time.After(ftsIdleInterval):
		}
	}
}

type ftsDoc struct {
	captureID   string
	projectID   string
	commitSeq   int64
	url         string
	reqHeaders  string
	reqBody     string
	respHeaders string
	respBody    string
}

func (s *Store) indexBatch(ctx context.Context, maxBytes int64) (int, error) {
	if err := s.ensureOpen(); err != nil {
		return 0, err
	}
	var cursor int64
	if err := s.rdb.QueryRowContext(ctx,
		"SELECT int_value FROM store_meta WHERE name = 'fts_cursor'").Scan(&cursor); err != nil {
		return 0, fmt.Errorf("read fts cursor: %w", err)
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT id, project_id, commit_seq, request_url,
		request_body, response_body
		FROM captures WHERE commit_seq > ? AND state != 'capturing'
		ORDER BY commit_seq LIMIT ?`, cursor, ftsBatch)
	if err != nil {
		return 0, fmt.Errorf("read captures to index: %w", err)
	}
	type pending struct {
		doc       ftsDoc
		req, resp sql.NullString
	}
	var batch []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.doc.captureID, &p.doc.projectID, &p.doc.commitSeq, &p.doc.url, &p.req, &p.resp); err != nil {
			rows.Close()
			return 0, fmt.Errorf("read captures to index: %w", err)
		}
		batch = append(batch, p)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(batch) == 0 {
		return 0, nil
	}

	// Reading and decoding outside the write transaction.
	docs := make([]ftsDoc, 0, len(batch))
	for _, p := range batch {
		doc := p.doc
		headers, err := loadHeaders(ctx, s.rdb, doc.captureID)
		if err == nil {
			doc.reqHeaders = headerText(headers[model.BodySideRequest], maxBytes)
			doc.respHeaders = headerText(headers[model.BodySideResponse], maxBytes)
		}
		doc.reqBody = s.searchableBody(doc.projectID, p.req, maxBytes)
		doc.respBody = s.searchableBody(doc.projectID, p.resp, maxBytes)
		docs = append(docs, doc)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin fts batch: %w", err)
	}
	defer tx.Rollback()
	maxSeq := cursor
	for _, doc := range docs {
		if doc.commitSeq > maxSeq {
			maxSeq = doc.commitSeq
		}
		res, err := tx.ExecContext(ctx,
			"INSERT INTO capture_fts_map(capture_id, project_id) VALUES (?, ?) ON CONFLICT(capture_id) DO NOTHING",
			doc.captureID, doc.projectID)
		if err != nil {
			// The capture may have been deleted by retention between reading and here
			// (FK violation): skip it. Any other error aborts the
			// batch without advancing the cursor, so as not to lose the capture from the index.
			var exists int
			if qerr := tx.QueryRowContext(ctx, "SELECT 1 FROM captures WHERE id = ?", doc.captureID).Scan(&exists); errors.Is(qerr, sql.ErrNoRows) {
				continue
			}
			return 0, fmt.Errorf("index capture %s: %w", doc.captureID, err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue // already indexed
		}
		rowid, err := res.LastInsertId()
		if err != nil {
			return 0, fmt.Errorf("fts rowid: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO capture_fts(rowid, url, req_headers, req_body, resp_headers, resp_body)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			rowid, doc.url, doc.reqHeaders, doc.reqBody, doc.respHeaders, doc.respBody); err != nil {
			return 0, fmt.Errorf("insert fts: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"UPDATE store_meta SET int_value = ? WHERE name = 'fts_cursor'", maxSeq); err != nil {
		return 0, fmt.Errorf("advance fts cursor: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit fts batch: %w", err)
	}
	return len(batch), nil
}

const defaultFTSHeaderBytes = int64(64 << 10)

func headerText(headers []model.Header, maxBytes int64) string {
	if maxBytes <= 0 {
		maxBytes = defaultFTSHeaderBytes
	}
	var b strings.Builder
	for _, h := range headers {
		if int64(b.Len()) >= maxBytes {
			break
		}
		line := h.Name + ": " + h.Value + "\n"
		remaining := maxBytes - int64(b.Len())
		if int64(len(line)) > remaining {
			b.WriteString(line[:remaining])
			break
		}
		b.WriteString(line)
	}
	return strings.ToValidUTF8(b.String(), "")
}

// searchableBody returns the indexable text of a body or "" if not applicable.
func (s *Store) searchableBody(projectID string, raw sql.NullString, maxBytes int64) string {
	ref, err := decodeBodyRef(raw)
	if err != nil || ref == nil || ref.StoredBytes == 0 {
		return ""
	}
	if !bodytext.Searchable(ref.ContentType) {
		return ""
	}
	text, ok := s.decodedBody(projectID, *ref, maxBytes)
	if !ok || bodytext.Minified(text) {
		return ""
	}
	return string(text)
}

// decodedBody opens a blob and decodes it to bounded text.
func (s *Store) decodedBody(projectID string, ref model.BodyRef, maxBytes int64) ([]byte, bool) {
	rc, err := s.openBlob(projectID, ref)
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	text, ok := bodytext.Decode(rc, ref.ContentEncoding, maxBytes)
	if !ok || !bodytext.IsText(text) {
		return nil, false
	}
	return text, true
}

var ftsColumns = map[string]bool{"url": true, "req_headers": true, "req_body": true, "resp_headers": true, "resp_body": true}

// Search queries the FTS index. Results from most recently indexed to oldest.
// Also returns the cursor for the next page (0 = none left).
func (s *Store) Search(ctx context.Context, projectID string, q model.SearchQuery) ([]model.SearchHit, int64, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, 0, err
	}
	if err := validateProjectID(projectID); err != nil {
		return nil, 0, err
	}
	text := strings.TrimSpace(q.Q)
	if text == "" || len(text) > 512 {
		return nil, 0, fmt.Errorf("%w: q must be between 1 and 512 characters", model.ErrInvalidArgument)
	}
	expr := text
	if !q.Raw {
		expr = `"` + strings.ReplaceAll(text, `"`, `""`) + `"`
	} else if err := validRawFTS(text); err != nil {
		return nil, 0, err
	}
	if len(q.Fields) > 0 {
		for _, f := range q.Fields {
			if !ftsColumns[f] {
				return nil, 0, fmt.Errorf("%w: invalid field %q", model.ErrInvalidArgument, f)
			}
		}
		expr = "{" + strings.Join(q.Fields, " ") + "} : (" + expr + ")"
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	// #nosec G202 -- constant column list, user values are parameterized
	query := `SELECT m.rowid, ` + prefixedLatestColumns("c") + `
		FROM capture_fts f
		JOIN capture_fts_map m ON m.rowid = f.rowid
		JOIN captures c ON c.id = m.capture_id
		WHERE capture_fts MATCH ? AND m.project_id = ?`
	args := []any{expr, projectID}
	if q.Session != "" {
		query += " AND c.session = ?"
		args = append(args, q.Session)
	}
	if q.Host != "" {
		query += " AND c.host = ?"
		args = append(args, strings.ToLower(q.Host))
	}
	if q.Before > 0 {
		query += " AND m.rowid < ?"
		args = append(args, q.Before)
	}
	query += " ORDER BY m.rowid DESC LIMIT ?"
	args = append(args, limit+1)
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		if strings.Contains(err.Error(), "fts5") || strings.Contains(err.Error(), "syntax") {
			return nil, 0, fmt.Errorf("%w: invalid search syntax (use raw=false for a literal phrase)", model.ErrInvalidArgument)
		}
		return nil, 0, fmt.Errorf("store: search: %w", err)
	}
	defer rows.Close()
	var hits []model.SearchHit
	for rows.Next() {
		var rowid int64
		r, err := scanLatestCaptureWithPrefix(rows, &rowid)
		if err != nil {
			return nil, 0, fmt.Errorf("store: search: %w", err)
		}
		c, err := captureFromRow(r, nil, nil)
		if err != nil {
			return nil, 0, err
		}
		hits = append(hits, model.SearchHit{Capture: c, Rowid: rowid})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: search: %w", err)
	}
	var next int64
	if len(hits) > limit {
		hits = hits[:limit]
		next = hits[len(hits)-1].Rowid
	}
	// Headers for each hit (the page is small).
	for i := range hits {
		headers, err := loadHeaders(ctx, s.rdb, hits[i].Capture.ID)
		if err != nil {
			return nil, 0, err
		}
		hits[i].Capture.Request.Headers = headers[model.BodySideRequest]
		if hits[i].Capture.Response != nil {
			hits[i].Capture.Response.Headers = headers[model.BodySideResponse]
		}
	}
	return hits, next, nil
}

// SearchSnippet returns a snippet of the capture text around the
// searched term (url, headers, or bodies, in that order of preference).
func (s *Store) SearchSnippet(ctx context.Context, c model.Capture, needle string, maxBytes int64) (field, snippet string) {
	if maxBytes <= 0 {
		maxBytes = ftsDefaultMax
	}
	needle = strings.Trim(strings.TrimSpace(needle), `"*`)
	if sn := bodytext.Snippet(c.Request.URL, needle, 200); sn != "" {
		return "url", sn
	}
	if c.Response != nil && c.Response.Body != nil {
		if text, ok := s.decodedBody(c.ProjectID, *c.Response.Body, maxBytes); ok {
			if sn := bodytext.Snippet(string(text), needle, 200); sn != "" {
				return "resp_body", sn
			}
		}
	}
	if c.Request.Body != nil {
		if text, ok := s.decodedBody(c.ProjectID, *c.Request.Body, maxBytes); ok {
			if sn := bodytext.Snippet(string(text), needle, 200); sn != "" {
				return "req_body", sn
			}
		}
	}
	if sn := bodytext.Snippet(headerText(c.Request.Headers, defaultFTSHeaderBytes), needle, 200); sn != "" {
		return "req_headers", sn
	}
	if c.Response != nil {
		if sn := bodytext.Snippet(headerText(c.Response.Headers, defaultFTSHeaderBytes), needle, 200); sn != "" {
			return "resp_headers", sn
		}
	}
	return "", ""
}

// ftsBytes measures index space with dbstat (cached 30 s).
func (s *Store) ftsBytes(ctx context.Context) int64 {
	st := s.fts()
	now := time.Now().UnixNano()
	if at := st.bytesAt.Load(); at != 0 && now-at < int64(ftsBytesCacheTTL) {
		return st.bytesValue.Load()
	}
	var total sql.NullInt64
	err := s.rdb.QueryRowContext(ctx, `SELECT SUM(pgsize) FROM dbstat
		WHERE name IN ('capture_fts_data', 'capture_fts_idx', 'capture_fts_docsize',
		               'capture_fts_config', 'capture_fts_map')`).Scan(&total)
	if err != nil {
		return st.bytesValue.Load()
	}
	st.bytesValue.Store(total.Int64)
	st.bytesAt.Store(now)
	return total.Int64
}

// indexerLag is the number of terminal captures pending indexing.
func (s *Store) indexerLag(ctx context.Context) int64 {
	var n int64
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM captures
		WHERE state != 'capturing'
		  AND commit_seq > (SELECT int_value FROM store_meta WHERE name = 'fts_cursor')`).Scan(&n)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return -1
	}
	return n
}

func prefixedLatestColumns(prefix string) string {
	parts := strings.Split(captureLatestColumns, ",")
	for i, p := range parts {
		parts[i] = prefix + "." + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}

func scanLatestCaptureWithPrefix(rows *sql.Rows, rowid *int64) (captureRow, error) {
	var r captureRow
	err := rows.Scan(rowid, &r.Seq, &r.ID, &r.ProjectID, &r.AgentID,
		&r.IdentityValue, &r.IdentitySource, &r.StartedAt, &r.CompletedAt, &r.State,
		&r.Protocol, &r.Destination, &r.SourceName, &r.SourceVersion,
		&r.RequestMethod, &r.RequestURL, &r.RequestProtocol, &r.RequestHeadersComplete, &r.RequestBody,
		&r.ResponseStatus, &r.ResponseProtocol, &r.ResponseHeadersComplete, &r.ResponseBody, &r.HasResponse,
		&r.Host, &r.ErrorKind, &r.ErrorMessage, &r.CommitSeq, &r.Session, &r.ReplayOf,
		&r.ActionOperationID, &r.ActionKind, &r.ActionVariantIndex)
	return r, err
}

// validRawFTS bounds raw FTS5 syntax: balanced parentheses and no
// custom column filters ({...} or col:), so the expression cannot
// escape the field filter built by Search.
func validRawFTS(expr string) error {
	depth := 0
	inQuote := false
	for _, r := range expr {
		switch {
		case r == '"':
			inQuote = !inQuote
		case inQuote:
		case r == '(':
			depth++
		case r == ')':
			depth--
			if depth < 0 {
				return fmt.Errorf("%w: unbalanced parentheses in raw search", model.ErrInvalidArgument)
			}
		case r == '{' || r == '}' || r == ':':
			return fmt.Errorf("%w: column filters are not allowed in raw search; use fields", model.ErrInvalidArgument)
		}
	}
	if depth != 0 || inQuote {
		return fmt.Errorf("%w: unbalanced parentheses or quotes in raw search", model.ErrInvalidArgument)
	}
	return nil
}
