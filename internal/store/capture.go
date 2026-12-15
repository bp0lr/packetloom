package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

const captureLatestColumns = `seq, id, project_id, agent_id, identity_value, identity_source,
	started_at, completed_at, state, protocol, destination, source_name, source_version,
	request_method, request_url, request_protocol, request_headers_complete, request_body,
	response_status, response_protocol, response_headers_complete, response_body,
	has_response, host, error_kind, error_message, commit_seq, session, replay_of,
	action_operation_id, action_kind, action_variant_index`

const captureVersionColumns = `capture_id, version_seq, seq, project_id, agent_id, identity_value,
	identity_source, started_at, completed_at, state, protocol, destination, source_name,
	source_version, request_method, request_url, request_protocol, request_headers_complete,
	request_headers, request_body, response_status, response_protocol,
	response_headers_complete, response_headers, response_body,
	has_response, host, error_kind, error_message, session, replay_of,
	action_operation_id, action_kind, action_variant_index`

func validateProjectID(projectID string) error {
	if strings.TrimSpace(projectID) == "" || len(projectID) > 128 || strings.ContainsRune(projectID, 0) {
		return fmt.Errorf("%w: invalid project_id", model.ErrInvalidArgument)
	}
	return nil
}

func validateCaptureID(captureID string) error {
	if strings.TrimSpace(captureID) == "" || len(captureID) > 128 || strings.ContainsRune(captureID, 0) {
		return fmt.Errorf("%w: invalid capture_id", model.ErrInvalidArgument)
	}
	return nil
}

func validProtocol(p model.Protocol) bool {
	switch p {
	case model.ProtocolHTTP, model.ProtocolHTTPS, model.ProtocolWS, model.ProtocolWSS:
		return true
	}
	return false
}

func validTerminalState(s model.CaptureState) bool {
	switch s {
	case model.CaptureStateComplete, model.CaptureStateInterrupted, model.CaptureStateError:
		return true
	}
	return false
}

func nowUTC() time.Time { return time.Now().UTC() }

// BeginCapture admits and persists the initial capturing state, versioned at
// the commit watermark. It verifies quota/disk before writing.
func (s *Store) BeginCapture(ctx context.Context, capture model.Capture) (model.Capture, error) {
	if err := s.ensureOpen(); err != nil {
		return model.Capture{}, err
	}
	if err := validateProjectID(capture.ProjectID); err != nil {
		return model.Capture{}, err
	}
	if strings.TrimSpace(capture.AgentID) == "" || len(capture.AgentID) > 128 {
		return model.Capture{}, fmt.Errorf("%w: invalid agent_id", model.ErrInvalidArgument)
	}
	if !validProtocol(capture.Protocol) {
		return model.Capture{}, fmt.Errorf("%w: invalid protocol", model.ErrInvalidArgument)
	}
	if err := s.checkAdmission(ctx); err != nil {
		return model.Capture{}, err
	}

	id, err := newOpaqueID("cap_")
	if err != nil {
		return model.Capture{}, err
	}
	started := capture.StartedAt.UTC()
	if capture.StartedAt.IsZero() {
		started = nowUTC()
	}
	capture.ID = id
	capture.Sequence = 0
	capture.State = model.CaptureStateCapturing
	capture.CompletedAt = nil
	capture.StartedAt = started

	err = s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := ensureProjectTx(ctx, tx, capture.ProjectID); err != nil {
			return err
		}
		reqBody, err := s.normalizeBodyRef(ctx, tx, capture.ProjectID, capture.Request.Body)
		if err != nil {
			return err
		}
		var respBody *model.BodyRef
		if capture.Response != nil {
			respBody, err = s.normalizeBodyRef(ctx, tx, capture.ProjectID, capture.Response.Body)
			if err != nil {
				return err
			}
		}
		capture.Request.Body = reqBody
		if capture.Response != nil {
			capture.Response.Body = respBody
		}

		res, err := tx.ExecContext(ctx, `INSERT INTO captures(
			id, project_id, agent_id, identity_value, identity_source, started_at, completed_at,
			state, protocol, destination, source_name, source_version,
			request_method, request_url, request_protocol, request_headers_complete, request_body,
			response_status, response_protocol, response_headers_complete, response_body, has_response, host,
			error_kind, error_message, commit_seq, created_at, session, replay_of,
			action_operation_id, action_kind, action_variant_index)
			VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)`,
			capture.ID, capture.ProjectID, capture.AgentID,
			identityValue(capture.Identity), identitySource(capture.Identity),
			capture.StartedAt.UnixNano(), string(capture.State), string(capture.Protocol),
			capture.Destination, capture.Source.Name, capture.Source.Version,
			capture.Request.Method, capture.Request.URL, capture.Request.Protocol,
			boolInt(capture.Request.HeadersComplete), encodeBodyRef(capture.Request.Body),
			responseStatus(capture.Response), responseProtocol(capture.Response),
			boolInt(capture.Response != nil && capture.Response.HeadersComplete), encodeBodyRef(responseBody(capture.Response)), boolInt(capture.Response != nil),
			hostFromURL(capture.Request.URL),
			errorKind(capture.Error), errorMessage(capture.Error),
			nowUTC().UnixNano(), capture.Session, capture.ReplayOf,
			capture.ActionOperationID, capture.ActionKind, capture.ActionVariantIndex)
		if err != nil {
			return fmt.Errorf("store: insert capture: %w", err)
		}
		seq, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("store: capture sequence: %w", err)
		}
		capture.Sequence = seq
		if err := insertHeadersTx(ctx, tx, capture.ID, model.BodySideRequest, capture.Request.Headers); err != nil {
			return err
		}
		if err := insertHeadersTx(ctx, tx, capture.ID, model.BodySideResponse, responseHeaders(capture.Response)); err != nil {
			return err
		}
		// The current version lives in captures (commit_seq); capture_versions
		// only stores superseded states (see persistCaptureTx).
		version, err := nextCommitSeqTx(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE captures SET commit_seq = ? WHERE id = ?", version, capture.ID); err != nil {
			return fmt.Errorf("store: set capture watermark: %w", err)
		}
		if err := adjustBodyRefTx(ctx, tx, capture.ProjectID, capture.Request.Body, +1); err != nil {
			return err
		}
		if err := adjustBodyRefTx(ctx, tx, capture.ProjectID, respBody, +1); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return model.Capture{}, err
	}
	return capture, nil
}

// UpdateCapture persists metadata and non-terminal state. Each side's BodyRef
// is immutable once confirmed: a snapshot/context never reads bytes
// different from those it saw.
func (s *Store) UpdateCapture(ctx context.Context, capture model.Capture) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if err := validateProjectID(capture.ProjectID); err != nil {
		return err
	}
	if err := validateCaptureID(capture.ID); err != nil {
		return err
	}
	if capture.State != "" && capture.State != model.CaptureStateCapturing {
		return fmt.Errorf("%w: UpdateCapture does not persist terminal states; use FinalizeCapture", model.ErrInvalidArgument)
	}
	return s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		existing, err := loadCaptureTx(ctx, tx, capture.ProjectID, capture.ID)
		if err != nil {
			return err
		}
		if existing.State != model.CaptureStateCapturing {
			return fmt.Errorf("%w: terminal capture is immutable", model.ErrInvalidArgument)
		}
		merged, err := s.mergeCapture(ctx, tx, existing, capture, false)
		if err != nil {
			return err
		}
		if _, err := s.persistCaptureTx(ctx, tx, existing, merged, model.CaptureStateCapturing, nil); err != nil {
			return err
		}
		return nil
	})
}

// FinalizeCapture persists the terminal state. It is idempotent for the same
// final state.
func (s *Store) FinalizeCapture(ctx context.Context, capture model.Capture) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if err := validateProjectID(capture.ProjectID); err != nil {
		return err
	}
	if err := validateCaptureID(capture.ID); err != nil {
		return err
	}
	if !validTerminalState(capture.State) {
		return fmt.Errorf("%w: FinalizeCapture requires a terminal state", model.ErrInvalidArgument)
	}
	err := s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		existing, err := loadCaptureTx(ctx, tx, capture.ProjectID, capture.ID)
		if err != nil {
			return err
		}
		if validTerminalState(existing.State) {
			if existing.State == capture.State {
				return nil
			}
			return fmt.Errorf("%w: capture already finalized with another state", model.ErrInvalidArgument)
		}
		merged, err := s.mergeCapture(ctx, tx, existing, capture, true)
		if err != nil {
			return err
		}
		completed := nowUTC()
		if capture.CompletedAt != nil {
			completed = capture.CompletedAt.UTC()
		}
		merged.CompletedAt = &completed
		if _, err := s.persistCaptureTx(ctx, tx, existing, merged, capture.State, &completed); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.signalIndexer()
	return nil
}

// persistCaptureTx rewrites the current row (captures, with a new commit_seq),
// the headers that changed, and archives the superseded state in
// capture_versions with its previous commit_seq.
func (s *Store) persistCaptureTx(ctx context.Context, tx *sql.Tx, existing, merged model.Capture, state model.CaptureState, completed *time.Time) (int64, error) {
	var existingCommitSeq int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(commit_seq, 0) FROM captures WHERE id = ?", existing.ID).Scan(&existingCommitSeq); err != nil {
		return 0, fmt.Errorf("store: read current version: %w", err)
	}
	version, err := nextCommitSeqTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE captures SET
		agent_id = ?, identity_value = ?, identity_source = ?, started_at = ?, completed_at = ?,
		state = ?, protocol = ?, destination = ?, source_name = ?, source_version = ?,
		request_method = ?, request_url = ?, request_protocol = ?, request_headers_complete = ?, request_body = ?,
		response_status = ?, response_protocol = ?, response_headers_complete = ?, response_body = ?, has_response = ?,
		host = ?, error_kind = ?, error_message = ?, commit_seq = ?,
		action_operation_id = ?, action_kind = ?, action_variant_index = ?
		WHERE id = ? AND project_id = ?`,
		merged.AgentID, identityValue(merged.Identity), identitySource(merged.Identity),
		merged.StartedAt.UnixNano(), nullableTime(completed),
		string(state), string(merged.Protocol), merged.Destination, merged.Source.Name, merged.Source.Version,
		merged.Request.Method, merged.Request.URL, merged.Request.Protocol,
		boolInt(merged.Request.HeadersComplete), encodeBodyRef(merged.Request.Body),
		responseStatus(merged.Response), responseProtocol(merged.Response),
		boolInt(merged.Response != nil && merged.Response.HeadersComplete), encodeBodyRef(responseBody(merged.Response)),
		boolInt(merged.Response != nil), hostFromURL(merged.Request.URL),
		errorKind(merged.Error), errorMessage(merged.Error), version,
		merged.ActionOperationID, merged.ActionKind, merged.ActionVariantIndex,
		merged.ID, merged.ProjectID); err != nil {
		return 0, fmt.Errorf("store: update capture: %w", err)
	}
	// Only sides that changed are rewritten: in a normal HTTP flow the
	// request does not change between Begin and Finalize.
	if !headersEqual(existing.Request.Headers, merged.Request.Headers) {
		if _, err := tx.ExecContext(ctx, "DELETE FROM capture_headers WHERE capture_id = ? AND side = 'request'", merged.ID); err != nil {
			return 0, fmt.Errorf("store: replace headers: %w", err)
		}
		if err := insertHeadersTx(ctx, tx, merged.ID, model.BodySideRequest, merged.Request.Headers); err != nil {
			return 0, err
		}
	}
	if !headersEqual(responseHeaders(existing.Response), responseHeaders(merged.Response)) {
		if _, err := tx.ExecContext(ctx, "DELETE FROM capture_headers WHERE capture_id = ? AND side = 'response'", merged.ID); err != nil {
			return 0, fmt.Errorf("store: replace headers: %w", err)
		}
		if err := insertHeadersTx(ctx, tx, merged.ID, model.BodySideResponse, responseHeaders(merged.Response)); err != nil {
			return 0, err
		}
	}
	// Only the SUPERSEDED state is versioned, with its commit_seq: it is the only
	// thing branch B of listCapturesAt can read (version <= watermark of a
	// capture that changed later). The current version lives in captures.
	if err := insertCaptureVersionTx(ctx, tx, &existing, existingCommitSeq); err != nil {
		return 0, err
	}
	if !bodyRefEqual(existing.Request.Body, merged.Request.Body) {
		if err := adjustBodyRefTx(ctx, tx, merged.ProjectID, existing.Request.Body, -1); err != nil {
			return 0, err
		}
		if err := adjustBodyRefTx(ctx, tx, merged.ProjectID, merged.Request.Body, +1); err != nil {
			return 0, err
		}
	}
	if !bodyRefEqual(responseBody(existing.Response), responseBody(merged.Response)) {
		if err := adjustBodyRefTx(ctx, tx, merged.ProjectID, responseBody(existing.Response), -1); err != nil {
			return 0, err
		}
		if err := adjustBodyRefTx(ctx, tx, merged.ProjectID, responseBody(merged.Response), +1); err != nil {
			return 0, err
		}
	}
	if state == model.CaptureStateComplete && merged.ActionOperationID != "" {
		if err := s.linkActionCaptureTx(ctx, tx, merged); err != nil {
			return 0, err
		}
	}
	return version, nil
}

func insertCaptureVersionTx(ctx context.Context, tx *sql.Tx, c *model.Capture, version int64) error {
	reqHeaders, err := json.Marshal(c.Request.Headers)
	if err != nil {
		return fmt.Errorf("store: marshal headers: %w", err)
	}
	respHeaders, err := json.Marshal(responseHeaders(c.Response))
	if err != nil {
		return fmt.Errorf("store: marshal headers: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO capture_versions(
		capture_id, version_seq, seq, project_id, agent_id, identity_value, identity_source,
		started_at, completed_at, state, protocol, destination, source_name, source_version,
		request_method, request_url, request_protocol, request_headers_complete, request_headers, request_body,
		response_status, response_protocol, response_headers_complete, response_headers, response_body,
		has_response, host, error_kind, error_message, created_at, session, replay_of,
		action_operation_id, action_kind, action_variant_index)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, version, c.Sequence, c.ProjectID, c.AgentID,
		identityValue(c.Identity), identitySource(c.Identity),
		c.StartedAt.UnixNano(), nullableTime(c.CompletedAt), string(c.State), string(c.Protocol),
		c.Destination, c.Source.Name, c.Source.Version,
		c.Request.Method, c.Request.URL, c.Request.Protocol,
		boolInt(c.Request.HeadersComplete), string(reqHeaders), encodeBodyRef(c.Request.Body),
		responseStatus(c.Response), responseProtocol(c.Response),
		boolInt(c.Response != nil && c.Response.HeadersComplete), string(respHeaders), encodeBodyRef(responseBody(c.Response)),
		boolInt(c.Response != nil),
		hostFromURL(c.Request.URL), errorKind(c.Error), errorMessage(c.Error), nowUTC().UnixNano(),
		c.Session, c.ReplayOf,
		c.ActionOperationID, c.ActionKind, c.ActionVariantIndex)
	if err != nil {
		return fmt.Errorf("store: insert capture version: %w", err)
	}
	return nil
}

func (s *Store) mergeCapture(ctx context.Context, q queryer, existing, incoming model.Capture, final bool) (model.Capture, error) {
	out := existing
	out.ID = existing.ID
	out.Sequence = existing.Sequence
	out.ProjectID = existing.ProjectID
	if strings.TrimSpace(incoming.AgentID) != "" {
		out.AgentID = incoming.AgentID
	}
	if incoming.Identity != nil {
		out.Identity = incoming.Identity
	}
	if !incoming.StartedAt.IsZero() {
		out.StartedAt = incoming.StartedAt.UTC()
	}
	if incoming.Protocol != "" {
		if !validProtocol(incoming.Protocol) {
			return model.Capture{}, fmt.Errorf("%w: invalid protocol", model.ErrInvalidArgument)
		}
		out.Protocol = incoming.Protocol
	}
	if incoming.Destination != "" {
		out.Destination = incoming.Destination
	}
	if incoming.Source.Name != "" {
		out.Source.Name = incoming.Source.Name
	}
	if incoming.Source.Version != "" {
		out.Source.Version = incoming.Source.Version
	}
	if incoming.Request.Method != "" {
		out.Request.Method = incoming.Request.Method
	}
	if incoming.Request.URL != "" {
		out.Request.URL = incoming.Request.URL
	}
	if incoming.Request.Protocol != "" {
		out.Request.Protocol = incoming.Request.Protocol
	}
	out.Request.HeadersComplete = out.Request.HeadersComplete || incoming.Request.HeadersComplete
	if incoming.Request.Headers != nil {
		out.Request.Headers = incoming.Request.Headers
	}
	reqBody, err := s.mergeBodyRef(ctx, q, existing.ProjectID, existing.Request.Body, incoming.Request.Body)
	if err != nil {
		return model.Capture{}, err
	}
	out.Request.Body = reqBody

	if incoming.Response != nil {
		var mergedResponse model.Response
		if existing.Response != nil {
			mergedResponse = *existing.Response
		}
		if incoming.Response.Protocol != "" {
			mergedResponse.Protocol = incoming.Response.Protocol
		}
		if incoming.Response.Status != 0 {
			mergedResponse.Status = incoming.Response.Status
		}
		mergedResponse.HeadersComplete = mergedResponse.HeadersComplete || incoming.Response.HeadersComplete
		if incoming.Response.Headers != nil {
			mergedResponse.Headers = incoming.Response.Headers
		}
		respBody, err := s.mergeBodyRef(ctx, q, existing.ProjectID, responseBody(existing.Response), incoming.Response.Body)
		if err != nil {
			return model.Capture{}, err
		}
		mergedResponse.Body = respBody
		out.Response = &mergedResponse
	}
	if incoming.Error != nil {
		out.Error = incoming.Error
	}
	if incoming.ActionOperationID != "" {
		out.ActionOperationID = incoming.ActionOperationID
	}
	if incoming.ActionKind != "" {
		out.ActionKind = incoming.ActionKind
		out.ActionVariantIndex = incoming.ActionVariantIndex
	}
	if final {
		out.State = incoming.State
		if incoming.CompletedAt != nil {
			out.CompletedAt = incoming.CompletedAt
		}
	}
	return out, nil
}

func (s *Store) mergeBodyRef(ctx context.Context, q queryer, projectID string, existing, incoming *model.BodyRef) (*model.BodyRef, error) {
	norm, err := s.normalizeBodyRef(ctx, q, projectID, incoming)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return norm, nil
	}
	if norm == nil {
		// The already confirmed side is revalidated to avoid finalizing a reference
		// to a missing blob.
		return s.normalizeBodyRef(ctx, q, projectID, existing)
	}
	if !bodyRefEqual(existing, norm) {
		return nil, fmt.Errorf("%w: already confirmed BodyRef is immutable", model.ErrInvalidArgument)
	}
	// Same content: more precise content-type/encoding metadata is allowed
	// without changing the bytes.
	return norm, nil
}

func (s *Store) checkAdmission(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.blobs.capacity > 0 {
		used := s.blobs.used.Load()
		pending := s.blobs.pending.Load()
		if used >= s.blobs.capacity || pending > s.blobs.capacity-used {
			return fmt.Errorf("%w: corpus quota exhausted", model.ErrQuotaExceeded)
		}
	}
	if free, known := s.cachedFreeDisk(); known && free < minFreeDiskBytes {
		return fmt.Errorf("%w: insufficient free disk", model.ErrQuotaExceeded)
	}
	return nil
}

// cachedFreeDisk avoids one statfs per capture: free space is refreshed at
// most once per second on the admission path. Ready still measures
// live.
func (s *Store) cachedFreeDisk() (int64, bool) {
	now := time.Now().UnixNano()
	if at := s.diskAt.Load(); at != 0 && now-at < int64(time.Second) {
		return s.diskFree.Load(), s.diskKnown.Load()
	}
	free, known := freeDiskBytes(s.opts.DataDir)
	s.diskFree.Store(free)
	s.diskKnown.Store(known)
	s.diskAt.Store(now)
	return free, known
}

// GetCapture returns the live (most recent) metadata of a capture.
func (s *Store) GetCapture(ctx context.Context, projectID, captureID string) (model.Capture, error) {
	if err := s.ensureOpen(); err != nil {
		return model.Capture{}, err
	}
	if err := validateProjectID(projectID); err != nil {
		return model.Capture{}, err
	}
	if err := validateCaptureID(captureID); err != nil {
		return model.Capture{}, err
	}
	return loadCapture(ctx, s.rdb, projectID, captureID)
}

// ListCaptures pages captures with metadata frozen at the watermark. It includes
// capturing captures: a long WS/SSE is queryable while active.
func (s *Store) ListCaptures(ctx context.Context, projectID string, filter model.CaptureFilter) (model.CapturePage, error) {
	if err := s.ensureOpen(); err != nil {
		return model.CapturePage{}, err
	}
	if err := validateProjectID(projectID); err != nil {
		return model.CapturePage{}, err
	}
	tx, err := s.rdb.BeginTx(ctx, nil)
	if err != nil {
		return model.CapturePage{}, fmt.Errorf("store: begin capture snapshot: %w", err)
	}
	defer tx.Rollback()

	res, err := s.resolveSnapshotTx(ctx, tx, snapshotRequest{
		projectID:    projectID,
		kind:         snapshotKindCapture,
		filterHash:   captureQueryHash(filter.CaptureQuery),
		cursor:       filter.Cursor,
		requestedSeq: filter.SnapshotSeq,
		limit:        filter.Limit,
	})
	if err != nil {
		return model.CapturePage{}, err
	}
	if filter.Cursor != "" && res.position.LastSeq <= 0 {
		return model.CapturePage{}, fmt.Errorf("%w: cursor without position", model.ErrCursorInvalid)
	}

	items, extra, err := s.listCapturesAt(ctx, tx, projectID, filter.CaptureQuery, res.watermark, res.position.LastSeq, res.limit)
	if err != nil {
		return model.CapturePage{}, err
	}

	page := model.CapturePage{
		Items:        items,
		SnapshotSeq:  res.watermark,
		Completeness: model.PageCompletenessComplete,
	}
	if extra && len(items) > 0 {
		page.NextCursor = encodeCursor(cursorPayload{
			Version:    1,
			SnapshotID: res.entry.id,
			LastSeq:    items[len(items)-1].Sequence,
		})
	}
	if err := tx.Commit(); err != nil {
		return model.CapturePage{}, fmt.Errorf("store: close capture snapshot: %w", err)
	}
	s.commitSnapshot(res)
	return page, nil
}

// OpenBody returns the preserved bytes and BodyRef for the requested side.
func (s *Store) OpenBody(ctx context.Context, projectID, captureID string, side model.BodySide) (io.ReadCloser, model.BodyRef, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, model.BodyRef{}, err
	}
	if err := validateProjectID(projectID); err != nil {
		return nil, model.BodyRef{}, err
	}
	if err := validateCaptureID(captureID); err != nil {
		return nil, model.BodyRef{}, err
	}
	if side != model.BodySideRequest && side != model.BodySideResponse {
		return nil, model.BodyRef{}, fmt.Errorf("%w: invalid side", model.ErrInvalidArgument)
	}
	var req, resp sql.NullString
	err := s.rdb.QueryRowContext(ctx,
		"SELECT request_body, response_body FROM captures WHERE project_id = ? AND id = ?",
		projectID, captureID).Scan(&req, &resp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, model.BodyRef{}, fmt.Errorf("%w: capture does not exist", model.ErrNotFound)
	}
	if err != nil {
		return nil, model.BodyRef{}, fmt.Errorf("store: read body: %w", err)
	}
	raw := req
	if side == model.BodySideResponse {
		raw = resp
	}
	ref, err := decodeBodyRef(raw)
	if err != nil {
		return nil, model.BodyRef{}, err
	}
	if ref == nil {
		return nil, model.BodyRef{}, fmt.Errorf("%w: no body on that side", model.ErrNotFound)
	}
	rc, err := s.openBlob(projectID, *ref)
	if err != nil {
		return nil, model.BodyRef{}, err
	}
	return rc, *ref, nil
}

func captureQueryHash(q model.CaptureQuery) string {
	b, _ := json.Marshal(q)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func scanCaptureVersion(rows *sql.Rows) (model.Capture, error) {
	var (
		r                               captureRow
		reqHeadersJSON, respHeadersJSON string
	)
	err := rows.Scan(&r.ID, &r.VersionSeq, &r.Seq, &r.ProjectID, &r.AgentID,
		&r.IdentityValue, &r.IdentitySource, &r.StartedAt, &r.CompletedAt,
		&r.State, &r.Protocol, &r.Destination, &r.SourceName, &r.SourceVersion,
		&r.RequestMethod, &r.RequestURL, &r.RequestProtocol, &r.RequestHeadersComplete, &reqHeadersJSON,
		&r.RequestBody, &r.ResponseStatus, &r.ResponseProtocol, &r.ResponseHeadersComplete, &respHeadersJSON,
		&r.ResponseBody, &r.HasResponse, &r.Host, &r.ErrorKind, &r.ErrorMessage, &r.Session, &r.ReplayOf,
		&r.ActionOperationID, &r.ActionKind, &r.ActionVariantIndex)
	if err != nil {
		return model.Capture{}, fmt.Errorf("store: decode capture: %w", err)
	}
	var reqHeaders, respHeaders []model.Header
	if err := json.Unmarshal([]byte(reqHeadersJSON), &reqHeaders); err != nil {
		return model.Capture{}, fmt.Errorf("store: decode request headers: %w", err)
	}
	if err := json.Unmarshal([]byte(respHeadersJSON), &respHeaders); err != nil {
		return model.Capture{}, fmt.Errorf("store: decode response headers: %w", err)
	}
	return captureFromRow(r, reqHeaders, respHeaders)
}

type captureRow struct {
	Seq                     int64
	VersionSeq              int64
	ID                      string
	ProjectID               string
	AgentID                 string
	IdentityValue           sql.NullString
	IdentitySource          sql.NullString
	StartedAt               int64
	CompletedAt             sql.NullInt64
	State                   string
	Protocol                string
	Destination             string
	SourceName              string
	SourceVersion           string
	RequestMethod           string
	RequestURL              string
	RequestProtocol         string
	RequestHeadersComplete  int64
	RequestBody             sql.NullString
	ResponseStatus          sql.NullInt64
	ResponseProtocol        sql.NullString
	ResponseHeadersComplete int64
	ResponseBody            sql.NullString
	HasResponse             int64
	Host                    sql.NullString
	ErrorKind               sql.NullString
	ErrorMessage            sql.NullString
	CommitSeq               sql.NullInt64
	Session                 string
	ReplayOf                string
	ActionOperationID       string
	ActionKind              string
	ActionVariantIndex      int64
}

func captureFromRow(r captureRow, reqHeaders, respHeaders []model.Header) (model.Capture, error) {
	reqBody, err := decodeBodyRef(r.RequestBody)
	if err != nil {
		return model.Capture{}, err
	}
	respBody, err := decodeBodyRef(r.ResponseBody)
	if err != nil {
		return model.Capture{}, err
	}
	c := model.Capture{
		ID:          r.ID,
		Sequence:    r.Seq,
		ProjectID:   r.ProjectID,
		AgentID:     r.AgentID,
		StartedAt:   time.Unix(0, r.StartedAt).UTC(),
		State:       model.CaptureState(r.State),
		Protocol:    model.Protocol(r.Protocol),
		Destination: r.Destination,
		Request: model.Request{
			Message: model.Message{
				Protocol:        r.RequestProtocol,
				HeadersComplete: r.RequestHeadersComplete != 0,
				Headers:         nonNilHeaders(reqHeaders),
				Body:            reqBody,
			},
			Method: r.RequestMethod,
			URL:    r.RequestURL,
		},
		Source:             model.Producer{Name: r.SourceName, Version: r.SourceVersion},
		Session:            r.Session,
		ReplayOf:           r.ReplayOf,
		ActionOperationID:  r.ActionOperationID,
		ActionKind:         r.ActionKind,
		ActionVariantIndex: int(r.ActionVariantIndex),
	}
	if r.IdentityValue.Valid && r.IdentityValue.String != "" {
		c.Identity = &model.Identity{Value: r.IdentityValue.String, Source: model.IdentitySource(r.IdentitySource.String)}
	}
	if r.CompletedAt.Valid {
		t := time.Unix(0, r.CompletedAt.Int64).UTC()
		c.CompletedAt = &t
	}
	if r.HasResponse != 0 {
		c.Response = &model.Response{
			Message: model.Message{
				Protocol:        r.ResponseProtocol.String,
				HeadersComplete: r.ResponseHeadersComplete != 0,
				Headers:         nonNilHeaders(respHeaders),
				Body:            respBody,
			},
			Status: int(r.ResponseStatus.Int64),
		}
	}
	if r.ErrorKind.Valid || r.ErrorMessage.Valid {
		c.Error = &model.CaptureError{Kind: r.ErrorKind.String, Message: r.ErrorMessage.String}
	}
	return c, nil
}

func loadCapture(ctx context.Context, q queryer, projectID, captureID string) (model.Capture, error) {
	c, err := loadCaptureRow(ctx, q, projectID, captureID)
	if err != nil {
		return model.Capture{}, err
	}
	headers, err := loadHeaders(ctx, q, captureID)
	if err != nil {
		return model.Capture{}, err
	}
	return captureFromRow(c, headers[model.BodySideRequest], headers[model.BodySideResponse])
}

func loadCaptureTx(ctx context.Context, tx *sql.Tx, projectID, captureID string) (model.Capture, error) {
	return loadCapture(ctx, tx, projectID, captureID)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanLatestCapture(scanner rowScanner) (captureRow, error) {
	var r captureRow
	err := scanner.Scan(&r.Seq, &r.ID, &r.ProjectID, &r.AgentID,
		&r.IdentityValue, &r.IdentitySource, &r.StartedAt, &r.CompletedAt, &r.State,
		&r.Protocol, &r.Destination, &r.SourceName, &r.SourceVersion,
		&r.RequestMethod, &r.RequestURL, &r.RequestProtocol, &r.RequestHeadersComplete, &r.RequestBody,
		&r.ResponseStatus, &r.ResponseProtocol, &r.ResponseHeadersComplete, &r.ResponseBody, &r.HasResponse,
		&r.Host, &r.ErrorKind, &r.ErrorMessage, &r.CommitSeq, &r.Session, &r.ReplayOf,
		&r.ActionOperationID, &r.ActionKind, &r.ActionVariantIndex)
	if err != nil {
		return captureRow{}, err
	}
	return r, nil
}

func loadCaptureRow(ctx context.Context, q queryer, projectID, captureID string) (captureRow, error) {
	r, err := scanLatestCapture(q.QueryRowContext(ctx,
		"SELECT "+captureLatestColumns+" FROM captures WHERE project_id = ? AND id = ?",
		projectID, captureID))
	if errors.Is(err, sql.ErrNoRows) {
		return captureRow{}, fmt.Errorf("%w: capture does not exist", model.ErrNotFound)
	}
	if err != nil {
		return captureRow{}, fmt.Errorf("store: read capture: %w", err)
	}
	return r, nil
}

func loadHeaders(ctx context.Context, q queryer, captureID string) (map[model.BodySide][]model.Header, error) {
	out := map[model.BodySide][]model.Header{
		model.BodySideRequest:  {},
		model.BodySideResponse: {},
	}
	rows, err := q.QueryContext(ctx,
		"SELECT side, name, value FROM capture_headers WHERE capture_id = ? ORDER BY side, ordinal",
		captureID)
	if err != nil {
		return nil, fmt.Errorf("store: read headers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var side, name, value string
		if err := rows.Scan(&side, &name, &value); err != nil {
			return nil, fmt.Errorf("store: read headers: %w", err)
		}
		s := model.BodySide(side)
		out[s] = append(out[s], model.Header{Name: name, Value: value})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read headers: %w", err)
	}
	return out, nil
}

// insertHeadersTx inserts a side's headers with a multi-row INSERT (in
// chunks of 100): one statement per side instead of one per header.
func insertHeadersTx(ctx context.Context, tx *sql.Tx, captureID string, side model.BodySide, headers []model.Header) error {
	const chunk = 100
	for start := 0; start < len(headers); start += chunk {
		end := start + chunk
		if end > len(headers) {
			end = len(headers)
		}
		var b strings.Builder
		b.WriteString("INSERT INTO capture_headers(capture_id, side, ordinal, name, value) VALUES ")
		args := make([]any, 0, (end-start)*5)
		for i := start; i < end; i++ {
			if i > start {
				b.WriteByte(',')
			}
			b.WriteString("(?, ?, ?, ?, ?)")
			args = append(args, captureID, string(side), i, headers[i].Name, headers[i].Value)
		}
		if _, err := tx.ExecContext(ctx, b.String(), args...); err != nil {
			return fmt.Errorf("store: insert header: %w", err)
		}
	}
	return nil
}

func nonNilHeaders(h []model.Header) []model.Header {
	if h == nil {
		return []model.Header{}
	}
	return h
}

func identityValue(id *model.Identity) any {
	if id == nil || id.Value == "" {
		return nil
	}
	return id.Value
}

func identitySource(id *model.Identity) any {
	if id == nil || id.Value == "" {
		return nil
	}
	return string(id.Source)
}

func responseStatus(r *model.Response) any {
	if r == nil {
		return nil
	}
	return r.Status
}

func responseProtocol(r *model.Response) any {
	if r == nil {
		return nil
	}
	return r.Protocol
}

func responseHeaders(r *model.Response) []model.Header {
	if r == nil {
		return []model.Header{}
	}
	return r.Headers
}

func responseBody(r *model.Response) *model.BodyRef {
	if r == nil {
		return nil
	}
	return r.Body
}

func errorKind(e *model.CaptureError) any {
	if e == nil {
		return nil
	}
	return e.Kind
}

func errorMessage(e *model.CaptureError) any {
	if e == nil {
		return nil
	}
	return e.Message
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func nullableTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().UnixNano()
}

func encodeBodyRef(ref *model.BodyRef) any {
	if ref == nil {
		return nil
	}
	b, err := json.Marshal(ref)
	if err != nil {
		return nil
	}
	return string(b)
}

func decodeBodyRef(raw sql.NullString) (*model.BodyRef, error) {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil, nil
	}
	var ref model.BodyRef
	if err := json.Unmarshal([]byte(raw.String), &ref); err != nil {
		return nil, fmt.Errorf("store: decode BodyRef: %w", err)
	}
	return &ref, nil
}

// hostFromURL extracts the lowercase hostname for exact filtering.
func hostFromURL(rawURL string) any {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	return strings.ToLower(u.Hostname())
}

func headersEqual(a, b []model.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
