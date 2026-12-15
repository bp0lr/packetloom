package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

const websocketColumns = `id, capture_id, project_id, message_sequence, direction, opcode,
	observed_at, body_hash, body_stored_bytes, body_observed_bytes, body_truncated,
	body_reason, body_content_type, body_content_encoding, state`

func websocketFilterHash() string {
	sum := sha256.Sum256([]byte("websocket:" + snapshotKindWebSocket))
	return hex.EncodeToString(sum[:])
}

// AppendWebSocket persists a message incrementally. It ignores the input ID and
// Sequence and assigns an increasing sequence within the capture.
func (s *Store) AppendWebSocket(ctx context.Context, message model.WebSocketMessage) (model.WebSocketMessage, error) {
	if err := s.ensureOpen(); err != nil {
		return model.WebSocketMessage{}, err
	}
	if err := validateProjectID(message.ProjectID); err != nil {
		return model.WebSocketMessage{}, err
	}
	if err := validateCaptureID(message.CaptureID); err != nil {
		return model.WebSocketMessage{}, err
	}
	if !validDirection(message.Direction) {
		return model.WebSocketMessage{}, fmt.Errorf("%w: invalid direction", model.ErrInvalidArgument)
	}
	if !validOpcode(message.Opcode) {
		return model.WebSocketMessage{}, fmt.Errorf("%w: invalid opcode", model.ErrInvalidArgument)
	}
	if !validWSState(message.State) {
		return model.WebSocketMessage{}, fmt.Errorf("%w: invalid WS state", model.ErrInvalidArgument)
	}
	if message.Time.IsZero() {
		message.Time = nowUTC()
	}
	id, err := newOpaqueID("ws_")
	if err != nil {
		return model.WebSocketMessage{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.WebSocketMessage{}, fmt.Errorf("store: begin WS message: %w", err)
	}
	defer tx.Rollback()

	var state, protocol string
	err = tx.QueryRowContext(ctx,
		"SELECT state, protocol FROM captures WHERE project_id = ? AND id = ?",
		message.ProjectID, message.CaptureID).Scan(&state, &protocol)
	if errors.Is(err, sql.ErrNoRows) {
		return model.WebSocketMessage{}, fmt.Errorf("%w: capture does not exist", model.ErrNotFound)
	}
	if err != nil {
		return model.WebSocketMessage{}, fmt.Errorf("store: read WS capture: %w", err)
	}
	if state != string(model.CaptureStateCapturing) {
		return model.WebSocketMessage{}, fmt.Errorf("%w: WS capture already finalized", model.ErrInvalidArgument)
	}
	p := model.Protocol(protocol)
	if p != model.ProtocolWS && p != model.ProtocolWSS {
		return model.WebSocketMessage{}, fmt.Errorf("%w: capture is not WS/WSS", model.ErrInvalidArgument)
	}
	body, err := s.normalizeBodyRef(ctx, tx, message.ProjectID, &message.Body)
	if err != nil {
		return model.WebSocketMessage{}, err
	}
	message.Body = *body

	var last int64
	if err := tx.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(message_sequence), 0) FROM websocket_messages WHERE capture_id = ?",
		message.CaptureID).Scan(&last); err != nil {
		return model.WebSocketMessage{}, fmt.Errorf("store: WS sequence: %w", err)
	}
	if last == 1<<63-1 {
		return model.WebSocketMessage{}, fmt.Errorf("store: WS sequence exhausted")
	}
	message.ID = id
	message.Sequence = last + 1

	commit, err := nextCommitSeqTx(ctx, tx)
	if err != nil {
		return model.WebSocketMessage{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO websocket_messages(
		id, capture_id, project_id, message_sequence, direction, opcode, observed_at,
		body_hash, body_stored_bytes, body_observed_bytes, body_truncated,
		body_reason, body_content_type, body_content_encoding, state, commit_seq)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		message.ID, message.CaptureID, message.ProjectID, message.Sequence,
		string(message.Direction), string(message.Opcode), message.Time.UTC().UnixNano(),
		message.Body.StoredSHA256, message.Body.StoredBytes, message.Body.ObservedBytes,
		boolInt(message.Body.Truncated), message.Body.Reason,
		message.Body.ContentType, message.Body.ContentEncoding,
		string(message.State), commit); err != nil {
		return model.WebSocketMessage{}, fmt.Errorf("store: insert WS message: %w", err)
	}
	if err := adjustBodyRefTx(ctx, tx, message.ProjectID, &message.Body, +1); err != nil {
		return model.WebSocketMessage{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.WebSocketMessage{}, fmt.Errorf("store: commit WS message: %w", err)
	}
	return message, nil
}

// ListWebSocket pages messages in ascending order, frozen at the watermark.
func (s *Store) ListWebSocket(ctx context.Context, projectID, captureID string, filter model.WebSocketFilter) (model.WebSocketPage, error) {
	if err := s.ensureOpen(); err != nil {
		return model.WebSocketPage{}, err
	}
	if err := validateProjectID(projectID); err != nil {
		return model.WebSocketPage{}, err
	}
	if err := validateCaptureID(captureID); err != nil {
		return model.WebSocketPage{}, err
	}
	if filter.AfterSequence < 0 {
		return model.WebSocketPage{}, fmt.Errorf("%w: negative after_sequence", model.ErrInvalidArgument)
	}
	tx, err := s.rdb.BeginTx(ctx, nil)
	if err != nil {
		return model.WebSocketPage{}, fmt.Errorf("store: begin WS snapshot: %w", err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx,
		"SELECT 1 FROM captures WHERE project_id = ? AND id = ?", projectID, captureID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.WebSocketPage{}, fmt.Errorf("%w: capture does not exist", model.ErrNotFound)
		}
		return model.WebSocketPage{}, fmt.Errorf("store: read WS capture: %w", err)
	}
	res, err := s.resolveSnapshotTx(ctx, tx, snapshotRequest{
		projectID:    projectID,
		kind:         snapshotKindWebSocket,
		filterHash:   websocketFilterHash(),
		captureID:    captureID,
		cursor:       filter.Cursor,
		requestedSeq: filter.SnapshotSeq,
		limit:        filter.Limit,
	})
	if err != nil {
		return model.WebSocketPage{}, err
	}
	after := filter.AfterSequence
	if filter.Cursor != "" {
		if res.position.LastSeq < 0 {
			return model.WebSocketPage{}, fmt.Errorf("%w: cursor without position", model.ErrCursorInvalid)
		}
		if after != 0 && after != res.position.LastSeq {
			return model.WebSocketPage{}, fmt.Errorf("%w: after_sequence disagrees with cursor", model.ErrCursorInvalid)
		}
		after = res.position.LastSeq
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+websocketColumns+`
		FROM websocket_messages
		WHERE project_id = ? AND capture_id = ? AND commit_seq <= ? AND message_sequence > ?
		ORDER BY message_sequence ASC LIMIT ?`,
		projectID, captureID, res.watermark, after, res.limit+1)
	if err != nil {
		return model.WebSocketPage{}, fmt.Errorf("store: list WS: %w", err)
	}
	items := make([]model.WebSocketMessage, 0, res.limit)
	var extra bool
	for rows.Next() {
		m, err := scanWebSocket(rows)
		if err != nil {
			rows.Close()
			return model.WebSocketPage{}, err
		}
		if len(items) == res.limit {
			extra = true
			break
		}
		items = append(items, m)
	}
	if err := rows.Close(); err != nil {
		return model.WebSocketPage{}, fmt.Errorf("store: list WS: %w", err)
	}
	if err := rows.Err(); err != nil {
		return model.WebSocketPage{}, fmt.Errorf("store: list WS: %w", err)
	}

	page := model.WebSocketPage{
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
		return model.WebSocketPage{}, fmt.Errorf("store: close WS snapshot: %w", err)
	}
	s.commitSnapshot(res)
	return page, nil
}

// OpenWebSocketBody returns the preserved body of a WS/WSS message.
func (s *Store) OpenWebSocketBody(ctx context.Context, projectID, captureID string, sequence int64) (io.ReadCloser, model.BodyRef, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, model.BodyRef{}, err
	}
	if err := validateProjectID(projectID); err != nil {
		return nil, model.BodyRef{}, err
	}
	if err := validateCaptureID(captureID); err != nil {
		return nil, model.BodyRef{}, err
	}
	if sequence <= 0 {
		return nil, model.BodyRef{}, fmt.Errorf("%w: invalid WS sequence", model.ErrInvalidArgument)
	}
	var (
		r                             wsBodyRow
		truncated                     int64
		reason, contentType, encoding sql.NullString
	)
	err := s.rdb.QueryRowContext(ctx, `SELECT body_hash, body_stored_bytes, body_observed_bytes,
		body_truncated, body_reason, body_content_type, body_content_encoding
		FROM websocket_messages WHERE project_id = ? AND capture_id = ? AND message_sequence = ?`,
		projectID, captureID, sequence).Scan(&r.Hash, &r.Stored, &r.Observed, &truncated,
		&reason, &contentType, &encoding)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, model.BodyRef{}, fmt.Errorf("%w: WS message does not exist", model.ErrNotFound)
	}
	if err != nil {
		return nil, model.BodyRef{}, fmt.Errorf("store: read WS body: %w", err)
	}
	ref := model.BodyRef{
		StoredSHA256:    r.Hash,
		StoredBytes:     r.Stored,
		ObservedBytes:   r.Observed,
		Truncated:       truncated != 0,
		Reason:          reason.String,
		ContentType:     contentType.String,
		ContentEncoding: encoding.String,
	}
	rc, err := s.openBlob(projectID, ref)
	if err != nil {
		return nil, model.BodyRef{}, err
	}
	return rc, ref, nil
}

type wsBodyRow struct {
	Hash     string
	Stored   int64
	Observed int64
}

func scanWebSocket(rows *sql.Rows) (model.WebSocketMessage, error) {
	var (
		m                                    model.WebSocketMessage
		observedAt                           int64
		truncated                            int64
		direction, opcode, state             string
		reason, contentType, contentEncoding sql.NullString
	)
	err := rows.Scan(&m.ID, &m.CaptureID, &m.ProjectID, &m.Sequence, &direction, &opcode,
		&observedAt, &m.Body.StoredSHA256, &m.Body.StoredBytes, &m.Body.ObservedBytes,
		&truncated, &reason, &contentType, &contentEncoding, &state)
	if err != nil {
		return model.WebSocketMessage{}, fmt.Errorf("store: decode WS message: %w", err)
	}
	m.Time = time.Unix(0, observedAt).UTC()
	m.Body.Truncated = truncated != 0
	m.Body.Reason = reason.String
	m.Body.ContentType = contentType.String
	m.Body.ContentEncoding = contentEncoding.String
	m.Direction = model.Direction(direction)
	m.Opcode = model.Opcode(opcode)
	m.State = model.WebSocketMessageState(state)
	return m, nil
}

func validDirection(d model.Direction) bool {
	return d == model.DirectionClientToServer || d == model.DirectionServerToClient
}

func validOpcode(o model.Opcode) bool {
	switch o {
	case model.OpcodeText, model.OpcodeBinary, model.OpcodeClose, model.OpcodePing, model.OpcodePong:
		return true
	}
	return false
}

func validWSState(s model.WebSocketMessageState) bool {
	switch s {
	case model.WSMessageComplete, model.WSMessageTruncated, model.WSMessageError:
		return true
	}
	return false
}
