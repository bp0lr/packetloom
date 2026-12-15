package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// Idempotent replay/probe action journal. All transitions of an
// action and its variants happen in the store's single writer: reserving
// all probe variants is atomic with respect to another caller with the
// same operation_id.

const maxActionVariants = 60

func newActionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("store: generate action id: %w", err)
	}
	return "act_" + hex.EncodeToString(b[:]), nil
}

func validActionKind(a string) bool {
	return a == model.ActionKindReplay || a == model.ActionKindProbe
}

// normalizeActionErrorClass bounds error_class to a closed set: free text
// or err.Error() is never persisted.
func normalizeActionErrorClass(class string) string {
	switch class {
	case model.ActionErrorNotSent, model.ActionErrorPreSend, model.ActionErrorPostSend,
		model.ActionErrorTimeout, model.ActionErrorUpstream, model.ActionErrorCaptureWait,
		model.ActionErrorCaptureMiss, model.ActionErrorCanceled, model.ActionErrorRateLimited,
		model.ActionErrorInvalidReq, model.ActionErrorUnresolved, model.ActionErrorAbandoned,
		model.ActionErrorExpired, model.ActionErrorInternal:
		return class
	case "":
		return ""
	default:
		return model.ActionErrorInternal
	}
}

func validateActionIDs(projectID, action, operationID string) error {
	if err := validateProjectID(projectID); err != nil {
		return err
	}
	if !validActionKind(action) {
		return fmt.Errorf("%w: invalid action", model.ErrInvalidArgument)
	}
	if strings.TrimSpace(operationID) == "" || len(operationID) > 64 || strings.ContainsAny(operationID, "\x00\r\n") {
		return fmt.Errorf("%w: invalid operation_id", model.ErrInvalidArgument)
	}
	return nil
}

func nsToTime(ns int64) time.Time { return time.Unix(0, ns).UTC() }

func actionFromScanner(scanner rowScanner) (model.ActionRecord, error) {
	var (
		a           model.ActionRecord
		possibly    int64
		createdAt   int64
		updatedAt   int64
		completedAt sql.NullInt64
	)
	if err := scanner.Scan(&a.ID, &a.ProjectID, &a.Action, &a.OperationID, &a.CommandSHA256,
		&a.AgentID, &a.Session, &a.State, &possibly, &a.SnapshotSeq, &a.CaptureID,
		&a.ErrorClass, &a.OutcomeJSON, &createdAt, &updatedAt, &completedAt); err != nil {
		return model.ActionRecord{}, err
	}
	a.PossiblySent = possibly != 0
	a.CreatedAt = nsToTime(createdAt)
	a.UpdatedAt = nsToTime(updatedAt)
	if completedAt.Valid {
		t := nsToTime(completedAt.Int64)
		a.CompletedAt = &t
	}
	return a, nil
}

const actionColumns = `id, project_id, action, operation_id, command_sha256, agent_id, session,
	state, possibly_sent, snapshot_seq, capture_id, error_class, outcome_json,
	created_at, updated_at, completed_at`

func loadAction(ctx context.Context, q queryer, projectID, action, operationID string) (model.ActionRecord, bool, error) {
	a, err := actionFromScanner(q.QueryRowContext(ctx,
		"SELECT "+actionColumns+" FROM actions WHERE project_id = ? AND action = ? AND operation_id = ?",
		projectID, action, operationID))
	if errors.Is(err, sql.ErrNoRows) {
		return model.ActionRecord{}, false, nil
	}
	if err != nil {
		return model.ActionRecord{}, false, fmt.Errorf("store: read action: %w", err)
	}
	return a, true, nil
}

func loadActionByID(ctx context.Context, q queryer, id string) (model.ActionRecord, bool, error) {
	a, err := actionFromScanner(q.QueryRowContext(ctx,
		"SELECT "+actionColumns+" FROM actions WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return model.ActionRecord{}, false, nil
	}
	if err != nil {
		return model.ActionRecord{}, false, fmt.Errorf("store: read action: %w", err)
	}
	return a, true, nil
}

func variantFromScanner(scanner rowScanner) (model.ActionVariantRecord, error) {
	var (
		v          model.ActionVariantRecord
		possibly   int64
		updatedRaw int64
	)
	if err := scanner.Scan(&v.ActionID, &v.VariantIndex, &v.VariantSHA256, &v.State,
		&possibly, &v.CaptureID, &v.ErrorClass, &v.OutcomeJSON, &updatedRaw); err != nil {
		return model.ActionVariantRecord{}, err
	}
	v.PossiblySent = possibly != 0
	v.UpdatedAt = nsToTime(updatedRaw)
	return v, nil
}

func loadActionVariants(ctx context.Context, q queryer, actionID string) ([]model.ActionVariantRecord, error) {
	rows, err := q.QueryContext(ctx, `SELECT action_id, variant_index, variant_sha256, state,
		possibly_sent, capture_id, error_class, outcome_json, updated_at
		FROM action_variants WHERE action_id = ? ORDER BY variant_index ASC`, actionID)
	if err != nil {
		return nil, fmt.Errorf("store: read action variants: %w", err)
	}
	defer rows.Close()
	var out []model.ActionVariantRecord
	for rows.Next() {
		v, err := variantFromScanner(rows)
		if err != nil {
			return nil, fmt.Errorf("store: read action variant: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read action variants: %w", err)
	}
	return out, nil
}

func loadActionVariant(ctx context.Context, q queryer, actionID string, variantIndex int) (model.ActionVariantRecord, bool, error) {
	v, err := variantFromScanner(q.QueryRowContext(ctx, `SELECT action_id, variant_index, variant_sha256,
		state, possibly_sent, capture_id, error_class, outcome_json, updated_at
		FROM action_variants WHERE action_id = ? AND variant_index = ?`, actionID, variantIndex))
	if errors.Is(err, sql.ErrNoRows) {
		return model.ActionVariantRecord{}, false, nil
	}
	if err != nil {
		return model.ActionVariantRecord{}, false, fmt.Errorf("store: read action variant: %w", err)
	}
	return v, true, nil
}

// GetAction returns the action and its variants for the replay or probe
// preflight. ok=false if the identity does not exist yet.
func (s *Store) GetAction(ctx context.Context, projectID, action, operationID string) (model.ActionRecord, bool, error) {
	if err := s.ensureOpen(); err != nil {
		return model.ActionRecord{}, false, err
	}
	if err := validateActionIDs(projectID, action, operationID); err != nil {
		return model.ActionRecord{}, false, err
	}
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.ActionRecord{}, false, fmt.Errorf("store: begin action read: %w", err)
	}
	defer tx.Rollback()
	a, ok, err := loadAction(ctx, tx, projectID, action, operationID)
	if err != nil || !ok {
		return a, ok, err
	}
	variants, err := loadActionVariants(ctx, tx, a.ID)
	if err != nil {
		return model.ActionRecord{}, false, err
	}
	a.Variants = variants
	return a, true, nil
}

func validateReservation(r model.ActionReservation) error {
	if err := validateActionIDs(r.ProjectID, r.Action, r.OperationID); err != nil {
		return err
	}
	if strings.TrimSpace(r.CommandSHA256) == "" || len(r.CommandSHA256) > 128 {
		return fmt.Errorf("%w: invalid command_sha256", model.ErrInvalidArgument)
	}
	if len(r.Variants) > maxActionVariants {
		return fmt.Errorf("%w: too many variants", model.ErrInvalidArgument)
	}
	seen := map[int]bool{}
	for _, v := range r.Variants {
		if v.VariantIndex < 0 || v.VariantIndex >= maxActionVariants || seen[v.VariantIndex] {
			return fmt.Errorf("%w: invalid variant_index", model.ErrInvalidArgument)
		}
		seen[v.VariantIndex] = true
		if strings.TrimSpace(v.VariantSHA256) == "" || len(v.VariantSHA256) > 128 {
			return fmt.Errorf("%w: invalid variant_sha256", model.ErrInvalidArgument)
		}
	}
	return nil
}

// ReserveAction inserts the action and variants in a single writer
// transaction. If the exact identity already exists: different digest → conflict;
// terminal → returns the existing record (Created=false); non-terminal
// states → specific error.
func (s *Store) ReserveAction(ctx context.Context, r model.ActionReservation) (model.ActionReservationResult, error) {
	if err := s.ensureOpen(); err != nil {
		return model.ActionReservationResult{}, err
	}
	if err := validateReservation(r); err != nil {
		return model.ActionReservationResult{}, err
	}
	var result model.ActionReservationResult
	err := s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		existing, ok, err := loadAction(ctx, tx, r.ProjectID, r.Action, r.OperationID)
		if err != nil {
			return err
		}
		if ok {
			variants, err := loadActionVariants(ctx, tx, existing.ID)
			if err != nil {
				return err
			}
			if existing.CommandSHA256 != r.CommandSHA256 {
				return fmt.Errorf("%w: same operation_id with a different command", model.ErrOperationConflict)
			}
			existing.Variants = variants
			switch existing.State {
			case model.ActionStateTerminal:
				result = model.ActionReservationResult{Created: false, Action: existing, Variants: variants}
				return nil
			case model.ActionStateAbandoned:
				return fmt.Errorf("%w: operation_id was abandoned", model.ErrOperationAbandoned)
			case model.ActionStateExpired:
				return fmt.Errorf("%w: operation evidence was purged", model.ErrOperationExpired)
			case model.ActionStateUnresolved:
				return fmt.Errorf("%w: operation outcome is unresolved", model.ErrOperationUnresolved)
			case model.ActionStateReserved, model.ActionStateDispatching:
				return fmt.Errorf("%w: operation is already being dispatched", model.ErrOperationInProgress)
			default:
				return fmt.Errorf("store: invalid action state %q", existing.State)
			}
		}

		now := nowUTC()
		id, err := newActionID()
		if err != nil {
			return err
		}
		snapshotSeq := r.SnapshotSeq
		if snapshotSeq <= 0 {
			if snapshotSeq, err = currentCommitSeq(ctx, tx); err != nil {
				return err
			}
		}
		state := model.ActionStateReserved
		var completed any
		if len(r.Variants) == 0 {
			state = model.ActionStateTerminal
			completed = now.UnixNano()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO actions(
			id, project_id, action, operation_id, command_sha256, agent_id, session, state,
			possibly_sent, snapshot_seq, capture_id, error_class, outcome_json,
			created_at, updated_at, completed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, '', '', ?, ?, ?)`,
			id, r.ProjectID, r.Action, r.OperationID, r.CommandSHA256, r.AgentID, r.Session, state,
			snapshotSeq, r.CaptureID, now.UnixNano(), now.UnixNano(), completed); err != nil {
			return fmt.Errorf("store: insert action: %w", err)
		}
		for _, v := range r.Variants {
			if _, err := tx.ExecContext(ctx, `INSERT INTO action_variants(
				action_id, variant_index, variant_sha256, state, possibly_sent,
				capture_id, error_class, outcome_json, updated_at)
				VALUES (?, ?, ?, ?, 0, '', '', '', ?)`,
				id, v.VariantIndex, v.VariantSHA256, model.ActionStateReserved, now.UnixNano()); err != nil {
				return fmt.Errorf("store: insert action variant: %w", err)
			}
		}
		rec, ok, err := loadActionByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("store: newly inserted action not visible")
		}
		variants, err := loadActionVariants(ctx, tx, id)
		if err != nil {
			return err
		}
		rec.Variants = variants
		result = model.ActionReservationResult{Created: true, Action: rec, Variants: variants}
		return nil
	})
	if err != nil {
		return model.ActionReservationResult{}, err
	}
	return result, nil
}

// BeginActionVariant marks the variant as dispatching and possibly_sent=1
// before starting the network. The transaction finishes before sending.
func (s *Store) BeginActionVariant(ctx context.Context, actionID string, variantIndex int) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if strings.TrimSpace(actionID) == "" || variantIndex < 0 || variantIndex >= maxActionVariants {
		return fmt.Errorf("%w: invalid variant", model.ErrInvalidArgument)
	}
	return s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		a, ok, err := loadActionByID(ctx, tx, actionID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: action does not exist", model.ErrNotFound)
		}
		switch a.State {
		case model.ActionStateExpired:
			return fmt.Errorf("%w: action expired", model.ErrOperationExpired)
		case model.ActionStateAbandoned:
			return fmt.Errorf("%w: action abandoned", model.ErrOperationAbandoned)
		case model.ActionStateTerminal:
			return fmt.Errorf("%w: action is already terminal", model.ErrOperationConflict)
		}
		v, ok, err := loadActionVariant(ctx, tx, actionID, variantIndex)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: variant does not exist", model.ErrNotFound)
		}
		now := nowUTC().UnixNano()
		switch v.State {
		case model.ActionStateReserved:
			res, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 1,
				updated_at = ? WHERE action_id = ? AND variant_index = ? AND state = ?`,
				model.ActionStateDispatching, now, actionID, variantIndex, model.ActionStateReserved)
			if err != nil {
				return fmt.Errorf("store: begin variant: %w", err)
			}
			if n, err := res.RowsAffected(); err != nil {
				return fmt.Errorf("store: begin variant: %w", err)
			} else if n == 0 {
				return fmt.Errorf("%w: variant is no longer reserved", model.ErrOperationInProgress)
			}
			return refreshActionStateTx(ctx, tx, actionID)
		case model.ActionStateDispatching:
			return fmt.Errorf("%w: variant already dispatching", model.ErrOperationInProgress)
		case model.ActionStateTerminal:
			return fmt.Errorf("%w: variant already terminal", model.ErrOperationConflict)
		case model.ActionStateUnresolved:
			return fmt.Errorf("%w: variant unresolved", model.ErrOperationUnresolved)
		case model.ActionStateAbandoned:
			return fmt.Errorf("%w: action abandoned", model.ErrOperationAbandoned)
		case model.ActionStateExpired:
			return fmt.Errorf("%w: action expired", model.ErrOperationExpired)
		default:
			return fmt.Errorf("store: invalid variant state %q", v.State)
		}
	})
}

// FinishActionVariantNotSent closes a variant as terminal without sending
// (possibly_sent=0) with a bounded error_class and refreshes the action
// state.
func (s *Store) FinishActionVariantNotSent(ctx context.Context, actionID string, variantIndex int, errorClass string) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if strings.TrimSpace(actionID) == "" || variantIndex < 0 || variantIndex >= maxActionVariants {
		return fmt.Errorf("%w: invalid variant", model.ErrInvalidArgument)
	}
	errorClass = normalizeActionErrorClass(errorClass)
	return s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		v, ok, err := loadActionVariant(ctx, tx, actionID, variantIndex)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: variant does not exist", model.ErrNotFound)
		}
		switch v.State {
		case model.ActionStateTerminal:
			return nil
		case model.ActionStateAbandoned:
			return fmt.Errorf("%w: action abandoned", model.ErrOperationAbandoned)
		case model.ActionStateExpired:
			return fmt.Errorf("%w: action expired", model.ErrOperationExpired)
		case model.ActionStateUnresolved:
			return fmt.Errorf("%w: variant unresolved", model.ErrOperationUnresolved)
		}
		now := nowUTC().UnixNano()
		if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 0,
			capture_id = '', error_class = ?, outcome_json = '', updated_at = ?
			WHERE action_id = ? AND variant_index = ?`,
			model.ActionStateTerminal, errorClass, now, actionID, variantIndex); err != nil {
			return fmt.Errorf("store: close variant without sending: %w", err)
		}
		return refreshActionStateTx(ctx, tx, actionID)
	})
}

// MarkActionVariantUnresolved marks a variant that may have been sent as
// unresolved (possibly_sent=1). Never downgrades a terminal variant.
func (s *Store) MarkActionVariantUnresolved(ctx context.Context, actionID string, variantIndex int, errorClass string) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if strings.TrimSpace(actionID) == "" || variantIndex < 0 || variantIndex >= maxActionVariants {
		return fmt.Errorf("%w: invalid variant", model.ErrInvalidArgument)
	}
	errorClass = normalizeActionErrorClass(errorClass)
	if errorClass == "" {
		errorClass = model.ActionErrorUnresolved
	}
	return s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		v, ok, err := loadActionVariant(ctx, tx, actionID, variantIndex)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: variant does not exist", model.ErrNotFound)
		}
		switch v.State {
		case model.ActionStateTerminal:
			return nil
		case model.ActionStateAbandoned:
			return nil
		case model.ActionStateExpired:
			return nil
		}
		now := nowUTC().UnixNano()
		if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 1,
			error_class = ?, updated_at = ? WHERE action_id = ? AND variant_index = ?`,
			model.ActionStateUnresolved, errorClass, now, actionID, variantIndex); err != nil {
			return fmt.Errorf("store: mark variant unresolved: %w", err)
		}
		return refreshActionStateTx(ctx, tx, actionID)
	})
}

// RefreshActionState recomputes the action's aggregate state from its
// variants.
func (s *Store) RefreshActionState(ctx context.Context, actionID string) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if strings.TrimSpace(actionID) == "" {
		return fmt.Errorf("%w: invalid action_id", model.ErrInvalidArgument)
	}
	return s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return refreshActionStateTx(ctx, tx, actionID)
	})
}

// refreshActionStateTx applies the state machine: unresolved dominates;
// any reserved/dispatching variant keeps the action dispatching;
// only when ALL variants are terminal/abandoned/expired does the action
// become terminal. It never reopens an abandoned/expired action.
func refreshActionStateTx(ctx context.Context, tx *sql.Tx, actionID string) error {
	a, ok, err := loadActionByID(ctx, tx, actionID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: action does not exist", model.ErrNotFound)
	}
	if a.State == model.ActionStateAbandoned || a.State == model.ActionStateExpired {
		return nil
	}
	variants, err := loadActionVariants(ctx, tx, actionID)
	if err != nil {
		return err
	}
	anyUnresolved, anyActive, allDone, anyPossiblySent := false, false, true, false
	state := model.ActionStateTerminal
	for _, v := range variants {
		if v.PossiblySent {
			anyPossiblySent = true
		}
		switch v.State {
		case model.ActionStateUnresolved:
			anyUnresolved = true
			allDone = false
		case model.ActionStateReserved, model.ActionStateDispatching:
			anyActive = true
			allDone = false
		case model.ActionStateTerminal, model.ActionStateAbandoned, model.ActionStateExpired:
		default:
			allDone = false
		}
	}
	switch {
	case anyUnresolved:
		state = model.ActionStateUnresolved
	case anyActive:
		state = model.ActionStateDispatching
	case allDone:
		state = model.ActionStateTerminal
	default:
		state = model.ActionStateUnresolved
	}
	errorClass := ""
	switch state {
	case model.ActionStateTerminal:
		if len(variants) == 1 {
			errorClass = variants[0].ErrorClass
		} else if len(variants) > 0 {
			allSame := true
			for _, v := range variants[1:] {
				if v.ErrorClass != variants[0].ErrorClass {
					allSame = false
					break
				}
			}
			if allSame {
				errorClass = variants[0].ErrorClass
			}
		}
	case model.ActionStateUnresolved:
		for _, v := range variants {
			if v.State == model.ActionStateUnresolved && v.ErrorClass != "" {
				errorClass = v.ErrorClass
				break
			}
		}
		if errorClass == "" {
			errorClass = model.ActionErrorUnresolved
		}
	}
	now := nowUTC()
	var completed any
	if state == model.ActionStateTerminal {
		if a.CompletedAt != nil {
			completed = a.CompletedAt.UnixNano()
		} else {
			completed = now.UnixNano()
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE actions SET state = ?, possibly_sent = ?,
		error_class = ?, completed_at = ?, updated_at = ? WHERE id = ?`,
		state, boolInt(anyPossiblySent), errorClass, completed, now.UnixNano(), actionID); err != nil {
		return fmt.Errorf("store: refresh action state: %w", err)
	}
	return nil
}

// linkActionCaptureTx associates a terminal capture from the internal proxy with the
// action variant. reserved/dispatching → terminal with capture_id. An
// already terminal variant keeps its state and only updates capture_id (the
// last capture of a redirect chain wins, without reopening). An
// unresolved variant is not overwritten here: startup reconciliation or retry
// decide with full evidence.
func followRedirectsFromOutcome(raw string) bool {
	if raw == "" {
		return false
	}
	var meta struct {
		FollowRedirects bool `json:"follow_redirects"`
	}
	return json.Unmarshal([]byte(raw), &meta) == nil && meta.FollowRedirects
}

func isRedirectCapture(c model.Capture) bool {
	if c.State != model.CaptureStateComplete || c.Response == nil {
		return false
	}
	switch c.Response.Status {
	case 301, 302, 303, 307, 308:
	default:
		return false
	}
	for _, h := range c.Response.Headers {
		if strings.EqualFold(h.Name, "Location") && strings.TrimSpace(h.Value) != "" {
			return true
		}
	}
	return false
}

func (s *Store) pruneExpiredActionRows(ctx context.Context, cutoff time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin action prune: %w", err)
	}
	defer tx.Rollback()
	cutoffNs := cutoff.UTC().UnixNano()
	if _, err := tx.ExecContext(ctx, `DELETE FROM action_variants
		WHERE action_id IN (SELECT id FROM actions WHERE state = ? AND updated_at < ?)`,
		model.ActionStateExpired, cutoffNs); err != nil {
		return fmt.Errorf("store: prune expired variants: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM action_audit WHERE at < ?`, cutoffNs); err != nil {
		return fmt.Errorf("store: prune action audit: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit action prune: %w", err)
	}
	return nil
}

func (s *Store) linkActionCaptureTx(ctx context.Context, tx *sql.Tx, c model.Capture) error {
	if c.State != model.CaptureStateComplete {
		return nil
	}
	if c.ActionOperationID == "" || !validActionKind(c.ActionKind) {
		return nil
	}
	if c.ActionVariantIndex < 0 || c.ActionVariantIndex >= maxActionVariants {
		return nil
	}
	a, ok, err := loadAction(ctx, tx, c.ProjectID, c.ActionKind, c.ActionOperationID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if a.State == model.ActionStateExpired || a.State == model.ActionStateAbandoned {
		return nil
	}
	v, ok, err := loadActionVariant(ctx, tx, a.ID, c.ActionVariantIndex)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	now := nowUTC().UnixNano()
	if followRedirectsFromOutcome(a.OutcomeJSON) && isRedirectCapture(c) {
		if v.State == model.ActionStateReserved || v.State == model.ActionStateDispatching {
			if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 1,
				capture_id = ?, updated_at = ? WHERE action_id = ? AND variant_index = ?`,
				model.ActionStateDispatching, c.ID, now, a.ID, c.ActionVariantIndex); err != nil {
				return fmt.Errorf("store: record variant redirect: %w", err)
			}
			return refreshActionStateTx(ctx, tx, a.ID)
		}
		return nil
	}
	switch v.State {
	case model.ActionStateReserved, model.ActionStateDispatching:
		if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 1,
			capture_id = ?, error_class = '', outcome_json = '', updated_at = ?
			WHERE action_id = ? AND variant_index = ?`,
			model.ActionStateTerminal, c.ID, now, a.ID, c.ActionVariantIndex); err != nil {
			return fmt.Errorf("store: close variant with capture: %w", err)
		}
		return refreshActionStateTx(ctx, tx, a.ID)
	case model.ActionStateTerminal:
		// A redirect chain shares action/variant: the chronologically
		// last capture wins (higher seq), not the one that finishes last.
		if v.CaptureID != "" && v.CaptureID != c.ID && c.Sequence > 0 {
			var oldSeq int64
			err := tx.QueryRowContext(ctx, "SELECT seq FROM captures WHERE project_id = ? AND id = ?",
				c.ProjectID, v.CaptureID).Scan(&oldSeq)
			if err == nil && c.Sequence < oldSeq {
				return nil
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET capture_id = ?, updated_at = ?
			WHERE action_id = ? AND variant_index = ? AND state = ?`,
			c.ID, now, a.ID, c.ActionVariantIndex, model.ActionStateTerminal); err != nil {
			return fmt.Errorf("store: update variant capture: %w", err)
		}
		return nil
	default:
		return nil
	}
}

// ActionVariantStatus returns the durable state of a variant.
func (s *Store) ActionVariantStatus(ctx context.Context, actionID string, variantIndex int) (model.ActionVariantRecord, error) {
	if err := s.ensureOpen(); err != nil {
		return model.ActionVariantRecord{}, err
	}
	if strings.TrimSpace(actionID) == "" || variantIndex < 0 || variantIndex >= maxActionVariants {
		return model.ActionVariantRecord{}, fmt.Errorf("%w: invalid variant", model.ErrInvalidArgument)
	}
	v, ok, err := loadActionVariant(ctx, s.rdb, actionID, variantIndex)
	if err != nil {
		return model.ActionVariantRecord{}, err
	}
	if !ok {
		return model.ActionVariantRecord{}, fmt.Errorf("%w: variant does not exist", model.ErrNotFound)
	}
	return v, nil
}

// ListCapturesByAction returns the captures generated by an action (all
// those in a redirect chain), in ascending sequence order. variantIndex
// < 0 does not filter by variant.
func (s *Store) ListCapturesByAction(ctx context.Context, projectID, actionKind, operationID string, variantIndex int) ([]model.Capture, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if err := validateProjectID(projectID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(operationID) == "" || len(operationID) > 64 {
		return nil, fmt.Errorf("%w: invalid operation_id", model.ErrInvalidArgument)
	}
	if actionKind != "" && !validActionKind(actionKind) {
		return nil, fmt.Errorf("%w: invalid action", model.ErrInvalidArgument)
	}
	if actionKind != "" {
		if rec, ok, err := loadAction(ctx, s.rdb, projectID, actionKind, operationID); err != nil {
			return nil, err
		} else if ok && rec.State == model.ActionStateExpired {
			return nil, fmt.Errorf("%w: action evidence was purged", model.ErrOperationExpired)
		}
	}
	query := "SELECT id FROM captures WHERE project_id = ? AND action_operation_id = ?"
	args := []any{projectID, operationID}
	if actionKind != "" {
		query += " AND action_kind = ?"
		args = append(args, actionKind)
	}
	if variantIndex >= 0 {
		query += " AND action_variant_index = ?"
		args = append(args, variantIndex)
	}
	query += " ORDER BY seq ASC"
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list action captures: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: read action capture: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("store: read action captures: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read action captures: %w", err)
	}
	out := make([]model.Capture, 0, len(ids))
	for _, id := range ids {
		c, err := loadCapture(ctx, s.rdb, projectID, id)
		if err != nil {
			if errors.Is(err, model.ErrNotFound) {
				continue
			}
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// RecoverActions reconciles non-terminal actions (also invoked within
// Open). It is idempotent.
func (s *Store) RecoverActions(ctx context.Context) (model.ActionRecoveryReport, error) {
	if err := s.ensureOpen(); err != nil {
		return model.ActionRecoveryReport{}, err
	}
	var report model.ActionRecoveryReport
	err := s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		report, err = recoverActionsTx(ctx, tx)
		return err
	})
	return report, err
}

// recoverActionsTx:
//   - reserved variant (never dispatched) → terminal not_sent (possibly_sent=0).
//   - dispatching/unresolved variant with a matching complete capture in the
//     project → terminal with capture_id.
//   - without evidence → unresolved (possibly sent): not resent.
//   - terminal/abandoned/expired actions are never touched.
func recoverActionsTx(ctx context.Context, tx *sql.Tx) (model.ActionRecoveryReport, error) {
	var report model.ActionRecoveryReport
	rows, err := tx.QueryContext(ctx, `SELECT id, project_id, action, operation_id, state, outcome_json
		FROM actions WHERE state IN (?, ?, ?) ORDER BY created_at ASC, id ASC`,
		model.ActionStateReserved, model.ActionStateDispatching, model.ActionStateUnresolved)
	if err != nil {
		return report, fmt.Errorf("store: find actions to recover: %w", err)
	}
	type pendingAction struct {
		id, projectID, action, operationID, state, outcomeJSON string
	}
	var pending []pendingAction
	for rows.Next() {
		var p pendingAction
		if err := rows.Scan(&p.id, &p.projectID, &p.action, &p.operationID, &p.state, &p.outcomeJSON); err != nil {
			rows.Close()
			return report, fmt.Errorf("store: read action to recover: %w", err)
		}
		pending = append(pending, p)
	}
	if err := rows.Close(); err != nil {
		return report, fmt.Errorf("store: read actions to recover: %w", err)
	}
	if err := rows.Err(); err != nil {
		return report, fmt.Errorf("store: read actions to recover: %w", err)
	}

	for _, p := range pending {
		variants, err := loadActionVariants(ctx, tx, p.id)
		if err != nil {
			return report, err
		}
		now := nowUTC().UnixNano()
		followRedirects := followRedirectsFromOutcome(p.outcomeJSON)
		wasReserved := p.state == model.ActionStateReserved
		for _, v := range variants {
			switch v.State {
			case model.ActionStateReserved:
				if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 0,
					error_class = ?, outcome_json = '', updated_at = ?
					WHERE action_id = ? AND variant_index = ?`,
					model.ActionStateTerminal, model.ActionErrorNotSent, now, p.id, v.VariantIndex); err != nil {
					return report, fmt.Errorf("store: recover reserved variant: %w", err)
				}
			case model.ActionStateDispatching, model.ActionStateUnresolved:
				var captureID string
				err := tx.QueryRowContext(ctx, `SELECT id FROM captures
					WHERE project_id = ? AND action_operation_id = ? AND action_kind = ?
					  AND action_variant_index = ? AND state = ?
					ORDER BY seq DESC LIMIT 1`,
					p.projectID, p.operationID, p.action, v.VariantIndex, string(model.CaptureStateComplete)).Scan(&captureID)
				switch {
				case err == nil:
					targetState := model.ActionStateTerminal
					errorClass := ""
					cap, capErr := loadCaptureTx(ctx, tx, p.projectID, captureID)
					if capErr != nil || (followRedirects && isRedirectCapture(cap)) {
						targetState = model.ActionStateUnresolved
						errorClass = model.ActionErrorUnresolved
					}
					if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 1,
						capture_id = ?, error_class = ?, outcome_json = '', updated_at = ?
						WHERE action_id = ? AND variant_index = ?`,
						targetState, captureID, errorClass, now, p.id, v.VariantIndex); err != nil {
						return report, fmt.Errorf("store: recover variant with capture: %w", err)
					}
					if targetState == model.ActionStateTerminal {
						if v.State == model.ActionStateUnresolved {
							report.UnresolvedRecovered++
						} else {
							report.DispatchingRecovered++
						}
					}
				case errors.Is(err, sql.ErrNoRows):
					errorClass := v.ErrorClass
					if errorClass == "" {
						errorClass = model.ActionErrorUnresolved
					}
					if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, possibly_sent = 1,
						error_class = ?, updated_at = ? WHERE action_id = ? AND variant_index = ?`,
						model.ActionStateUnresolved, errorClass, now, p.id, v.VariantIndex); err != nil {
						return report, fmt.Errorf("store: mark variant unresolved: %w", err)
					}
				default:
					return report, fmt.Errorf("store: find recovery capture: %w", err)
				}
			}
		}
		if err := refreshActionStateTx(ctx, tx, p.id); err != nil {
			return report, err
		}
		updated, ok, err := loadActionByID(ctx, tx, p.id)
		if err != nil {
			return report, err
		}
		if !ok {
			continue
		}
		if wasReserved && updated.State == model.ActionStateTerminal {
			report.ReservedClosed++
		}
		if updated.State == model.ActionStateUnresolved {
			report.RemainingUnresolved++
		}
	}
	return report, nil
}

// AbandonAction closes a non-terminal action (reserved/dispatching/unresolved)
// as abandoned and appends an append-only event in action_audit. It is idempotent
// for an already abandoned action; a terminal action cannot be abandoned.
// Empty projectID searches by global id; actionRef can be the action id or,
// with non-empty projectID, an unambiguous operation_id.
func (s *Store) AbandonAction(ctx context.Context, projectID, actionRef, actor, reason string) (model.ActionRecord, error) {
	if err := s.ensureOpen(); err != nil {
		return model.ActionRecord{}, err
	}
	actionRef = strings.TrimSpace(actionRef)
	if actionRef == "" || len(actionRef) > 128 || strings.ContainsAny(actionRef, "\x00\r\n") {
		return model.ActionRecord{}, fmt.Errorf("%w: invalid action_id", model.ErrInvalidArgument)
	}
	if projectID != "" {
		if err := validateProjectID(projectID); err != nil {
			return model.ActionRecord{}, err
		}
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "operator"
	}
	if len(actor) > 128 {
		actor = actor[:128]
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 1024 {
		reason = reason[:1024]
	}
	var out model.ActionRecord
	err := s.runWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		a, ok, err := loadActionByID(ctx, tx, actionRef)
		if err != nil {
			return err
		}
		if ok && projectID != "" && a.ProjectID != projectID {
			ok = false
		}
		if !ok {
			// Fallback: operation_id (only if unambiguous with the given filter).
			query := "SELECT " + actionColumns + " FROM actions WHERE operation_id = ?"
			args := []any{actionRef}
			if projectID != "" {
				query += " AND project_id = ?"
				args = append(args, projectID)
			}
			query += " ORDER BY id LIMIT 2"
			rows, qerr := tx.QueryContext(ctx, query, args...)
			if qerr != nil {
				return fmt.Errorf("store: find action: %w", qerr)
			}
			var found []model.ActionRecord
			for rows.Next() {
				rec, serr := actionFromScanner(rows)
				if serr != nil {
					rows.Close()
					return fmt.Errorf("store: read action: %w", serr)
				}
				found = append(found, rec)
			}
			if cerr := rows.Close(); cerr != nil {
				return fmt.Errorf("store: read action: %w", cerr)
			}
			if err := rows.Err(); err != nil {
				return fmt.Errorf("store: read action: %w", err)
			}
			switch len(found) {
			case 0:
				return fmt.Errorf("%w: action does not exist", model.ErrNotFound)
			case 1:
				a = found[0]
			default:
				return fmt.Errorf("%w: ambiguous operation_id; use the action id", model.ErrInvalidArgument)
			}
		}
		variants, err := loadActionVariants(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		switch a.State {
		case model.ActionStateAbandoned:
			a.Variants = variants
			out = a
			return nil
		case model.ActionStateExpired:
			return fmt.Errorf("%w: action expired", model.ErrOperationExpired)
		case model.ActionStateTerminal:
			return fmt.Errorf("%w: terminal action cannot be abandoned", model.ErrOperationConflict)
		}
		now := nowUTC()
		completed := now.UnixNano()
		if a.CompletedAt != nil {
			completed = a.CompletedAt.UnixNano()
		}
		if _, err := tx.ExecContext(ctx, `UPDATE actions SET state = ?, error_class = ?,
			completed_at = ?, updated_at = ? WHERE id = ?`,
			model.ActionStateAbandoned, model.ActionErrorAbandoned, completed, now.UnixNano(), a.ID); err != nil {
			return fmt.Errorf("store: abandon action: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, error_class = ?,
			updated_at = ? WHERE action_id = ? AND state IN (?, ?, ?)`,
			model.ActionStateAbandoned, model.ActionErrorAbandoned, now.UnixNano(), a.ID,
			model.ActionStateReserved, model.ActionStateDispatching, model.ActionStateUnresolved); err != nil {
			return fmt.Errorf("store: abandon variants: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO action_audit(action_id, at, actor, event, reason)
			VALUES (?, ?, ?, ?, ?)`,
			a.ID, now.UnixNano(), actor, model.ActionEventAbandon, reason); err != nil {
			return fmt.Errorf("store: audit abandonment: %w", err)
		}
		updated, ok, err := loadActionByID(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: action does not exist after abandonment", model.ErrNotFound)
		}
		variants, err = loadActionVariants(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		updated.Variants = variants
		out = updated
		return nil
	})
	if err != nil {
		return model.ActionRecord{}, err
	}
	return out, nil
}

// expireActionsForCaptureTx keeps an identity tombstone when
// retention deletes a capture referenced by a terminal/abandoned action:
// marks action and variants expired, clears capture_id and outcome_json, and keeps
// project/action/operation_id/command_sha256 (never deletes the identity row).
func expireActionsForCaptureTx(ctx context.Context, tx *sql.Tx, projectID, captureID string, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT a.id FROM actions a
		LEFT JOIN action_variants v ON v.action_id = a.id
		WHERE a.project_id = ? AND (a.capture_id = ? OR v.capture_id = ?)`,
		projectID, captureID, captureID)
	if err != nil {
		return fmt.Errorf("store: find referenced actions: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return fmt.Errorf("store: read referenced action: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("store: read referenced actions: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: read referenced actions: %w", err)
	}
	nowNs := now.UTC().UnixNano()
	for _, id := range ids {
		a, ok, err := loadActionByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		switch a.State {
		case model.ActionStateTerminal, model.ActionStateAbandoned, model.ActionStateExpired:
		default:
			// Active actions should not reach here: retention excludes
			// them. If that happened, their state is left untouched.
			continue
		}
		completed := nowNs
		if a.CompletedAt != nil {
			completed = a.CompletedAt.UnixNano()
		}
		if _, err := tx.ExecContext(ctx, `UPDATE actions SET state = ?, capture_id = '',
			outcome_json = '', error_class = ?, completed_at = ?, updated_at = ? WHERE id = ?`,
			model.ActionStateExpired, model.ActionErrorExpired, completed, nowNs, id); err != nil {
			return fmt.Errorf("store: expire action: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE action_variants SET state = ?, capture_id = '',
			outcome_json = '', error_class = ?, updated_at = ? WHERE action_id = ?`,
			model.ActionStateExpired, model.ActionErrorExpired, nowNs, id); err != nil {
			return fmt.Errorf("store: expire variants: %w", err)
		}
	}
	return nil
}

// countActionAudit is a test/CLI helper to inspect an action's audit
// without exposing sensitive content.
func (s *Store) countActionAudit(ctx context.Context, actionID string) (int64, error) {
	var n int64
	if err := s.rdb.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM action_audit WHERE action_id = ?", actionID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count audit: %w", err)
	}
	return n, nil
}
