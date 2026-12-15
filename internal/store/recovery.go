package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/packetloom/packetloom/internal/model"
)

// recover runs before declaring readiness: it marks active captures as
// interrupted (preserving already confirmed evidence) and removes temporaries
// from a previous run.
func (s *Store) recover(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin recovery: %w", err)
	}
	defer tx.Rollback()

	type activeCapture struct {
		id        string
		projectID string
	}
	captures := make([]activeCapture, 0, 8)
	rows, err := tx.QueryContext(ctx,
		"SELECT id, project_id FROM captures WHERE state = ? ORDER BY seq ASC", string(model.CaptureStateCapturing))
	if err != nil {
		return fmt.Errorf("store: find active captures: %w", err)
	}
	for rows.Next() {
		var c activeCapture
		if err := rows.Scan(&c.id, &c.projectID); err != nil {
			rows.Close()
			return fmt.Errorf("store: read active capture: %w", err)
		}
		captures = append(captures, c)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("store: read active capture: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: read active capture: %w", err)
	}

	// Each capture gets its own commit_seq: the FTS indexer advances a
	// cursor by commit_seq in batches and a value shared by more captures
	// than the batch size would skip the rest. No version is inserted
	// in capture_versions: it only stores superseded states for live snapshots
	// and on startup none exist (they live in memory).
	for _, ac := range captures {
		if err := ensureProjectTx(ctx, tx, ac.projectID); err != nil {
			return err
		}
		version, err := nextCommitSeqTx(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE captures SET state = ?, completed_at = NULL, commit_seq = ? WHERE id = ? AND project_id = ? AND state = ?",
			string(model.CaptureStateInterrupted), version, ac.id, ac.projectID,
			string(model.CaptureStateCapturing)); err != nil {
			return fmt.Errorf("store: mark capture interrupted: %w", err)
		}
	}

	if _, err := recoverActionsTx(ctx, tx); err != nil {
		return fmt.Errorf("store: recover actions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit recovery: %w", err)
	}
	if err := s.cleanupTemporaries(); err != nil {
		return err
	}
	return nil
}

// cleanupTemporaries removes body temporary files. Only the volume
// owner runs this cleanup.
func (s *Store) cleanupTemporaries() error {
	return filepath.WalkDir(s.blobs.root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("store: walk temporaries: %w", err)
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".tmp-") {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) { // #nosec G122 -- owner-locked data directory cleanup
				return fmt.Errorf("store: remove temporary %s: %w", d.Name(), err)
			}
		}
		return nil
	})
}
