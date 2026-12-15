package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

const (
	// Each batch holds the single writer (and stalls capture) while it lasts:
	// 200 captures keep that lock well under a second.
	defaultRetentionBatch = 200
	maxRetentionBatch     = 5000
	orphanBlobGrace       = time.Hour
)

// RetentionPolicy defines a retention pass. MaxAge is required; zero Now
// uses the store clock and BatchSize 0 uses 200.
type RetentionPolicy struct {
	MaxAge    time.Duration
	Now       time.Time
	BatchSize int
}

// RetentionReport reports exactly what was deleted. A partial or failed
// retention is never presented as complete.
type RetentionReport struct {
	CapturesDeleted          int64    `json:"captures_deleted"`
	WebSocketMessagesDeleted int64    `json:"websocket_messages_deleted"`
	VersionsPruned           int64    `json:"capture_versions_pruned"`
	BlobsDeleted             int64    `json:"blobs_deleted"`
	BytesFreed               int64    `json:"bytes_freed"`
	Projects                 []string `json:"projects"`
}

// EnforceRetention deletes out-of-retention captures in transactional batches
// and then unreferenced blobs. Any snapshot/cursor of the affected project
// is invalidated with model.ErrSnapshotExpired.
func (s *Store) EnforceRetention(ctx context.Context, policy RetentionPolicy) (RetentionReport, error) {
	if err := s.ensureOpen(); err != nil {
		return RetentionReport{}, err
	}
	if policy.MaxAge <= 0 {
		return RetentionReport{}, fmt.Errorf("%w: MaxAge must be > 0", model.ErrInvalidArgument)
	}
	now := policy.Now
	if now.IsZero() {
		now = s.nowUTC()
	} else {
		now = now.UTC()
	}
	batch := policy.BatchSize
	if batch <= 0 {
		batch = defaultRetentionBatch
	}
	if batch > maxRetentionBatch {
		batch = maxRetentionBatch
	}
	cutoff := now.Add(-policy.MaxAge)
	report := RetentionReport{Projects: []string{}}
	projects := map[string]struct{}{}

	for {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return report, fmt.Errorf("store: begin retention: %w", err)
		}
		deleted, wsCount, touched, err := deleteRetentionBatch(ctx, tx, cutoff, batch)
		if err != nil {
			_ = tx.Rollback()
			return report, err
		}
		if deleted == 0 {
			_ = tx.Rollback()
			break
		}
		if err := tx.Commit(); err != nil {
			return report, fmt.Errorf("store: commit retention: %w", err)
		}
		report.CapturesDeleted += deleted
		report.WebSocketMessagesDeleted += wsCount
		for p := range touched {
			projects[p] = struct{}{}
		}
		if deleted < int64(batch) {
			break
		}
	}

	pruned, err := s.pruneCaptureVersions(ctx, batch)
	report.VersionsPruned = pruned
	if err != nil {
		return report, err
	}
	if err := s.pruneExpiredActionRows(ctx, cutoff); err != nil {
		return report, err
	}

	blobsDeleted, bytesFreed, err := s.collectGarbage(ctx, now.Add(-orphanBlobGrace))
	if err != nil {
		return report, err
	}
	report.BlobsDeleted = blobsDeleted
	report.BytesFreed = bytesFreed
	for p := range projects {
		report.Projects = append(report.Projects, p)
	}
	sort.Strings(report.Projects)
	return report, nil
}

// CollectGarbage deletes unreferenced blobs older than olderThan and
// returns the bytes freed. Zero olderThan uses now - 1h.
func (s *Store) CollectGarbage(ctx context.Context, olderThan time.Time) (int64, error) {
	if err := s.ensureOpen(); err != nil {
		return 0, err
	}
	if olderThan.IsZero() {
		olderThan = s.nowUTC().Add(-orphanBlobGrace)
	}
	_, freed, err := s.collectGarbage(ctx, olderThan)
	return freed, err
}

// pruneCaptureVersions deletes superseded states that no snapshot can read.
//
// A row (capture_id, v) is only read by a watermark W with v <= W < n, where n
// is the commit_seq that superseded it (the next version or captures.commit_seq).
// Every watermark handed out after the commit of n is >= n, so the row
// is disposable when:
//   - n <= the smallest live watermark in the registry (or there is none), and
//   - it was inserted (= n was committed) more than SnapshotTTL ago: a reader that
//     pinned W < n before that commit and has not registered its snapshot yet
//     would have created it already expired.
//
// Without this pruning every HTTP capture leaves a version (its capturing state)
// that would only be read during SnapshotTTL and would live until retention.
func (s *Store) pruneCaptureVersions(ctx context.Context, batch int) (int64, error) {
	cutoff := time.Now().Add(-s.opts.SnapshotTTL).UTC().UnixNano()
	minLive, ok := s.snaps.minLiveWatermark()
	if !ok {
		minLive = math.MaxInt64
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.db.ExecContext(ctx, `DELETE FROM capture_versions
			WHERE (capture_id, version_seq) IN (
				SELECT cv.capture_id, cv.version_seq FROM capture_versions cv
				WHERE cv.created_at < ?
				  AND COALESCE(
				        (SELECT MIN(v2.version_seq) FROM capture_versions v2
				         WHERE v2.capture_id = cv.capture_id AND v2.version_seq > cv.version_seq),
				        (SELECT c.commit_seq FROM captures c WHERE c.id = cv.capture_id)) <= ?
				LIMIT ?)`, cutoff, minLive, batch)
		if err != nil {
			return total, fmt.Errorf("store: prune capture versions: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, fmt.Errorf("store: prune capture versions: %w", err)
		}
		total += n
		if n < int64(batch) {
			return total, nil
		}
	}
}

type deletionTarget struct {
	id        string
	projectID string
	reqBody   *model.BodyRef
	respBody  *model.BodyRef
}

func deleteRetentionBatch(ctx context.Context, tx *sql.Tx, cutoff time.Time, batch int) (int64, int64, map[string]struct{}, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.id, c.project_id, c.request_body, c.response_body
		FROM captures c
		WHERE c.state <> 'capturing'
		  AND COALESCE(c.completed_at, c.started_at) < ?
		  AND NOT EXISTS (
			SELECT 1 FROM actions a
			WHERE a.project_id = c.project_id
			  AND a.state IN ('reserved', 'dispatching', 'unresolved')
			  AND (a.capture_id = c.id
			       OR EXISTS (SELECT 1 FROM action_variants v WHERE v.action_id = a.id AND v.capture_id = c.id)
			       OR (c.action_operation_id != '' AND a.operation_id = c.action_operation_id AND a.action = c.action_kind))
		  )
		ORDER BY c.seq ASC LIMIT ?`, cutoff.UTC().UnixNano(), batch)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("store: select retention: %w", err)
	}
	targets := make([]deletionTarget, 0, batch)
	for rows.Next() {
		var (
			t    deletionTarget
			req  sql.NullString
			resp sql.NullString
		)
		if err := rows.Scan(&t.id, &t.projectID, &req, &resp); err != nil {
			rows.Close()
			return 0, 0, nil, fmt.Errorf("store: read retention: %w", err)
		}
		if t.reqBody, err = decodeBodyRef(req); err != nil {
			rows.Close()
			return 0, 0, nil, err
		}
		if t.respBody, err = decodeBodyRef(resp); err != nil {
			rows.Close()
			return 0, 0, nil, err
		}
		targets = append(targets, t)
	}
	if err := rows.Close(); err != nil {
		return 0, 0, nil, fmt.Errorf("store: read retention: %w", err)
	}
	if err := rows.Err(); err != nil {
		return 0, 0, nil, fmt.Errorf("store: read retention: %w", err)
	}
	if len(targets) == 0 {
		return 0, 0, nil, nil
	}

	var wsCount int64
	touched := map[string]struct{}{}
	for _, t := range targets {
		var ws int64
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM websocket_messages WHERE project_id = ? AND capture_id = ?",
			t.projectID, t.id).Scan(&ws); err != nil {
			return 0, 0, nil, fmt.Errorf("store: count WS: %w", err)
		}
		wsCount += ws

		if err := adjustBodyRefTx(ctx, tx, t.projectID, t.reqBody, -1); err != nil {
			return 0, 0, nil, err
		}
		if err := adjustBodyRefTx(ctx, tx, t.projectID, t.respBody, -1); err != nil {
			return 0, 0, nil, err
		}
		wsRows, err := tx.QueryContext(ctx,
			"SELECT body_hash, body_stored_bytes FROM websocket_messages WHERE project_id = ? AND capture_id = ?",
			t.projectID, t.id)
		if err != nil {
			return 0, 0, nil, fmt.Errorf("store: read WS bodies: %w", err)
		}
		for wsRows.Next() {
			var hash string
			var stored int64
			if err := wsRows.Scan(&hash, &stored); err != nil {
				wsRows.Close()
				return 0, 0, nil, fmt.Errorf("store: read WS body: %w", err)
			}
			if stored > 0 {
				ref := &model.BodyRef{StoredSHA256: hash, StoredBytes: stored}
				if err := adjustBodyRefTx(ctx, tx, t.projectID, ref, -1); err != nil {
					wsRows.Close()
					return 0, 0, nil, err
				}
			}
		}
		if err := wsRows.Close(); err != nil {
			return 0, 0, nil, fmt.Errorf("store: read WS bodies: %w", err)
		}
		if err := wsRows.Err(); err != nil {
			return 0, 0, nil, fmt.Errorf("store: read WS bodies: %w", err)
		}

		if err := expireActionsForCaptureTx(ctx, tx, t.projectID, t.id, nowUTC()); err != nil {
			return 0, 0, nil, err
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM captures WHERE id = ? AND project_id = ?", t.id, t.projectID); err != nil {
			return 0, 0, nil, fmt.Errorf("store: delete retained capture: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO project_state(project_id, retention_epoch)
			VALUES (?, 1)
			ON CONFLICT(project_id) DO UPDATE SET retention_epoch = retention_epoch + 1`,
			t.projectID); err != nil {
			return 0, 0, nil, fmt.Errorf("store: invalidate snapshots: %w", err)
		}
		touched[t.projectID] = struct{}{}
	}
	return int64(len(targets)), wsCount, touched, nil
}

func (s *Store) collectGarbage(ctx context.Context, olderThan time.Time) (int64, int64, error) {
	s.blobs.mu.Lock()
	defer s.blobs.mu.Unlock()

	expected := map[string]struct{}{}
	allRows, err := s.db.QueryContext(ctx, "SELECT project_id, hash FROM blobs")
	if err != nil {
		return 0, 0, fmt.Errorf("store: list blobs: %w", err)
	}
	for allRows.Next() {
		var projectID, hash string
		if err := allRows.Scan(&projectID, &hash); err != nil {
			allRows.Close()
			return 0, 0, fmt.Errorf("store: list blobs: %w", err)
		}
		if path, err := s.blobs.finalPath(projectID, hash); err == nil {
			expected[path] = struct{}{}
		}
	}
	if err := allRows.Close(); err != nil {
		return 0, 0, fmt.Errorf("store: list blobs: %w", err)
	}
	if err := allRows.Err(); err != nil {
		return 0, 0, fmt.Errorf("store: list blobs: %w", err)
	}

	rows, err := s.db.QueryContext(ctx,
		"SELECT project_id, hash, stored_bytes, created_at FROM blobs WHERE ref_count = 0 AND created_at < ?",
		olderThan.UTC().UnixNano())
	if err != nil {
		return 0, 0, fmt.Errorf("store: select orphan blobs: %w", err)
	}
	type candidate struct {
		projectID string
		hash      string
		size      int64
		createdAt int64
	}
	candidates := make([]candidate, 0, 64)
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.projectID, &c.hash, &c.size, &c.createdAt); err != nil {
			rows.Close()
			return 0, 0, fmt.Errorf("store: read orphan blob: %w", err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Close(); err != nil {
		return 0, 0, fmt.Errorf("store: read orphan blob: %w", err)
	}
	if err := rows.Err(); err != nil {
		return 0, 0, fmt.Errorf("store: read orphan blob: %w", err)
	}

	var deleted, freed int64
	var errs []error
	for _, c := range candidates {
		if s.blobs.pinned(c.projectID, c.hash) {
			continue
		}
		if err := validateManagedDir(s.blobs.projectDir(c.projectID)); err != nil {
			errs = append(errs, err)
			continue
		}
		path, err := s.blobs.finalPath(c.projectID, c.hash)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := validateManagedDir(filepath.Dir(path)); err != nil {
			errs = append(errs, err)
			continue
		}
		// The row is deleted first under the blob mutex. Only if this
		// operation wins the race with attach/Finish is unlink performed: the
		// file of a still-referenceable row is never deleted.
		res, err := s.db.ExecContext(ctx,
			"DELETE FROM blobs WHERE project_id = ? AND hash = ? AND ref_count = 0",
			c.projectID, c.hash)
		if err != nil {
			errs = append(errs, fmt.Errorf("store: delete blob record: %w", err))
			continue
		}
		n, err := res.RowsAffected()
		if err != nil {
			errs = append(errs, fmt.Errorf("store: delete blob record: %w", err))
			continue
		}
		if n != 1 {
			continue
		}
		removeErr := os.Remove(path)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			_, restoreErr := s.db.ExecContext(ctx,
				"INSERT INTO blobs(project_id, hash, stored_bytes, ref_count, created_at) VALUES (?, ?, ?, 0, ?)",
				c.projectID, c.hash, c.size, c.createdAt)
			if restoreErr != nil {
				// The row disappeared but the file remains: keep usage
				// conservative (never negative) and report the failure.
				errs = append(errs, fmt.Errorf("store: delete blob and restore row: %v / %w", removeErr, restoreErr))
			} else {
				errs = append(errs, fmt.Errorf("store: delete blob (row restored): %w", removeErr))
			}
			continue
		}
		deleted++
		s.blobs.used.Add(-c.size)
		if removeErr == nil {
			freed += c.size
		}
	}

	// Published .blob files without a row (crash between rename and registration) or
	// old temporaries: owner only, and only after the grace
	// period. The expected set was built earlier under the same mutex.
	cutoff := olderThan.UTC()
	walkErr := filepath.WalkDir(s.blobs.root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.ModTime().Before(cutoff) {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".blob") {
			if _, ok := expected[path]; ok {
				return nil
			}
		} else if !strings.HasPrefix(d.Name(), ".tmp-") {
			return nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) { // #nosec G122 -- owner-locked data directory cleanup
			return err
		}
		deleted++
		freed += info.Size()
		return nil
	})
	if walkErr != nil {
		errs = append(errs, fmt.Errorf("store: sweep orphan blobs: %w", walkErr))
	}
	return deleted, freed, errors.Join(errs...)
}
