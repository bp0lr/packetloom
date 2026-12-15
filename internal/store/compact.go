package store

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// purgeTerminalCaptureVersionsV2 deletes intermediate versions of terminal
// captures (only ListCaptures reads capture_versions and snapshots live in
// memory, so on startup none need them). It runs inside
// the v2 migration transaction.
func purgeTerminalCaptureVersionsV2(ctx context.Context, tx *sql.Tx) error {
	res, err := tx.ExecContext(ctx, `DELETE FROM capture_versions
		WHERE capture_id IN (SELECT id FROM captures WHERE state != 'capturing')`)
	if err != nil {
		return fmt.Errorf("purge intermediate versions: %w", err)
	}
	purged, _ := res.RowsAffected()
	slog.Info("store: v2 migration complete", "versions_purged", purged)
	return nil
}

// vacuumIfRoom runs checkpoint and VACUUM outside a transaction when there is
// enough free space (≈ DB size). If not, it skips it with a
// WARN: the DB stays correct, just without returning space to disk.
func vacuumIfRoom(ctx context.Context, db *sql.DB, dataDir string) error {
	dbPath := filepath.Join(dataDir, databaseName)
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("store: checkpoint before VACUUM: %w", err)
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		return fmt.Errorf("store: DB size: %w", err)
	}
	if free, known := freeDiskBytes(dataDir); known && free < info.Size()+minFreeDiskBytes {
		slog.Warn("store: VACUUM skipped due to insufficient free space", "db_bytes", info.Size(), "free_bytes", free)
		return nil
	}
	slog.Info("store: VACUUM started", "db_bytes", info.Size())
	if _, err := db.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("store: VACUUM: %w", err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("store: checkpoint after VACUUM: %w", err)
	}
	if after, err := os.Stat(dbPath); err == nil {
		slog.Info("store: VACUUM complete", "db_bytes", after.Size())
	}
	return nil
}
