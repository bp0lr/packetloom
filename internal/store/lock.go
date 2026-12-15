package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ErrVolumeLocked indicates another process already owns the volume. Startup
// must stop; the writer is never shared across instances.
var ErrVolumeLocked = errors.New("store: volume locked by another owner")

// ownerLock uses SQLite itself as a portable owner lock: it keeps an
// EXCLUSIVE transaction open on an auxiliary file for the entire
// process lifetime. A second process receives SQLITE_BUSY and fails startup.
// The OS releases the lock if the process dies, so no stale locks remain.
type ownerLock struct {
	db   *sql.DB
	conn *sql.Conn

	mu       sync.Mutex
	released bool
	healthy  bool
}

func acquireOwnerLock(ctx context.Context, path string) (*ownerLock, error) {
	registerConnectionHook()
	db, err := sql.Open("sqlite", filepath.ToSlash(path))
	if err != nil {
		return nil, fmt.Errorf("store: open owner lock: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, ownerLockError("lock connection", err)
	}
	fail := func(err error) (*ownerLock, error) {
		_ = conn.Close()
		_ = db.Close()
		return nil, err
	}
	var mode string
	if err := conn.QueryRowContext(ctx, "PRAGMA locking_mode = EXCLUSIVE").Scan(&mode); err != nil {
		return fail(ownerLockError("configure exclusive lock", err))
	}
	if _, err := conn.ExecContext(ctx, "BEGIN EXCLUSIVE"); err != nil {
		return fail(ownerLockError("acquire exclusive lock", err))
	}
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS owner_lock (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		pid INTEGER NOT NULL,
		acquired_at INTEGER NOT NULL
	)`); err != nil {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return fail(ownerLockError("initialize lock", err))
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO owner_lock(id, pid, acquired_at) VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET pid = excluded.pid, acquired_at = excluded.acquired_at`,
		os.Getpid(), time.Now().UTC().UnixNano()); err != nil {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return fail(ownerLockError("register owner", err))
	}
	return &ownerLock{db: db, conn: conn, healthy: true}, nil
}

// ownerLockError translates SQLITE_BUSY/LOCKED from any lock stage
// (including the connection hook, which runs before BEGIN) to the sentinel
// ErrVolumeLocked. Other errors are kept with context.
func ownerLockError(stage string, err error) error {
	if err != nil && isBusy(err) {
		return fmt.Errorf("%w: %s: %v", ErrVolumeLocked, stage, err)
	}
	return fmt.Errorf("store: %s: %w", stage, err)
}

func (l *ownerLock) release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		return nil
	}
	l.released = true
	l.healthy = false
	l.mu.Unlock()

	var errs []error
	if l.conn != nil {
		if _, err := l.conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
			errs = append(errs, fmt.Errorf("store: release lock transaction: %w", err))
		}
		if err := l.conn.Close(); err != nil {
			errs = append(errs, fmt.Errorf("store: close lock connection: %w", err))
		}
	}
	if l.db != nil {
		if err := l.db.Close(); err != nil {
			errs = append(errs, fmt.Errorf("store: close lock DB: %w", err))
		}
	}
	return errors.Join(errs...)
}

// alive reports whether the exclusive transaction is still healthy. It does not retry acquiring
// a lost lock: that requires restarting the process.
func (l *ownerLock) alive() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	released := l.released
	ok := l.healthy
	l.mu.Unlock()
	if released || !ok {
		return false
	}
	var one int
	if err := l.conn.QueryRowContext(context.Background(), "SELECT 1").Scan(&one); err != nil {
		l.mu.Lock()
		l.healthy = false
		l.mu.Unlock()
		return false
	}
	return one == 1
}

func isBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, marker := range []string{"SQLITE_BUSY", "SQLITE_LOCKED", "database is locked"} {
		if containsFold(msg, marker) {
			return true
		}
	}
	return false
}

func containsFold(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(s) < len(substr) {
		return false
	}
	for i := 0; i+len(substr) <= len(s); i++ {
		if equalFoldASCII(s[i:i+len(substr)], substr) {
			return true
		}
	}
	return false
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
