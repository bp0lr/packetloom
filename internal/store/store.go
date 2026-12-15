// Package store implements durable persistence for the Packetloom corpus.
//
// A single process owns the volume: Open takes an exclusive lock,
// applies versioned migrations, and recovers state after an abrupt
// termination before declaring readiness. SQLite is used in WAL with
// synchronous=NORMAL (durability "fast", default) or FULL ("full"),
// foreign_keys, and a read pool separate from the single writer.
//
// Bodies are stored as immutable SHA-256-addressed blobs inside
// the project's private directory. Physical paths are never serialized.
// Quota and retention are explicit: traffic is not silently
// discarded, and retention invalidates open snapshots with
// model.ErrSnapshotExpired.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"

	"github.com/packetloom/packetloom/internal/model"
)

const (
	defaultReaderLimit       = 8
	defaultSnapshotTTL       = 5 * time.Minute
	defaultMaxSnapshots      = 4096
	defaultStateReserveBytes = int64(256 << 20)
	minFreeDiskBytes         = int64(64 << 20)
	ownerLockName            = "owner.lock.db"
	databaseName             = "packetloom.db"
	blobsDirName             = "blobs"
	snapshotKindCapture      = "captures"
	snapshotKindWebSocket    = "websocket"
	readinessProbeName       = ".readiness-probe"
	maxPersistedErrorMessage = 1024
)

// Options configures a Store. DataDir and QuotaBytes are required; the
// integrator derives them from internal/config. Snapshot limits are bounded
// to the plan maximums (128 transactions / 8 MiB).
type Options struct {
	// DataDir is Packetloom's exclusive durable volume.
	DataDir string
	// ReaderLimit is the maximum number of concurrent SQLite read connections.
	// <= 0 uses 8.
	ReaderLimit int
	// QuotaBytes is the total declared durable capacity for the corpus.
	// StateReserveBytes is reserved for state/control; blobs use the
	// rest. A value <= 0 is invalid.
	QuotaBytes int64
	// StateReserveBytes is the margin reserved for SQLite/WAL state and
	// control. <= 0 uses 256 MiB.
	StateReserveBytes int64
	// SnapshotTTL is the maximum time a read cursor/snapshot can
	// be reused. <= 0 uses 5 minutes.
	SnapshotTTL time.Duration
	// MaxSnapshots bounds live read snapshots. <= 0 uses 4096.
	MaxSnapshots int
	// Durability chooses the speed/durability trade-off: "fast" (default)
	// uses synchronous=NORMAL in WAL and does not fsync blobs; on a power
	// loss it may lose the last milliseconds of captures, but survives
	// a process crash. "full" keeps synchronous=FULL and fsync of each
	// blob and its directory.
	Durability string
}

// Accepted values of Options.Durability.
const (
	DurabilityFast = "fast"
	DurabilityFull = "full"
)

func (o Options) normalize() (Options, error) {
	if strings.TrimSpace(o.DataDir) == "" {
		return Options{}, fmt.Errorf("%w: empty DataDir", model.ErrInvalidArgument)
	}
	if o.QuotaBytes < 0 {
		return Options{}, fmt.Errorf("%w: QuotaBytes must be >= 0 (0 = unlimited)", model.ErrInvalidArgument)
	}
	if o.StateReserveBytes <= 0 {
		o.StateReserveBytes = defaultStateReserveBytes
	}
	if o.QuotaBytes > 0 && o.QuotaBytes <= o.StateReserveBytes {
		return Options{}, fmt.Errorf("%w: QuotaBytes must exceed StateReserveBytes", model.ErrInvalidArgument)
	}
	if o.ReaderLimit <= 0 {
		o.ReaderLimit = defaultReaderLimit
	}
	if o.SnapshotTTL <= 0 {
		o.SnapshotTTL = defaultSnapshotTTL
	}
	if o.MaxSnapshots <= 0 {
		o.MaxSnapshots = defaultMaxSnapshots
	}
	switch strings.ToLower(strings.TrimSpace(o.Durability)) {
	case "", DurabilityFast:
		o.Durability = DurabilityFast
	case DurabilityFull:
		o.Durability = DurabilityFull
	default:
		return Options{}, fmt.Errorf("%w: invalid durability %q (fast|full)", model.ErrInvalidArgument, o.Durability)
	}
	abs, err := filepath.Abs(o.DataDir)
	if err != nil {
		return Options{}, fmt.Errorf("store: resolve DataDir: %w", err)
	}
	o.DataDir = abs
	return o, nil
}

// Store implements model.Store. It is the single owner/writer of the volume.
type Store struct {
	opts  Options
	db    *sql.DB // writer, MaxOpenConns(1)
	rdb   *sql.DB // concurrent readers
	lock  *ownerLock
	blobs *blobStore
	snaps *snapshotRegistry

	closeOnce sync.Once
	closeErr  error
	closed    atomic.Bool

	degradedMu sync.Mutex
	degraded   error

	// now allows deterministic retention tests; nil uses time.Now.
	now func() time.Time

	// Free-space cache for admission (see cachedFreeDisk).
	diskAt    atomic.Int64
	diskFree  atomic.Int64
	diskKnown atomic.Bool

	// metrics accumulates capture commit latency for /metrics.
	metrics storeMetrics

	// FTS indexer (see fts.go).
	ftsOnce sync.Once
	ftsSt   *ftsState

	// gw is the grouped hot-path writer (see writer.go).
	gw *groupWriter
}

var (
	connHookOnce sync.Once
	_            model.Store = (*Store)(nil)
)

// registerConnectionHook configures each new SQLite connection. journal_mode=WAL
// is set once on the writer because it persists in the file; synchronous
// is per connection and arrives via the DSN (`_synchronous`), because the hook is
// process-global and does not know the store Options.
func registerConnectionHook() {
	connHookOnce.Do(func() {
		sqlite.RegisterConnectionHook(func(ctx sqlite.ExecQuerierContext, dsn string) error {
			for _, pragma := range []string{
				"PRAGMA busy_timeout = 5000",
				"PRAGMA foreign_keys = ON",
				"PRAGMA temp_store = MEMORY",
				// mmap shares the OS page cache between connections (it does not
				// cost memory per connection) and avoids copies on reads.
				"PRAGMA mmap_size = 268435456",
			} {
				if _, err := ctx.ExecContext(context.Background(), pragma, nil); err != nil {
					return fmt.Errorf("store: init %q: %w", pragma, err)
				}
			}
			return nil
		})
	})
}

// Open opens the volume, takes the owner lock, applies migrations, and
// recovers active captures and expired leases. An error closes every
// partially acquired resource; readiness is never declared before completing.
func Open(ctx context.Context, opts Options) (*Store, error) {
	opts, err := opts.normalize()
	if err != nil {
		return nil, err
	}
	if err := ensureManagedDir(opts.DataDir, 0o700); err != nil {
		return nil, err
	}
	blobRoot := filepath.Join(opts.DataDir, blobsDirName)
	if err := ensureManagedDir(blobRoot, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(opts.DataDir, ownerLockName)
	if _, err := ensureManagedFile(lockPath); err != nil {
		return nil, err
	}

	registerConnectionHook()

	lock, err := acquireOwnerLock(ctx, lockPath)
	if err != nil {
		return nil, err
	}

	capacity := int64(0)
	if opts.QuotaBytes > 0 {
		capacity = opts.QuotaBytes - opts.StateReserveBytes
	}
	s := &Store{
		opts:  opts,
		lock:  lock,
		now:   time.Now,
		blobs: newBlobStore(blobRoot, capacity),
		snaps: newSnapshotRegistry(opts.SnapshotTTL, opts.MaxSnapshots),
	}
	cleanup := func() {
		if s.rdb != nil {
			_ = s.rdb.Close()
		}
		if s.db != nil {
			_ = s.db.Close()
		}
		if s.lock != nil {
			_ = s.lock.release()
		}
	}

	dbPath := filepath.Join(opts.DataDir, databaseName)
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if _, err := ensureManagedFile(path); err != nil {
			cleanup()
			return nil, err
		}
	}
	dsn := filepath.ToSlash(dbPath)
	if opts.Durability == DurabilityFull {
		dsn += "?_synchronous=FULL"
	} else {
		dsn += "?_synchronous=NORMAL"
	}
	// The single writer has a large cache (64 MiB) and less frequent
	// checkpoints: it is the concurrent capture bottleneck.
	writerDSN := dsn + "&_pragma=cache_size(-65536)&_pragma=wal_autocheckpoint(4000)"
	db, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("store: open SQLite writer: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		cleanup()
		return nil, fmt.Errorf("store: ping SQLite writer: %w", err)
	}
	s.db = db

	var journalMode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&journalMode); err != nil {
		cleanup()
		return nil, fmt.Errorf("store: enable WAL: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		cleanup()
		return nil, fmt.Errorf("store: WAL unavailable (mode %q)", journalMode)
	}
	var syncMode int
	if err := db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&syncMode); err != nil {
		cleanup()
		return nil, fmt.Errorf("store: verify synchronous: %w", err)
	}
	wantSync := 1 // NORMAL
	if opts.Durability == DurabilityFull {
		wantSync = 2 // FULL
	}
	if syncMode != wantSync {
		cleanup()
		return nil, fmt.Errorf("store: synchronous %d does not match durability %q", syncMode, opts.Durability)
	}
	var fk int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		cleanup()
		return nil, fmt.Errorf("store: verify foreign_keys: %w", err)
	}
	if fk != 1 {
		cleanup()
		return nil, fmt.Errorf("store: foreign_keys disabled")
	}

	compacted, err := migrate(ctx, db)
	if err != nil {
		cleanup()
		return nil, err
	}
	if compacted {
		if err := vacuumIfRoom(ctx, db, opts.DataDir); err != nil {
			cleanup()
			return nil, err
		}
	}
	if err := ensureSupportIndexes(ctx, db); err != nil {
		cleanup()
		return nil, err
	}

	rdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("store: open SQLite reader: %w", err)
	}
	rdb.SetMaxOpenConns(opts.ReaderLimit)
	rdb.SetMaxIdleConns(opts.ReaderLimit)
	rdb.SetConnMaxLifetime(0)
	if err := rdb.PingContext(ctx); err != nil {
		_ = rdb.Close()
		cleanup()
		return nil, fmt.Errorf("store: ping SQLite reader: %w", err)
	}
	s.rdb = rdb

	used, err := loadBlobUsage(ctx, db)
	if err != nil {
		cleanup()
		return nil, err
	}
	s.blobs.used.Store(used)

	if err := s.recover(ctx); err != nil {
		cleanup()
		return nil, err
	}
	// On startup there are no live writers: every unreferenced blob or file
	// without a row is orphaned and can be reclaimed immediately.
	if _, _, err := s.collectGarbage(ctx, s.nowUTC()); err != nil {
		cleanup()
		return nil, fmt.Errorf("store: clean orphan blobs: %w", err)
	}
	s.startWriter()
	return s, nil
}

// Close stops admission, checkpoints the WAL, closes connections, and
// releases the owner lock. It is idempotent.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		// Drain the grouped writer before marking closed: queued work
		// (e.g. Finalize of admitted captures) is committed.
		s.stopWriter()
		s.closed.Store(true)
		var errs []error
		if s.snaps != nil {
			s.snaps.clear()
		}
		if s.db != nil {
			if _, err := s.db.ExecContext(context.Background(), "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				errs = append(errs, fmt.Errorf("store: checkpoint WAL: %w", err))
			}
		}
		if s.rdb != nil {
			if err := s.rdb.Close(); err != nil {
				errs = append(errs, fmt.Errorf("store: close readers: %w", err))
			}
		}
		if s.db != nil {
			if err := s.db.Close(); err != nil {
				errs = append(errs, fmt.Errorf("store: close writer: %w", err))
			}
		}
		if s.lock != nil {
			if err := s.lock.release(); err != nil {
				errs = append(errs, fmt.Errorf("store: release lock: %w", err))
			}
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// Stats reports usage and capacity. It exposes no internal paths or content.
func (s *Store) Stats(ctx context.Context) (model.StoreStats, error) {
	var st model.StoreStats
	if err := s.ensureOpen(); err != nil {
		return st, err
	}
	st.QuotaBytes = s.opts.QuotaBytes
	var err error
	if st.Captures, err = countRows(ctx, s.rdb, "SELECT COUNT(*) FROM captures"); err != nil {
		return st, err
	}
	if err := s.rdb.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(stored_bytes), 0) FROM blobs").Scan(&st.BodyBlobs, &st.BytesOnDisk); err != nil {
		return st, fmt.Errorf("store: blob stats: %w", err)
	}
	var oldest sql.NullInt64
	if err := s.rdb.QueryRowContext(ctx, "SELECT MIN(started_at) FROM captures").Scan(&oldest); err != nil {
		return st, fmt.Errorf("store: age stats: %w", err)
	}
	if oldest.Valid {
		t := time.Unix(0, oldest.Int64).UTC()
		st.OldestCapture = &t
	}
	return st, nil
}

// Ready verifies that persistence and admission are operational. It propagates
// real errors: it does not hide a read-only volume, exhausted quota, or lost
// lock.
func (s *Store) Ready(ctx context.Context) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("store: writer unavailable: %w", err)
	}
	if err := s.rdb.PingContext(ctx); err != nil {
		return fmt.Errorf("store: readers unavailable: %w", err)
	}
	var version int
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&version); err != nil {
		return fmt.Errorf("store: schema not verifiable: %w", err)
	}
	if version != latestSchemaVersion() {
		return fmt.Errorf("store: schema %d does not match %d", version, latestSchemaVersion())
	}
	if !s.lock.alive() {
		return fmt.Errorf("store: owner lock lost")
	}
	// A previous persistence failure degrades readiness until a real write
	// test on the volume works again.
	s.degradedMu.Lock()
	deg := s.degraded
	s.degradedMu.Unlock()
	if deg != nil {
		if err := probeWritable(ctx, s.opts.DataDir); err != nil {
			return fmt.Errorf("store: degraded persistence (%v): %w", deg, err)
		}
		s.degradedMu.Lock()
		s.degraded = nil
		s.degradedMu.Unlock()
	}
	if s.blobs.capacity > 0 {
		used := s.blobs.used.Load()
		pending := s.blobs.pending.Load()
		if used >= s.blobs.capacity || pending > s.blobs.capacity-used {
			return fmt.Errorf("%w: corpus full (%d/%d bytes)", model.ErrQuotaExceeded, used, s.blobs.capacity)
		}
	}
	if free, known := freeDiskBytes(s.opts.DataDir); known {
		if free < minFreeDiskBytes {
			return fmt.Errorf("%w: insufficient free disk (%d bytes)", model.ErrQuotaExceeded, free)
		}
	}
	if err := probeWritable(ctx, s.opts.DataDir); err != nil {
		return fmt.Errorf("store: volume not writable: %w", err)
	}
	return nil
}

func (s *Store) nowUTC() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) ensureOpen() error {
	if s == nil || s.closed.Load() {
		return fmt.Errorf("store: closed")
	}
	return nil
}

func (s *Store) markDegraded(err error) {
	if err == nil {
		return
	}
	s.degradedMu.Lock()
	s.degraded = err
	s.degradedMu.Unlock()
}

func countRows(ctx context.Context, q *sql.DB, query string) (int64, error) {
	var n int64
	if err := q.QueryRowContext(ctx, query).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: %s: %w", query, err)
	}
	return n, nil
}

func probeWritable(ctx context.Context, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, readinessProbeName+"-*")
	if err != nil {
		return err
	}
	name := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(name)
	}
	if _, err := f.Write([]byte("packetloom-readiness")); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}

// currentCommitSeq reads the durable commit watermark.
func currentCommitSeq(ctx context.Context, q queryer) (int64, error) {
	var v int64
	if err := q.QueryRowContext(ctx, "SELECT int_value FROM store_meta WHERE name = 'commit_seq'").Scan(&v); err != nil {
		return 0, fmt.Errorf("store: read watermark: %w", err)
	}
	return v, nil
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// nextCommitSeqTx increments the watermark within the transaction. It is global
// (all projects) and monotonic; snapshot_seq uses it as an opaque boundary.
func nextCommitSeqTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var v int64
	err := tx.QueryRowContext(ctx,
		"UPDATE store_meta SET int_value = int_value + 1 WHERE name = 'commit_seq' RETURNING int_value").Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("store: store_meta without commit_seq")
	}
	if err != nil {
		return 0, fmt.Errorf("store: advance watermark: %w", err)
	}
	return v, nil
}

// retentionEpochTx reads the project's retention epoch.
func retentionEpochTx(ctx context.Context, q queryer, projectID string) (int64, error) {
	var epoch int64
	err := q.QueryRowContext(ctx,
		"SELECT COALESCE((SELECT retention_epoch FROM project_state WHERE project_id = ?), 0)", projectID).Scan(&epoch)
	if err != nil {
		return 0, fmt.Errorf("store: read retention epoch: %w", err)
	}
	return epoch, nil
}

func ensureProjectTx(ctx context.Context, tx *sql.Tx, projectID string) error {
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO project_state(project_id, retention_epoch) VALUES(?, 0) ON CONFLICT(project_id) DO NOTHING",
		projectID); err != nil {
		return fmt.Errorf("store: register project: %w", err)
	}
	return nil
}
