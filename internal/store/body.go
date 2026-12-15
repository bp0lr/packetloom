package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

var errBodyWriterClosed = errors.New("store: body writer already finalized")

// blobStore holds the private blob root, effective quota, and accounted
// usage. Files are immutable and addressed by SHA-256; the
// project directory is a hash of projectID to avoid revealing deduplication
// across projects.
type blobStore struct {
	root     string
	capacity int64
	used     atomic.Int64
	pending  atomic.Int64
	mu       sync.Mutex
	pins     map[string]int
}

func newBlobStore(root string, capacity int64) *blobStore {
	return &blobStore{root: root, capacity: capacity, pins: map[string]int{}}
}

func pinKey(projectID, digest string) string { return projectID + "\x00" + digest }

// takePin records an ownership pin per writer. Must be called with mu held.
func (b *blobStore) takePin(projectID, digest string) {
	b.pins[pinKey(projectID, digest)]++
}

// releasePin releases exactly one writer's pin. Must be called with mu held.
func (b *blobStore) releasePin(projectID, digest string) {
	key := pinKey(projectID, digest)
	if n := b.pins[key]; n > 1 {
		b.pins[key] = n - 1
	} else {
		delete(b.pins, key)
	}
}

// pinned reports whether any writer holds the digest. Must be called with mu held.
func (b *blobStore) pinned(projectID, digest string) bool {
	return b.pins[pinKey(projectID, digest)] > 0
}

func (b *blobStore) projectDir(projectID string) string {
	sum := sha256.Sum256([]byte(projectID))
	return filepath.Join(b.root, hex.EncodeToString(sum[:]))
}

func (b *blobStore) finalPath(projectID, digest string) (string, error) {
	if err := validateDigest(digest); err != nil {
		return "", err
	}
	return filepath.Join(b.projectDir(projectID), digest[:2], digest+".blob"), nil
}

func validateDigest(digest string) error {
	if len(digest) != 64 {
		return fmt.Errorf("%w: invalid body digest", model.ErrBodyUnavailable)
	}
	for i := range len(digest) {
		c := digest[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return fmt.Errorf("%w: invalid body digest", model.ErrBodyUnavailable)
		}
	}
	return nil
}

// NewBodyWriter creates a bounded writer with constant memory. The temporary
// file lives in the project's private directory and is only published on
// Finish.
func (s *Store) NewBodyWriter(ctx context.Context, projectID string, maxStoredBytes int64) (model.BodyWriter, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if err := validateProjectID(projectID); err != nil {
		return nil, err
	}
	if maxStoredBytes < 0 {
		return nil, fmt.Errorf("%w: maxStoredBytes must be >= 0 (0 = unlimited)", model.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := s.blobs.projectDir(projectID)
	if err := ensureManagedDir(dir, 0o700); err != nil {
		s.markDegraded(err)
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".tmp-body-*")
	if err != nil {
		s.markDegraded(err)
		return nil, fmt.Errorf("store: create body temporary: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		name := f.Name()
		_ = f.Close()
		_ = os.Remove(name)
		s.markDegraded(err)
		return nil, fmt.Errorf("store: temporary permissions: %w", err)
	}
	return &bodyWriter{
		store:     s,
		projectID: projectID,
		maxStored: maxStoredBytes,
		ctx:       ctx,
		file:      f,
		tmpPath:   f.Name(),
		hasher:    sha256.New(),
	}, nil
}

type bodyWriter struct {
	store     *Store
	projectID string
	maxStored int64
	ctx       context.Context

	mu       sync.Mutex
	file     *os.File
	tmpPath  string
	hasher   hash.Hash
	stored   int64
	observed int64
	ref      model.BodyRef
	failed   error
	finished bool
	pinned   bool
	aborted  bool
	pending  int64
}

func (w *bodyWriter) reservePending(n int64) error {
	if n <= 0 || w.store.blobs.capacity <= 0 {
		return nil
	}
	b := w.store.blobs
	for {
		pending := b.pending.Load()
		used := b.used.Load()
		if used < 0 || pending < 0 || used > b.capacity || pending > b.capacity-used ||
			n > b.capacity-used-pending {
			return fmt.Errorf("%w: blob quota exhausted", model.ErrQuotaExceeded)
		}
		if b.pending.CompareAndSwap(pending, pending+n) {
			w.pending += n
			return nil
		}
	}
}

func (w *bodyWriter) releasePending(n int64) {
	if n <= 0 || w.store.blobs.capacity <= 0 {
		return
	}
	w.store.blobs.pending.Add(-n)
	w.pending -= n
}

func (w *bodyWriter) releaseAllPending() {
	if w.pending > 0 {
		w.releasePending(w.pending)
	}
}

func (w *bodyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed != nil {
		return 0, w.failed
	}
	if w.finished || w.aborted {
		return 0, errBodyWriterClosed
	}
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if int64(len(p)) > (1<<63-1)-w.observed {
		return 0, fmt.Errorf("store: observed bytes exceed int64")
	}
	toStore := int64(len(p))
	if w.maxStored > 0 {
		if remaining := w.maxStored - w.stored; remaining < toStore {
			toStore = remaining
		}
	}
	if toStore > 0 {
		if err := w.reservePending(toStore); err != nil {
			return 0, err
		}
		if err := writeFull(w.file, p[:toStore]); err != nil {
			w.releasePending(toStore)
			w.store.markDegraded(err)
			return 0, fmt.Errorf("store: write body: %w", err)
		}
		_, _ = w.hasher.Write(p[:toStore])
		w.stored += toStore
	}
	w.observed += int64(len(p))
	return len(p), nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func (w *bodyWriter) Finish() (ref model.BodyRef, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.releaseAllPending()
	if w.finished {
		return w.ref, nil
	}
	if w.failed != nil {
		return model.BodyRef{}, w.failed
	}
	if w.aborted {
		return model.BodyRef{}, errBodyWriterClosed
	}
	defer func() {
		if err != nil {
			w.failed = err
		}
	}()
	if w.store.opts.Durability == DurabilityFull {
		if err := w.file.Sync(); err != nil {
			w.store.markDegraded(err)
			return model.BodyRef{}, fmt.Errorf("store: body fsync: %w", err)
		}
	}
	if err := w.file.Close(); err != nil {
		w.store.markDegraded(err)
		return model.BodyRef{}, fmt.Errorf("store: close body: %w", err)
	}
	w.file = nil

	ref = model.BodyRef{
		StoredSHA256:  hex.EncodeToString(w.hasher.Sum(nil)),
		StoredBytes:   w.stored,
		ObservedBytes: w.observed,
		Truncated:     w.observed > w.stored,
	}
	if w.stored == 0 {
		ref.StoredSHA256 = model.SHA256EmptyHex
		if err := os.Remove(w.tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return model.BodyRef{}, fmt.Errorf("store: clean empty temporary: %w", err)
		}
		w.tmpPath = ""
		w.ref = ref
		w.finished = true
		return ref, nil
	}
	if ref.Truncated {
		ref.Reason = model.TruncationReasonMaxStoredBytes
	}

	s := w.store
	s.blobs.mu.Lock()
	defer s.blobs.mu.Unlock()

	finalPath, err := s.blobs.finalPath(w.projectID, ref.StoredSHA256)
	if err != nil {
		return model.BodyRef{}, err
	}
	if err := ensureManagedDir(filepath.Dir(finalPath), 0o700); err != nil {
		s.markDegraded(err)
		return model.BodyRef{}, err
	}
	info, statErr := inspectManagedFile(finalPath)
	existed := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		s.markDegraded(statErr)
		return model.BodyRef{}, fmt.Errorf("store: inspect blob: %w", statErr)
	}
	rowSize, rowExists, err := s.blobRowSize(w.projectID, ref.StoredSHA256)
	if err != nil {
		s.markDegraded(err)
		return model.BodyRef{}, err
	}
	if rowExists && rowSize != ref.StoredBytes {
		_ = os.Remove(w.tmpPath)
		return model.BodyRef{}, fmt.Errorf("%w: blob registered with a different size", model.ErrBodyUnavailable)
	}
	if !rowExists {
		if s.blobs.capacity > 0 {
			if used := s.blobs.used.Load(); used+ref.StoredBytes > s.blobs.capacity {
				_ = os.Remove(w.tmpPath)
				return model.BodyRef{}, fmt.Errorf("%w: blob quota exhausted", model.ErrQuotaExceeded)
			}
		}
	}
	if existed {
		if info.Size() != ref.StoredBytes {
			_ = os.Remove(w.tmpPath)
			return model.BodyRef{}, fmt.Errorf("%w: existing blob with a different size", model.ErrBodyUnavailable)
		}
		if err := os.Remove(w.tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return model.BodyRef{}, fmt.Errorf("store: clean duplicate temporary: %w", err)
		}
		w.tmpPath = ""
	} else {
		if err := os.Rename(w.tmpPath, finalPath); err != nil {
			s.markDegraded(err)
			return model.BodyRef{}, fmt.Errorf("store: publish blob: %w", err)
		}
		w.tmpPath = ""
		// fast: rename is enough to survive process crash; only
		// full syncs the directory.
		if s.opts.Durability == DurabilityFull {
			if err := syncDir(filepath.Dir(finalPath)); err != nil {
				s.markDegraded(err)
				_ = os.Remove(finalPath)
				return model.BodyRef{}, fmt.Errorf("store: fsync blob directory: %w", err)
			}
		}
	}

	registered, err := s.registerBlob(ref.StoredSHA256, w.projectID, ref.StoredBytes)
	if err != nil {
		s.markDegraded(err)
		if !existed {
			_ = os.Remove(finalPath)
		}
		return model.BodyRef{}, err
	}
	if registered {
		s.blobs.used.Add(ref.StoredBytes)
	}
	s.blobs.takePin(w.projectID, ref.StoredSHA256)
	w.pinned = true
	w.ref = ref
	w.finished = true
	return ref, nil
}

func (w *bodyWriter) Abort() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.releaseAllPending()
	if w.finished {
		if w.pinned {
			w.store.blobs.mu.Lock()
			w.store.blobs.releasePin(w.projectID, w.ref.StoredSHA256)
			w.store.blobs.mu.Unlock()
			w.pinned = false
		}
		return nil
	}
	if w.aborted {
		return nil
	}
	w.aborted = true
	var errs []error
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			errs = append(errs, err)
		}
		w.file = nil
	}
	if w.tmpPath != "" {
		if err := os.Remove(w.tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		w.tmpPath = ""
	}
	return errors.Join(errs...)
}

func (s *Store) blobRowSize(projectID, digest string) (int64, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var size int64
	err := s.db.QueryRowContext(ctx,
		"SELECT stored_bytes FROM blobs WHERE project_id = ? AND hash = ?",
		projectID, digest).Scan(&size)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("store: query blob: %w", err)
	}
	return size, true, nil
}

// registerBlob creates the registry row if absent and verifies consistency.
// Returns true if it inserted a new row. Called with blobs.mu held.
func (s *Store) registerBlob(digest, projectID string, size int64) (bool, error) {
	if size == 0 {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var existing int64
	err := s.db.QueryRowContext(ctx,
		"SELECT stored_bytes FROM blobs WHERE project_id = ? AND hash = ?",
		projectID, digest).Scan(&existing)
	switch {
	case err == nil:
		if existing != size {
			return false, fmt.Errorf("%w: blob registered with a different size", model.ErrBodyUnavailable)
		}
		return false, nil
	case !errors.Is(err, sql.ErrNoRows):
		return false, fmt.Errorf("store: query blob: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO blobs(project_id, hash, stored_bytes, ref_count, created_at)
		 VALUES (?, ?, ?, 0, ?) ON CONFLICT(project_id, hash) DO NOTHING`,
		projectID, digest, size, time.Now().UTC().UnixNano())
	if err != nil {
		return false, fmt.Errorf("store: register blob: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: register blob: %w", err)
	}
	if n == 0 {
		// Another connection/process cannot write, but we verify anyway.
		if err := s.db.QueryRowContext(ctx,
			"SELECT stored_bytes FROM blobs WHERE project_id = ? AND hash = ?",
			projectID, digest).Scan(&existing); err != nil {
			return false, fmt.Errorf("store: verify blob: %w", err)
		}
		if existing != size {
			return false, fmt.Errorf("%w: blob registered with a different size", model.ErrBodyUnavailable)
		}
		return false, nil
	}
	return true, nil
}

// openBlob opens a durable blob and verifies size/hash on read. It never returns
// a private path.
func (s *Store) openBlob(projectID string, ref model.BodyRef) (io.ReadCloser, error) {
	if ref.StoredBytes < 0 || ref.ObservedBytes < 0 {
		return nil, fmt.Errorf("%w: invalid BodyRef", model.ErrBodyUnavailable)
	}
	if ref.StoredBytes == 0 {
		if ref.StoredSHA256 != model.SHA256EmptyHex {
			return nil, fmt.Errorf("%w: empty body without canonical digest", model.ErrBodyUnavailable)
		}
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if err := validateManagedDir(s.blobs.projectDir(projectID)); err != nil {
		return nil, fmt.Errorf("%w: %v", model.ErrBodyUnavailable, err)
	}
	path, err := s.blobs.finalPath(projectID, ref.StoredSHA256)
	if err != nil {
		return nil, err
	}
	if err := validateManagedDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("%w: %v", model.ErrBodyUnavailable, err)
	}
	info, err := inspectManagedFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", model.ErrBodyUnavailable, err)
	}
	if info.Size() != ref.StoredBytes {
		return nil, fmt.Errorf("%w: blob size does not match", model.ErrBodyUnavailable)
	}
	f, err := os.Open(path) // #nosec G304 -- blob path derived from validated store layout
	if err != nil {
		return nil, fmt.Errorf("%w: open blob: %v", model.ErrBodyUnavailable, err)
	}
	if info, err = f.Stat(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: stat blob: %v", model.ErrBodyUnavailable, err)
	}
	if info.Size() != ref.StoredBytes {
		_ = f.Close()
		return nil, fmt.Errorf("%w: blob size does not match", model.ErrBodyUnavailable)
	}
	return &verifiedBlob{
		file:     f,
		hasher:   sha256.New(),
		wantSize: ref.StoredBytes,
		wantHash: ref.StoredSHA256,
	}, nil
}

type verifiedBlob struct {
	file     *os.File
	hasher   hash.Hash
	wantSize int64
	wantHash string
	read     int64
	done     bool
}

func (v *verifiedBlob) Read(p []byte) (int, error) {
	if v.done {
		return 0, io.EOF
	}
	n, err := v.file.Read(p)
	if n > 0 {
		_, _ = v.hasher.Write(p[:n])
		v.read += int64(n)
	}
	if errors.Is(err, io.EOF) {
		v.done = true
		if v.read != v.wantSize || hex.EncodeToString(v.hasher.Sum(nil)) != v.wantHash {
			return n, fmt.Errorf("%w: corrupted blob hash or size", model.ErrBodyUnavailable)
		}
		return n, io.EOF
	}
	return n, err
}

func (v *verifiedBlob) Close() error { return v.file.Close() }

// normalizeBodyRef validates and canonicalizes a BodyRef before persisting it.
// Message.Body nil is missing; a BodyRef with 0 stored bytes is an observed
// empty body with SHA256EmptyHex.
func (s *Store) normalizeBodyRef(ctx context.Context, q queryer, projectID string, ref *model.BodyRef) (*model.BodyRef, error) {
	if ref == nil {
		return nil, nil
	}
	out := *ref
	if out.StoredBytes < 0 || out.ObservedBytes < 0 || out.ObservedBytes < out.StoredBytes {
		return nil, fmt.Errorf("%w: BodyRef with invalid bytes", model.ErrInvalidArgument)
	}
	out.Truncated = out.ObservedBytes > out.StoredBytes
	if out.StoredBytes == 0 {
		if out.StoredSHA256 != "" && out.StoredSHA256 != model.SHA256EmptyHex {
			return nil, fmt.Errorf("%w: 0-byte body with inconsistent digest", model.ErrInvalidArgument)
		}
		out.StoredSHA256 = model.SHA256EmptyHex
		return &out, nil
	}
	if err := validateDigest(out.StoredSHA256); err != nil {
		return nil, err
	}
	var stored int64
	err := q.QueryRowContext(ctx,
		"SELECT stored_bytes FROM blobs WHERE project_id = ? AND hash = ?",
		projectID, out.StoredSHA256).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: blob not registered", model.ErrBodyUnavailable)
	}
	if err != nil {
		return nil, fmt.Errorf("store: query blob: %w", err)
	}
	if stored != out.StoredBytes {
		return nil, fmt.Errorf("%w: blob size differs from BodyRef", model.ErrBodyUnavailable)
	}
	if err := validateManagedDir(s.blobs.projectDir(projectID)); err != nil {
		return nil, fmt.Errorf("%w: %v", model.ErrBodyUnavailable, err)
	}
	path, err := s.blobs.finalPath(projectID, out.StoredSHA256)
	if err != nil {
		return nil, err
	}
	if err := validateManagedDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("%w: %v", model.ErrBodyUnavailable, err)
	}
	info, err := inspectManagedFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: blob unavailable: %v", model.ErrBodyUnavailable, err)
	}
	if info.Size() != out.StoredBytes {
		return nil, fmt.Errorf("%w: blob size does not match", model.ErrBodyUnavailable)
	}
	return &out, nil
}

// adjustBodyRefTx increments or decrements the blob refcount.
func adjustBodyRefTx(ctx context.Context, tx *sql.Tx, projectID string, ref *model.BodyRef, delta int) error {
	if ref == nil || ref.StoredBytes == 0 {
		return nil
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE blobs SET ref_count = MAX(ref_count + ?, 0)
		 WHERE project_id = ? AND hash = ? AND stored_bytes = ?`,
		delta, projectID, ref.StoredSHA256, ref.StoredBytes)
	if err != nil {
		return fmt.Errorf("store: adjust refcount: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: adjust refcount: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("%w: blob not registered when referencing", model.ErrBodyUnavailable)
	}
	return nil
}

func bodyRefEqual(a, b *model.BodyRef) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.StoredSHA256 == b.StoredSHA256 && a.StoredBytes == b.StoredBytes
}
