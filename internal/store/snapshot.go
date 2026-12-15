package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// snapshotEntry links an opaque cursor to a commit watermark, a project,
// a filter, and a retention epoch. It has a TTL and bounded resources: an
// expired or evicted cursor returns ErrSnapshotExpired, never a
// silently incomplete page.
type snapshotEntry struct {
	id         string
	projectID  string
	kind       string
	filterHash string
	captureID  string
	watermark  int64
	epoch      int64
	limit      int
	created    time.Time
	expires    time.Time
}

// watermarkEntry remembers that a watermark was recently handed out, so
// ContextBuilder can request the same SnapshotSeq without a cursor.
type watermarkEntry struct {
	epoch   int64
	created time.Time
	expires time.Time
}

type snapshotRegistry struct {
	mu         sync.Mutex
	ttl        time.Duration
	max        int
	entries    map[string]*snapshotEntry
	watermarks map[string]*watermarkEntry
}

func newSnapshotRegistry(ttl time.Duration, max int) *snapshotRegistry {
	return &snapshotRegistry{
		ttl:        ttl,
		max:        max,
		entries:    make(map[string]*snapshotEntry),
		watermarks: make(map[string]*watermarkEntry),
	}
}

func (r *snapshotRegistry) clear() {
	r.mu.Lock()
	r.entries = make(map[string]*snapshotEntry)
	r.watermarks = make(map[string]*watermarkEntry)
	r.mu.Unlock()
}

func (r *snapshotRegistry) now() time.Time { return time.Now().UTC() }

func (r *snapshotRegistry) purgeLocked(now time.Time) {
	for id, e := range r.entries {
		if !now.Before(e.expires) {
			delete(r.entries, id)
		}
	}
	for k, w := range r.watermarks {
		if !now.Before(w.expires) {
			delete(r.watermarks, k)
		}
	}
}

func (r *snapshotRegistry) create(e snapshotEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.purgeLocked(now)
	if e.created.IsZero() {
		e.created = now
	}
	if e.expires.IsZero() {
		e.expires = now.Add(r.ttl)
	}
	if len(r.entries) >= r.max {
		// Bounded eviction of the oldest snapshot. The evicted cursor
		// will return ErrSnapshotExpired explicitly.
		var oldestID string
		var oldest time.Time
		for id, cur := range r.entries {
			if oldestID == "" || cur.created.Before(oldest) {
				oldestID, oldest = id, cur.created
			}
		}
		if oldestID != "" {
			delete(r.entries, oldestID)
		}
	}
	r.entries[e.id] = &e
}

// get returns a copy; the second value is false if the snapshot does not exist or
// expired.
func (r *snapshotRegistry) get(id string) (snapshotEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.purgeLocked(now)
	e, ok := r.entries[id]
	if !ok {
		return snapshotEntry{}, false
	}
	return *e, true
}

func (r *snapshotRegistry) bindWatermark(projectID string, watermark, epoch int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.purgeLocked(now)
	key := watermarkKey(projectID, watermark)
	r.watermarks[key] = &watermarkEntry{epoch: epoch, created: now, expires: now.Add(r.ttl)}
	if len(r.watermarks) > r.max*2 {
		var oldestKey string
		var oldest time.Time
		for k, w := range r.watermarks {
			if oldestKey == "" || w.created.Before(oldest) {
				oldestKey, oldest = k, w.created
			}
		}
		delete(r.watermarks, oldestKey)
	}
}

func (r *snapshotRegistry) watermarkEpoch(projectID string, watermark int64) (int64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.purgeLocked(now)
	w, ok := r.watermarks[watermarkKey(projectID, watermark)]
	if !ok {
		return 0, false
	}
	return w.epoch, true
}

// minLiveWatermark returns the smallest watermark that a live snapshot (cursor or
// reusable snapshot_seq) can still read, from any project. ok is
// false if there is none.
func (r *snapshotRegistry) minLiveWatermark() (min int64, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.purgeLocked(r.now())
	for _, e := range r.entries {
		if !ok || e.watermark < min {
			min, ok = e.watermark, true
		}
	}
	for k := range r.watermarks {
		_, raw, found := strings.Cut(k, "\x00")
		if !found {
			continue
		}
		w, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			continue
		}
		if !ok || w < min {
			min, ok = w, true
		}
	}
	return min, ok
}

func watermarkKey(projectID string, watermark int64) string {
	return projectID + "\x00" + strconv.FormatInt(watermark, 10)
}

// cursorPayload is the opaque representation persisted in the cursor. It only
// identifies the snapshot; project/filter/epoch are validated against the registry.
type cursorPayload struct {
	Version     int    `json:"v"`
	SnapshotID  string `json:"s"`
	LastSeq     int64  `json:"l,omitempty"`
	LastCapture int64  `json:"c,omitempty"`
	LastRule    string `json:"r,omitempty"`
	LastFprint  string `json:"f,omitempty"`
}

func encodeCursor(p cursorPayload) string {
	b, _ := json.Marshal(p)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(raw string) (cursorPayload, error) {
	if raw == "" {
		return cursorPayload{}, fmt.Errorf("%w: cursor empty", model.ErrCursorInvalid)
	}
	if len(raw) > 4096 {
		return cursorPayload{}, fmt.Errorf("%w: cursor too large", model.ErrCursorInvalid)
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return cursorPayload{}, fmt.Errorf("%w: base64", model.ErrCursorInvalid)
	}
	var p cursorPayload
	if err := json.Unmarshal(b, &p); err != nil {
		return cursorPayload{}, fmt.Errorf("%w: json", model.ErrCursorInvalid)
	}
	if p.Version != 1 || p.SnapshotID == "" {
		return cursorPayload{}, fmt.Errorf("%w: version", model.ErrCursorInvalid)
	}
	return p, nil
}

type snapshotRequest struct {
	projectID  string
	kind       string
	filterHash string
	captureID  string
	cursor     string
	// requestedSeq: 0 = current watermark; >0 = existing watermark.
	requestedSeq int64
	limit        int
}

// resolvedSnapshot is the result of resolving filter/cursor within a
// read transaction.
type resolvedSnapshot struct {
	entry      snapshotEntry
	position   cursorPayload
	isNew      bool
	watermark  int64
	epoch      int64
	limit      int
	projectID  string
	kind       string
	filterHash string
	captureID  string
}

// resolveSnapshotTx sets the watermark and validates cursor/filter/epoch. Must
// be called in the same read transaction as the query so that
// retention does not invalidate the page between validation and selection.
func (s *Store) resolveSnapshotTx(ctx context.Context, tx *sql.Tx, req snapshotRequest) (resolvedSnapshot, error) {
	if req.requestedSeq < 0 {
		return resolvedSnapshot{}, fmt.Errorf("%w: negative snapshot_seq", model.ErrInvalidArgument)
	}
	limit, err := normalizePageLimit(req.limit)
	if err != nil {
		return resolvedSnapshot{}, err
	}
	current, err := currentCommitSeq(ctx, tx)
	if err != nil {
		return resolvedSnapshot{}, err
	}
	epoch, err := retentionEpochTx(ctx, tx, req.projectID)
	if err != nil {
		return resolvedSnapshot{}, err
	}

	if req.cursor != "" {
		pos, err := decodeCursor(req.cursor)
		if err != nil {
			return resolvedSnapshot{}, err
		}
		entry, ok := s.snaps.get(pos.SnapshotID)
		if !ok {
			return resolvedSnapshot{}, fmt.Errorf("%w: cursor expired", model.ErrSnapshotExpired)
		}
		if entry.projectID != req.projectID || entry.kind != req.kind ||
			entry.filterHash != req.filterHash || entry.captureID != req.captureID {
			return resolvedSnapshot{}, fmt.Errorf("%w: cursor from another context", model.ErrCursorInvalid)
		}
		if req.requestedSeq != 0 && req.requestedSeq != entry.watermark {
			return resolvedSnapshot{}, fmt.Errorf("%w: snapshot_seq disagrees with cursor", model.ErrCursorInvalid)
		}
		if entry.epoch != epoch {
			return resolvedSnapshot{}, fmt.Errorf("%w: retention invalidated the cursor", model.ErrSnapshotExpired)
		}
		// A valid cursor inherits the snapshot's limit and watermark.
		return resolvedSnapshot{
			entry:      entry,
			position:   pos,
			watermark:  entry.watermark,
			epoch:      epoch,
			limit:      entry.limit,
			projectID:  req.projectID,
			kind:       req.kind,
			filterHash: req.filterHash,
			captureID:  req.captureID,
		}, nil
	}

	watermark := req.requestedSeq
	if watermark == 0 {
		watermark = current
	} else {
		if watermark > current {
			return resolvedSnapshot{}, fmt.Errorf("%w: future snapshot_seq", model.ErrInvalidArgument)
		}
		wmEpoch, ok := s.snaps.watermarkEpoch(req.projectID, watermark)
		if !ok {
			return resolvedSnapshot{}, fmt.Errorf("%w: unknown or expired watermark", model.ErrSnapshotExpired)
		}
		if wmEpoch != epoch {
			return resolvedSnapshot{}, fmt.Errorf("%w: retention invalidated the watermark", model.ErrSnapshotExpired)
		}
	}
	snapshotID, err := newOpaqueID("snap_")
	if err != nil {
		return resolvedSnapshot{}, err
	}
	now := time.Now().UTC()
	entry := snapshotEntry{
		id:         snapshotID,
		projectID:  req.projectID,
		kind:       req.kind,
		filterHash: req.filterHash,
		captureID:  req.captureID,
		watermark:  watermark,
		epoch:      epoch,
		limit:      limit,
		created:    now,
		expires:    now.Add(s.opts.SnapshotTTL),
	}
	return resolvedSnapshot{
		entry:      entry,
		isNew:      true,
		watermark:  watermark,
		epoch:      epoch,
		limit:      limit,
		projectID:  req.projectID,
		kind:       req.kind,
		filterHash: req.filterHash,
		captureID:  req.captureID,
	}, nil
}

// commitSnapshot registers a new snapshot and its watermark only after
// the first page was served successfully.
func (s *Store) commitSnapshot(r resolvedSnapshot) {
	if !r.isNew {
		return
	}
	s.snaps.create(r.entry)
	s.snaps.bindWatermark(r.projectID, r.watermark, r.epoch)
}

func normalizePageLimit(limit int) (int, error) {
	if limit < 0 {
		return 0, fmt.Errorf("%w: negative limit", model.ErrInvalidArgument)
	}
	if limit == 0 {
		return model.DefaultPageLimit, nil
	}
	if limit > model.MaxPageLimit {
		return model.MaxPageLimit, nil
	}
	return limit, nil
}
