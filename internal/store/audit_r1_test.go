package store

import (
	"context"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// Regression: recovery assigned ONE commit_seq to all interrupted
// captures; the FTS indexer (cursor by commit_seq in ftsBatch
// batches) skipped those that did not fit in the first batch.
func TestRecoveryGivesDistinctCommitSeqSoIndexerSeesAll(t *testing.T) {
	ctx := context.Background()
	opts := Options{DataDir: t.TempDir(), ReaderLimit: 2, QuotaBytes: 8 << 20, StateReserveBytes: 64 << 10}
	s, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	const n = ftsBatch + 5
	for i := 0; i < n; i++ {
		if _, err := s.BeginCapture(ctx, newHTTPCapture("p", "http://example.test/live", time.Now())); err != nil {
			t.Fatalf("Begin %d: %v", i, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	var distinct, versions int
	if err := s2.rdb.QueryRow("SELECT COUNT(DISTINCT commit_seq) FROM captures WHERE state = 'interrupted'").Scan(&distinct); err != nil {
		t.Fatal(err)
	}
	if distinct != n {
		t.Fatalf("distinct commit_seq after recovery = %d, want %d", distinct, n)
	}
	if err := s2.rdb.QueryRow("SELECT COUNT(*) FROM capture_versions").Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 0 {
		t.Fatalf("recovery left %d capture_versions rows; no snapshot can read them", versions)
	}
	for {
		got, err := s2.indexBatch(ctx, 1<<10)
		if err != nil {
			t.Fatalf("indexBatch: %v", err)
		}
		if got == 0 {
			break
		}
	}
	var indexed int
	if err := s2.rdb.QueryRow("SELECT COUNT(*) FROM capture_fts_map").Scan(&indexed); err != nil {
		t.Fatal(err)
	}
	if indexed != n {
		t.Fatalf("indexed %d captures, want %d", indexed, n)
	}
}

// Regression: capture_versions grew one row per HTTP capture (its capturing
// state) until retention even though no snapshot could read it.
func TestPruneCaptureVersionsRespectsLiveSnapshots(t *testing.T) {
	ctx := context.Background()
	ttl := 30 * time.Millisecond
	s := openTestStore(t, 1<<30, func(o *Options) { o.SnapshotTTL = ttl })

	c, err := s.BeginCapture(ctx, newHTTPCapture("p", "http://h.test/x", time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.ListCaptures(ctx, "p", model.CaptureFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	finishComplete(t, s, c, 200, time.Now())

	// Keep the watermark prior to Finalize alive (like an agent that
	// reuses snapshot_seq) beyond the grace period.
	s.snaps.mu.Lock()
	s.snaps.watermarks[watermarkKey("p", first.SnapshotSeq)].expires = time.Now().Add(time.Hour)
	s.snaps.mu.Unlock()
	time.Sleep(2 * ttl)

	pruned, err := s.pruneCaptureVersions(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 0 {
		t.Fatalf("pruned %d versions still readable by a live watermark", pruned)
	}
	again, err := s.ListCaptures(ctx, "p", model.CaptureFilter{Limit: 10, SnapshotSeq: first.SnapshotSeq})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Items) != 1 || again.Items[0].State != model.CaptureStateCapturing {
		t.Fatalf("snapshot view after prune = %+v", again.Items)
	}

	s.snaps.clear()
	pruned, err = s.pruneCaptureVersions(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 1 {
		t.Fatalf("pruned = %d, want 1 once no snapshot can read it", pruned)
	}
}

// A recently superseded version is not pruned even if there are no registered
// snapshots: an in-flight reader may have pinned an earlier watermark.
func TestPruneCaptureVersionsKeepsRecentRows(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 1<<30, func(o *Options) { o.SnapshotTTL = time.Hour })
	c, err := s.BeginCapture(ctx, newHTTPCapture("p", "http://h.test/x", time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	finishComplete(t, s, c, 200, time.Now())
	pruned, err := s.pruneCaptureVersions(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 0 {
		t.Fatalf("pruned %d rows inside the grace window", pruned)
	}
}

// Regression: branch B (captures changed after the watermark) filtered
// content_type/header against capture_headers, which has CURRENT headers;
// a version without a response at the watermark appeared by filtering on a
// Content-Type that only arrived later.
func TestSnapshotHeaderFiltersUseVersionedHeaders(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 1<<30, nil)
	c, err := s.BeginCapture(ctx, newHTTPCapture("p", "http://h.test/x", time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.ListCaptures(ctx, "p", model.CaptureFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	c.State = model.CaptureStateComplete
	now := time.Now()
	c.CompletedAt = &now
	c.Response = &model.Response{
		Message: model.Message{Protocol: "HTTP/1.1", HeadersComplete: true,
			Headers: []model.Header{{Name: "Content-Type", Value: "application/json"}}},
		Status: 200,
	}
	if err := s.FinalizeCapture(ctx, c); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		q    model.CaptureQuery
		want int
	}{
		{"content_type_only_after", model.CaptureQuery{ContentType: "application/json"}, 0},
		{"response_header_only_after", model.CaptureQuery{Header: "content-type"}, 0},
		{"request_header_at_watermark", model.CaptureQuery{Header: "accept:*/*"}, 1},
	}
	for _, tc := range cases {
		page, err := s.ListCaptures(ctx, "p", model.CaptureFilter{Limit: 10, SnapshotSeq: first.SnapshotSeq, CaptureQuery: tc.q})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(page.Items) != tc.want {
			t.Fatalf("%s: got %d items, want %d", tc.name, len(page.Items), tc.want)
		}
	}
	// At the current watermark (branch A) the response does count.
	page, err := s.ListCaptures(ctx, "p", model.CaptureFilter{Limit: 10, CaptureQuery: model.CaptureQuery{ContentType: "application/json"}})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("current view: %d items err=%v", len(page.Items), err)
	}
}

// Retention also deletes the FTS index (cascade to the map + trigger on the
// contentless table) and archived versions.
func TestRetentionPurgesFTSAndVersions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 1<<30, nil)
	old := time.Now().Add(-48 * time.Hour)
	c, err := s.BeginCapture(ctx, newHTTPCapture("p", "http://h.test/needle-path", old))
	if err != nil {
		t.Fatal(err)
	}
	finishComplete(t, s, c, 200, old)
	for {
		n, err := s.indexBatch(ctx, 1<<10)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	if hits, _, err := s.Search(ctx, "p", model.SearchQuery{Q: "needle"}); err != nil || len(hits) != 1 {
		t.Fatalf("pre-retention search: %d hits err=%v", len(hits), err)
	}
	if _, err := s.EnforceRetention(ctx, RetentionPolicy{MaxAge: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for table, q := range map[string]string{
		"capture_fts_map":     "SELECT COUNT(*) FROM capture_fts_map",
		"capture_fts_docsize": "SELECT COUNT(*) FROM capture_fts_docsize",
		"capture_versions":    "SELECT COUNT(*) FROM capture_versions",
	} {
		var n int
		if err := s.rdb.QueryRow(q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if n != 0 {
			t.Fatalf("%s rows after retention = %d", table, n)
		}
	}
	if hits, _, err := s.Search(ctx, "p", model.SearchQuery{Q: "needle"}); err != nil || len(hits) != 0 {
		t.Fatalf("post-retention search: %d hits err=%v", len(hits), err)
	}
}
