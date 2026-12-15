package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

func openTestStore(t *testing.T, projectQuota int64, mutate func(*Options)) *Store {
	t.Helper()
	opts := Options{
		DataDir:           t.TempDir(),
		ReaderLimit:       2,
		QuotaBytes:        projectQuota,
		StateReserveBytes: 64 << 10,
	}
	if mutate != nil {
		mutate(&opts)
	}
	s, err := Open(context.Background(), opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newHTTPCapture(projectID, url string, started time.Time) model.Capture {
	return model.Capture{
		ProjectID:   projectID,
		AgentID:     "agent-" + projectID,
		StartedAt:   started,
		State:       model.CaptureStateCapturing,
		Protocol:    model.ProtocolHTTP,
		Destination: "example.test:80",
		Request: model.Request{
			Message: model.Message{
				Protocol:        "HTTP/1.1",
				HeadersComplete: true,
				Headers:         []model.Header{{Name: "Accept", Value: "*/*"}},
			},
			Method: "GET",
			URL:    url,
		},
		Source: model.Producer{Name: model.SourcePacketloomCapture, Version: "test"},
	}
}

func finishComplete(t *testing.T, s *Store, capture model.Capture, status int, completed time.Time) {
	t.Helper()
	capture.State = model.CaptureStateComplete
	capture.CompletedAt = &completed
	if status != 0 {
		capture.Response = &model.Response{
			Message: model.Message{
				Protocol:        "HTTP/1.1",
				HeadersComplete: true,
				Headers:         []model.Header{{Name: "Content-Type", Value: "text/plain"}},
			},
			Status: status,
		}
	}
	if err := s.FinalizeCapture(context.Background(), capture); err != nil {
		t.Fatalf("FinalizeCapture: %v", err)
	}
}

func attachRequestBody(t *testing.T, s *Store, capture model.Capture, data []byte, maxStored int64, contentType string) model.BodyRef {
	t.Helper()
	bw, err := s.NewBodyWriter(context.Background(), capture.ProjectID, maxStored)
	if err != nil {
		t.Fatalf("NewBodyWriter: %v", err)
	}
	if len(data) > 0 {
		if _, err := bw.Write(data); err != nil {
			t.Fatalf("Write body: %v", err)
		}
	}
	ref, err := bw.Finish()
	if err != nil {
		t.Fatalf("Finish body: %v", err)
	}
	ref.ContentType = contentType
	capture.Request.Body = &ref
	if err := s.UpdateCapture(context.Background(), capture); err != nil {
		t.Fatalf("UpdateCapture(body): %v", err)
	}
	if err := bw.Abort(); err != nil {
		t.Fatalf("Abort after durable attach: %v", err)
	}
	return ref
}

func TestCapturePersistenceAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := Options{DataDir: dir, ReaderLimit: 2, QuotaBytes: 8 << 20, StateReserveBytes: 64 << 10}
	s, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	capture, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/a", time.Now().UTC()))
	if err != nil {
		t.Fatalf("BeginCapture: %v", err)
	}
	want := []byte("hello durable")
	ref := attachRequestBody(t, s, capture, want, 4096, "text/plain")
	finishComplete(t, s, capture, 200, time.Now().UTC())
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	got, err := s2.GetCapture(ctx, "proj-a", capture.ID)
	if err != nil {
		t.Fatalf("GetCapture: %v", err)
	}
	if got.ID != capture.ID || got.Sequence != capture.Sequence || got.State != model.CaptureStateComplete {
		t.Fatalf("capture altered after restart: %+v", got)
	}
	rc, bodyRef, err := s2.OpenBody(ctx, "proj-a", capture.ID, model.BodySideRequest)
	if err != nil {
		t.Fatalf("OpenBody: %v", err)
	}
	defer rc.Close()
	body, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll body: %v", err)
	}
	if !bytes.Equal(body, want) || bodyRef.StoredSHA256 != ref.StoredSHA256 {
		t.Fatalf("body distinto: %q ref=%+v", body, bodyRef)
	}
	stats, err := s2.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Captures != 1 || stats.BodyBlobs != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestSecondOwnerIsRejected(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := Options{DataDir: dir, ReaderLimit: 1, QuotaBytes: 8 << 20, StateReserveBytes: 64 << 10}
	s, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	if _, err := Open(ctx, opts); !errors.Is(err, ErrVolumeLocked) {
		t.Fatalf("second Open = %v, expected ErrVolumeLocked", err)
	}
}

func TestRecoveryMarksCapturingAsInterrupted(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := Options{DataDir: dir, ReaderLimit: 1, QuotaBytes: 8 << 20, StateReserveBytes: 64 << 10}
	s, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	capture, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/live", time.Now().UTC()))
	if err != nil {
		t.Fatalf("BeginCapture: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	got, err := s2.GetCapture(ctx, "proj-a", capture.ID)
	if err != nil {
		t.Fatalf("GetCapture: %v", err)
	}
	if got.State != model.CaptureStateInterrupted {
		t.Fatalf("state after recovery = %q", got.State)
	}
}

func TestProjectIsolation(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	a, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/a", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin A: %v", err)
	}
	attachRequestBody(t, s, a, []byte("secret-a"), 4096, "text/plain")
	finishComplete(t, s, a, 200, time.Now().UTC())

	b, err := s.BeginCapture(ctx, newHTTPCapture("proj-b", "http://example.test/b", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin B: %v", err)
	}
	finishComplete(t, s, b, 200, time.Now().UTC())

	if _, err := s.GetCapture(ctx, "proj-b", a.ID); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("GetCapture cruzado = %v", err)
	}
	if _, _, err := s.OpenBody(ctx, "proj-b", a.ID, model.BodySideRequest); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("OpenBody cruzado = %v", err)
	}
	pageA, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{})
	if err != nil {
		t.Fatalf("ListCaptures A: %v", err)
	}
	for _, item := range pageA.Items {
		if item.ProjectID != "proj-a" {
			t.Fatalf("row from another project in list: %+v", item)
		}
	}
	pageB, err := s.ListCaptures(ctx, "proj-b", model.CaptureFilter{})
	if err != nil {
		t.Fatalf("ListCaptures B: %v", err)
	}
	for _, item := range pageB.Items {
		if item.ProjectID != "proj-b" {
			t.Fatalf("row from another project in list: %+v", item)
		}
	}
}

func TestStablePaginationAndCursorBinding(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 5; i++ {
		c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/p", base.Add(time.Duration(i)*time.Second)))
		if err != nil {
			t.Fatalf("Begin %d: %v", i, err)
		}
		finishComplete(t, s, c, 0, base.Add(time.Duration(i)*time.Second))
	}
	first, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Limit: 2})
	if err != nil {
		t.Fatalf("ListCaptures first: %v", err)
	}
	if len(first.Items) != 2 || first.NextCursor == "" {
		t.Fatalf("unexpected first page: %+v", first)
	}
	// A later insert must not appear in the open snapshot.
	late, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/late", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin late: %v", err)
	}
	finishComplete(t, s, late, 0, time.Now().UTC())

	seen := map[string]bool{}
	for _, it := range first.Items {
		seen[it.ID] = true
	}
	cursor := first.NextCursor
	for cursor != "" {
		page, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Limit: 99, Cursor: cursor})
		if err != nil {
			t.Fatalf("ListCaptures cursor: %v", err)
		}
		for _, it := range page.Items {
			if it.ID == late.ID {
				t.Fatalf("later insert appeared in open snapshot")
			}
			if seen[it.ID] {
				t.Fatalf("duplicate row in pagination: %s", it.ID)
			}
			seen[it.ID] = true
		}
		cursor = page.NextCursor
	}
	if len(seen) != 5 {
		t.Fatalf("rows seen = %d, expected 5", len(seen))
	}

	// Reopening the same watermark without cursor returns the same set.
	reopened, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{
		CaptureQuery: model.CaptureQuery{CaptureID: first.Items[0].ID},
		SnapshotSeq:  first.SnapshotSeq,
		Limit:        1,
	})
	if err != nil {
		t.Fatalf("ListCaptures by SnapshotSeq: %v", err)
	}
	if len(reopened.Items) != 1 || reopened.Items[0].ID != first.Items[0].ID {
		t.Fatalf("watermark reabierto distinto: %+v", reopened)
	}

	if _, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{CaptureQuery: model.CaptureQuery{Host: "other.test"}, Cursor: first.NextCursor}); !errors.Is(err, model.ErrCursorInvalid) {
		t.Fatalf("cursor with another filter = %v", err)
	}
	if _, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{SnapshotSeq: first.SnapshotSeq + 10000}); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("SnapshotSeq futuro = %v", err)
	}
}

func TestWatermarkFreezesCapturingMetadata(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/live", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	first, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Limit: 1})
	if err != nil {
		t.Fatalf("List first: %v", err)
	}
	if len(first.Items) != 1 || first.Items[0].State != model.CaptureStateCapturing || first.Items[0].Response != nil {
		t.Fatalf("unexpected first version: %+v", first.Items)
	}
	finishComplete(t, s, c, 201, time.Now().UTC())

	frozen, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{
		CaptureQuery: model.CaptureQuery{CaptureID: c.ID},
		SnapshotSeq:  first.SnapshotSeq,
		Limit:        1,
	})
	if err != nil {
		t.Fatalf("List frozen: %v", err)
	}
	if len(frozen.Items) != 1 || frozen.Items[0].State != model.CaptureStateCapturing || frozen.Items[0].Response != nil {
		t.Fatalf("metadata not frozen at the watermark: %+v", frozen.Items)
	}
	current, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{
		CaptureQuery: model.CaptureQuery{CaptureID: c.ID},
		Limit:        1,
	})
	if err != nil {
		t.Fatalf("List current: %v", err)
	}
	if len(current.Items) != 1 || current.Items[0].State != model.CaptureStateComplete ||
		current.Items[0].Response == nil || current.Items[0].Response.Status != 201 {
		t.Fatalf("unexpected current version: %+v", current.Items)
	}
}

func TestRetentionInvalidatesSnapshotExplicitly(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	old := time.Now().UTC().Add(-10 * 24 * time.Hour)
	for i := 0; i < 3; i++ {
		c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/old", old.Add(time.Duration(i)*time.Second)))
		if err != nil {
			t.Fatalf("Begin old: %v", err)
		}
		c.State = model.CaptureStateInterrupted
		completed := old.Add(time.Duration(i) * time.Second)
		c.CompletedAt = &completed
		if err := s.FinalizeCapture(ctx, c); err != nil {
			t.Fatalf("Finalize old: %v", err)
		}
	}
	first, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Limit: 1})
	if err != nil {
		t.Fatalf("List first: %v", err)
	}
	if first.NextCursor == "" {
		t.Fatalf("expected a second page")
	}
	report, err := s.EnforceRetention(ctx, RetentionPolicy{MaxAge: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("EnforceRetention: %v", err)
	}
	if report.CapturesDeleted != 3 {
		t.Fatalf("CapturesDeleted = %d", report.CapturesDeleted)
	}
	if _, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Limit: 1, Cursor: first.NextCursor}); !errors.Is(err, model.ErrSnapshotExpired) {
		t.Fatalf("cursor retenido = %v", err)
	}
	if _, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{SnapshotSeq: first.SnapshotSeq}); !errors.Is(err, model.ErrSnapshotExpired) {
		t.Fatalf("watermark retenido = %v", err)
	}
}

func TestBodyPrefixTruncationAndEmptyBody(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/body", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	payload := []byte("0123456789")
	ref := attachRequestBody(t, s, c, payload, 4, "text/plain")
	if !ref.Truncated || ref.StoredBytes != 4 || ref.ObservedBytes != int64(len(payload)) {
		t.Fatalf("unexpected truncated BodyRef: %+v", ref)
	}
	wantHash := sha256.Sum256(payload[:4])
	if ref.StoredSHA256 != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("unexpected prefix hash: %s", ref.StoredSHA256)
	}
	finishComplete(t, s, c, 0, time.Now().UTC())
	rc, opened, err := s.OpenBody(ctx, "proj-a", c.ID, model.BodySideRequest)
	if err != nil {
		t.Fatalf("OpenBody: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload[:4]) || !opened.Truncated {
		t.Fatalf("wrong preserved prefix: %q %+v", got, opened)
	}

	empty, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/empty", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin empty: %v", err)
	}
	emptyRef := attachRequestBody(t, s, empty, nil, 1024, "application/octet-stream")
	if emptyRef.StoredSHA256 != model.SHA256EmptyHex || emptyRef.StoredBytes != 0 || emptyRef.Truncated {
		t.Fatalf("observed empty body badly represented: %+v", emptyRef)
	}
	finishComplete(t, s, empty, 0, time.Now().UTC())
	rcEmpty, _, err := s.OpenBody(ctx, "proj-a", empty.ID, model.BodySideRequest)
	if err != nil {
		t.Fatalf("OpenBody empty: %v", err)
	}
	defer rcEmpty.Close()
	if body, err := io.ReadAll(rcEmpty); err != nil || len(body) != 0 {
		t.Fatalf("empty body = %q, %v", body, err)
	}
}

func TestQuotaRejectsAdmissionAndBlob(t *testing.T) {
	ctx := context.Background()
	quota := int64(512 << 10)
	reserve := int64(64 << 10)
	capacity := quota - reserve
	s := openTestStore(t, quota, func(o *Options) { o.StateReserveBytes = reserve })

	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/a", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	attachRequestBody(t, s, c, bytes.Repeat([]byte("a"), int(capacity)), capacity, "text/plain")

	bw, err := s.NewBodyWriter(ctx, "proj-a", 1024)
	if err != nil {
		t.Fatalf("NewBodyWriter: %v", err)
	}
	if _, err := bw.Write([]byte("x")); !errors.Is(err, model.ErrQuotaExceeded) {
		t.Fatalf("Write over quota = %v, want quota exceeded", err)
	}
	if err := bw.Abort(); err != nil {
		t.Fatalf("Abort after failed Write: %v", err)
	}
	if _, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/b", time.Now().UTC())); !errors.Is(err, model.ErrQuotaExceeded) {
		t.Fatalf("Begin over quota = %v", err)
	}
}
