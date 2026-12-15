package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

func TestFinishPinProtectsBeforeAttach(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	bw, err := s.NewBodyWriter(ctx, "proj-a", 1024)
	if err != nil {
		t.Fatalf("NewBodyWriter: %v", err)
	}
	if _, err := bw.Write([]byte("pinned-body")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	ref, err := bw.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	// GC runs before attach: the writer pin must protect the blob.
	if _, err := s.CollectGarbage(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CollectGarbage: %v", err)
	}
	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/pin", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	c.Request.Body = &ref
	if err := s.UpdateCapture(ctx, c); err != nil {
		t.Fatalf("attach after GC: %v", err)
	}
	if err := bw.Abort(); err != nil {
		t.Fatalf("Abort post-Finish: %v", err)
	}
	finishComplete(t, s, c, 0, time.Now().UTC())
	if _, err := s.CollectGarbage(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("GC after Abort post-Finish: %v", err)
	}
	rc, _, err := s.OpenBody(ctx, "proj-a", c.ID, model.BodySideRequest)
	if err != nil {
		t.Fatalf("OpenBody: %v", err)
	}
	defer rc.Close()
}

func TestRepeatedFinishTakesSinglePin(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	bw, err := s.NewBodyWriter(ctx, "proj-a", 1024)
	if err != nil {
		t.Fatalf("NewBodyWriter: %v", err)
	}
	if _, err := bw.Write([]byte("single-pin")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	first, err := bw.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	second, err := bw.Finish()
	if err != nil {
		t.Fatalf("Finish repetido: %v", err)
	}
	if first.StoredSHA256 != second.StoredSHA256 || first.StoredBytes != second.StoredBytes {
		t.Fatalf("Finish not idempotent: %+v / %+v", first, second)
	}
	if err := bw.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if _, err := s.CollectGarbage(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CollectGarbage: %v", err)
	}
	// If Finish had left two pins, the blob would still be pinned and
	// attach would succeed. A single Abort must release the full pin.
	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/single", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	c.Request.Body = &first
	if err := s.UpdateCapture(ctx, c); !errors.Is(err, model.ErrBodyUnavailable) {
		t.Fatalf("attach of unpinned blob = %v", err)
	}
	if got, _ := s.GetCapture(ctx, "proj-a", c.ID); got.State == model.CaptureStateComplete {
		t.Fatalf("capture with missing body remained complete")
	}
}

func TestTwoWritersSameDigestIndependentPins(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	payload := []byte("shared-digest")
	w1, err := s.NewBodyWriter(ctx, "proj-a", 1024)
	if err != nil {
		t.Fatalf("w1: %v", err)
	}
	w2, err := s.NewBodyWriter(ctx, "proj-a", 1024)
	if err != nil {
		t.Fatalf("w2: %v", err)
	}
	if _, err := w1.Write(payload); err != nil {
		t.Fatalf("w1 Write: %v", err)
	}
	if _, err := w2.Write(payload); err != nil {
		t.Fatalf("w2 Write: %v", err)
	}
	ref1, err := w1.Finish()
	if err != nil {
		t.Fatalf("w1 Finish: %v", err)
	}
	ref2, err := w2.Finish()
	if err != nil {
		t.Fatalf("w2 Finish: %v", err)
	}
	if ref1.StoredSHA256 != ref2.StoredSHA256 {
		t.Fatalf("digests distintos: %s / %s", ref1.StoredSHA256, ref2.StoredSHA256)
	}
	if err := w1.Abort(); err != nil {
		t.Fatalf("w1 Abort: %v", err)
	}
	if _, err := s.CollectGarbage(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("GC after first Abort: %v", err)
	}
	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/shared", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	c.Request.Body = &ref2
	if err := s.UpdateCapture(ctx, c); err != nil {
		t.Fatalf("attach protected by second pin: %v", err)
	}
	finishComplete(t, s, c, 0, time.Now().UTC())
	if err := w2.Abort(); err != nil {
		t.Fatalf("w2 Abort: %v", err)
	}
	if _, err := s.CollectGarbage(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("GC after attach: %v", err)
	}
	rc, _, err := s.OpenBody(ctx, "proj-a", c.ID, model.BodySideRequest)
	if err != nil {
		t.Fatalf("OpenBody after GC: %v", err)
	}
	defer rc.Close()
}

func TestGCAttachRaceNeverLeavesCompleteBroken(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	for i := 0; i < 8; i++ {
		bw, err := s.NewBodyWriter(ctx, "proj-a", 1024)
		if err != nil {
			t.Fatalf("NewBodyWriter: %v", err)
		}
		if _, err := bw.Write([]byte{'a' + byte(i), 'x'}); err != nil {
			t.Fatalf("Write: %v", err)
		}
		ref, err := bw.Finish()
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		if err := bw.Abort(); err != nil {
			t.Fatalf("Abort: %v", err)
		}
		c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/race", time.Now().UTC()))
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		done := make(chan struct{})
		go func(capture model.Capture) {
			defer close(done)
			capture.Request.Body = &ref
			if err := s.UpdateCapture(ctx, capture); err != nil {
				return
			}
			capture.State = model.CaptureStateComplete
			completed := time.Now().UTC()
			capture.CompletedAt = &completed
			_ = s.FinalizeCapture(ctx, capture)
		}(c)
		if _, err := s.CollectGarbage(ctx, time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("CollectGarbage: %v", err)
		}
		<-done
		got, err := s.GetCapture(ctx, "proj-a", c.ID)
		if err != nil {
			t.Fatalf("GetCapture: %v", err)
		}
		if got.State == model.CaptureStateComplete {
			rc, _, err := s.OpenBody(ctx, "proj-a", c.ID, model.BodySideRequest)
			if err != nil {
				t.Fatalf("complete capture with unreadable body: %v", err)
			}
			_ = rc.Close()
		}
	}
}

func TestRetentionDeletesExpiredCaptures(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	old := time.Now().UTC().Add(-10 * 24 * time.Hour)
	for i := 0; i < 2; i++ {
		c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/old", old.Add(time.Duration(i)*time.Second)))
		if err != nil {
			t.Fatalf("Begin: %v", err)
		}
		finishComplete(t, s, c, 200, old.Add(time.Duration(i)*time.Second))
	}
	report, err := s.EnforceRetention(ctx, RetentionPolicy{MaxAge: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("EnforceRetention: %v", err)
	}
	if report.CapturesDeleted != 2 {
		t.Fatalf("deleted=%d, expected 2", report.CapturesDeleted)
	}
	stats, err := s.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Captures != 0 {
		t.Fatalf("state after retention: %+v", stats)
	}
}

func TestBlobIntegrityIsNotUnsupported(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/integrity", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	ref := attachRequestBody(t, s, c, []byte("integrity-body"), 1024, "text/plain")
	finishComplete(t, s, c, 200, time.Now().UTC())
	path, err := s.blobs.finalPath("proj-a", ref.StoredSHA256)
	if err != nil {
		t.Fatalf("finalPath: %v", err)
	}
	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatalf("corrupt blob: %v", err)
	}
	if _, _, err := s.OpenBody(ctx, "proj-a", c.ID, model.BodySideRequest); !errors.Is(err, model.ErrBodyUnavailable) {
		t.Fatalf("OpenBody with corrupt blob = %v", err)
	}
}

func TestWatermarkExcludesResponseAddedAfterSnapshot(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	c, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/sse", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	first, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Limit: 200})
	if err != nil {
		t.Fatalf("List inicial: %v", err)
	}
	if len(first.Items) != 1 || first.Items[0].State != model.CaptureStateCapturing || first.Items[0].Response != nil {
		t.Fatalf("unexpected initial snapshot: %+v", first.Items)
	}
	watermark := first.SnapshotSeq

	// The response is observed and persisted AFTER the watermark, still
	// capturing. The previous snapshot must not win it; the current one must.
	capture, err := s.GetCapture(ctx, "proj-a", c.ID)
	if err != nil {
		t.Fatalf("GetCapture: %v", err)
	}
	capture.Response = &model.Response{
		Message: model.Message{Protocol: "HTTP/1.1", HeadersComplete: true, Headers: []model.Header{}},
		Status:  200,
	}
	if err := s.UpdateCapture(ctx, capture); err != nil {
		t.Fatalf("Update response: %v", err)
	}
	capture.State = model.CaptureStateComplete
	completed := time.Now().UTC()
	capture.CompletedAt = &completed
	if err := s.FinalizeCapture(ctx, capture); err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	frozen, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{
		CaptureQuery: model.CaptureQuery{CaptureID: c.ID},
		SnapshotSeq:  watermark,
		Limit:        1,
	})
	if err != nil {
		t.Fatalf("List frozen: %v", err)
	}
	if len(frozen.Items) != 1 || frozen.Items[0].State != model.CaptureStateCapturing || frozen.Items[0].Response != nil {
		t.Fatalf("later response/status leaked into the watermark: %+v", frozen.Items)
	}
	byStatus, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{
		CaptureQuery: model.CaptureQuery{Host: "example.test", Status: 200},
		SnapshotSeq:  watermark,
		Limit:        200,
	})
	if err != nil {
		t.Fatalf("List status frozen: %v", err)
	}
	if len(byStatus.Items) != 0 {
		t.Fatalf("status filter included a capture whose response was in the future: %+v", byStatus.Items)
	}
	current, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{
		CaptureQuery: model.CaptureQuery{CaptureID: c.ID},
		Limit:        1,
	})
	if err != nil {
		t.Fatalf("current List: %v", err)
	}
	if len(current.Items) != 1 || current.Items[0].State != model.CaptureStateComplete ||
		current.Items[0].Response == nil || current.Items[0].Response.Status != 200 {
		t.Fatalf("current snapshot does not see completion: %+v", current.Items)
	}
}

func TestCursorKeepsPreFinalizationMetadata(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	older, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/older", time.Now().UTC().Add(-time.Second)))
	if err != nil {
		t.Fatalf("Begin older: %v", err)
	}
	newer, err := s.BeginCapture(ctx, newHTTPCapture("proj-a", "http://example.test/newer", time.Now().UTC()))
	if err != nil {
		t.Fatalf("Begin newer: %v", err)
	}
	first, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Limit: 1})
	if err != nil {
		t.Fatalf("List inicial: %v", err)
	}
	if len(first.Items) != 1 || first.Items[0].ID != newer.ID || first.NextCursor == "" {
		t.Fatalf("unexpected first page: %+v", first)
	}
	watermark := first.SnapshotSeq

	capture, err := s.GetCapture(ctx, "proj-a", older.ID)
	if err != nil {
		t.Fatalf("GetCapture: %v", err)
	}
	capture.Response = &model.Response{
		Message: model.Message{Protocol: "HTTP/1.1", HeadersComplete: true, Headers: []model.Header{}},
		Status:  200,
	}
	if err := s.UpdateCapture(ctx, capture); err != nil {
		t.Fatalf("Update response: %v", err)
	}
	capture.State = model.CaptureStateComplete
	completed := time.Now().UTC()
	capture.CompletedAt = &completed
	if err := s.FinalizeCapture(ctx, capture); err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	second, err := s.ListCaptures(ctx, "proj-a", model.CaptureFilter{Cursor: first.NextCursor, Limit: 1})
	if err != nil {
		t.Fatalf("List cursor: %v", err)
	}
	if second.SnapshotSeq != watermark {
		t.Fatalf("cursor did not preserve watermark: %d != %d", second.SnapshotSeq, watermark)
	}
	if len(second.Items) != 1 || second.Items[0].ID != older.ID {
		t.Fatalf("unexpected second page: %+v", second.Items)
	}
	if second.Items[0].State != model.CaptureStateCapturing || second.Items[0].Response != nil {
		t.Fatalf("cursor picked up later metadata: %+v", second.Items[0])
	}
}
