package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

func replayReservation(projectID, opID, digest, captureID string) model.ActionReservation {
	return model.ActionReservation{
		ProjectID:     projectID,
		Action:        model.ActionKindReplay,
		OperationID:   opID,
		CommandSHA256: digest,
		AgentID:       "agent-a",
		Session:       "s1",
		CaptureID:     captureID,
		Variants: []model.ActionVariantReservation{
			{VariantIndex: 0, VariantSHA256: digest + "-v0"},
		},
	}
}

func finishActionCapture(t *testing.T, s *Store, c model.Capture) model.Capture {
	t.Helper()
	got, err := s.BeginCapture(context.Background(), c)
	if err != nil {
		t.Fatalf("BeginCapture: %v", err)
	}
	got.State = model.CaptureStateComplete
	now := time.Now().UTC()
	got.CompletedAt = &now
	got.Response = &model.Response{Status: 200}
	if err := s.FinalizeCapture(context.Background(), got); err != nil {
		t.Fatalf("FinalizeCapture: %v", err)
	}
	return got
}

func TestActionReserveBeginFinalizeAndIdempotency(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	orig := finishActionCapture(t, s, newHTTPCapture("p", "http://example.test/orig", time.Now()))

	resv, err := s.ReserveAction(ctx, replayReservation("p", "op-1", "digest-a", orig.ID))
	if err != nil || !resv.Created || resv.Action.State != model.ActionStateReserved || len(resv.Variants) != 1 {
		t.Fatalf("reserve = %+v err=%v", resv, err)
	}
	if _, err := s.ReserveAction(ctx, replayReservation("p", "op-1", "digest-a", orig.ID)); !errors.Is(err, model.ErrOperationInProgress) {
		t.Fatalf("second reserve = %v, want in progress", err)
	}
	if _, err := s.ReserveAction(ctx, replayReservation("p", "op-1", "digest-b", orig.ID)); !errors.Is(err, model.ErrOperationConflict) {
		t.Fatalf("different digest = %v, want conflict", err)
	}
	if err := s.BeginActionVariant(ctx, resv.Action.ID, 0); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	v, err := s.ActionVariantStatus(ctx, resv.Action.ID, 0)
	if err != nil || v.State != model.ActionStateDispatching || !v.PossiblySent {
		t.Fatalf("variant after begin = %+v err=%v", v, err)
	}
	final := newHTTPCapture("p", "http://example.test/replayed", time.Now())
	final.ActionOperationID = "op-1"
	final.ActionKind = model.ActionKindReplay
	final.ActionVariantIndex = 0
	final = finishActionCapture(t, s, final)
	v, err = s.ActionVariantStatus(ctx, resv.Action.ID, 0)
	if err != nil || v.State != model.ActionStateTerminal || v.CaptureID != final.ID || !v.PossiblySent {
		t.Fatalf("variant after finalize = %+v err=%v", v, err)
	}
	rec, ok, err := s.GetAction(ctx, "p", model.ActionKindReplay, "op-1")
	if err != nil || !ok || rec.State != model.ActionStateTerminal || rec.CaptureID != orig.ID {
		t.Fatalf("action terminal = %+v ok=%v err=%v", rec, ok, err)
	}
	retry, err := s.ReserveAction(ctx, replayReservation("p", "op-1", "digest-a", orig.ID))
	if err != nil || retry.Created || retry.Action.ID != resv.Action.ID || retry.Action.State != model.ActionStateTerminal {
		t.Fatalf("terminal retry = %+v err=%v", retry, err)
	}
	if _, err := s.ReserveAction(ctx, replayReservation("p", "op-1", "digest-b", orig.ID)); !errors.Is(err, model.ErrOperationConflict) {
		t.Fatalf("terminal different digest = %v, want conflict", err)
	}
}

func TestActionNotSentAndUnresolvedTransitions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	orig := finishActionCapture(t, s, newHTTPCapture("p", "http://example.test/orig", time.Now()))

	resv, err := s.ReserveAction(ctx, replayReservation("p", "op-notsent", "d1", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, resv.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishActionVariantNotSent(ctx, resv.Action.ID, 0, "not_sent"); err != nil {
		t.Fatal(err)
	}
	v, _ := s.ActionVariantStatus(ctx, resv.Action.ID, 0)
	if v.State != model.ActionStateTerminal || v.PossiblySent || v.ErrorClass != model.ActionErrorNotSent {
		t.Fatalf("not sent variant = %+v", v)
	}
	rec, _, _ := s.GetAction(ctx, "p", model.ActionKindReplay, "op-notsent")
	if rec.State != model.ActionStateTerminal || rec.PossiblySent {
		t.Fatalf("not sent action = %+v", rec)
	}

	resv2, err := s.ReserveAction(ctx, replayReservation("p", "op-unresolved", "d2", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, resv2.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkActionVariantUnresolved(ctx, resv2.Action.ID, 0, "post_send_error"); err != nil {
		t.Fatal(err)
	}
	rec2, _, _ := s.GetAction(ctx, "p", model.ActionKindReplay, "op-unresolved")
	if rec2.State != model.ActionStateUnresolved {
		t.Fatalf("unresolved action = %+v", rec2)
	}
	if _, err := s.ReserveAction(ctx, replayReservation("p", "op-unresolved", "d2", orig.ID)); !errors.Is(err, model.ErrOperationUnresolved) {
		t.Fatalf("unresolved retry = %v", err)
	}
}

func TestReserveActionConcurrentSameOperationID(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	orig := finishActionCapture(t, s, newHTTPCapture("p", "http://example.test/orig", time.Now()))
	res := replayReservation("p", "op-race", "digest-race", orig.ID)
	const callers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	created, inProgress := 0, 0
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := s.ReserveAction(ctx, res)
			mu.Lock()
			defer mu.Unlock()
			if err == nil && out.Created {
				created++
				return
			}
			if errors.Is(err, model.ErrOperationInProgress) {
				inProgress++
				return
			}
			t.Errorf("reserve concurrent: out=%+v err=%v", out, err)
		}()
	}
	wg.Wait()
	if created != 1 || inProgress != callers-1 {
		t.Fatalf("created=%d inProgress=%d, want 1/%d", created, inProgress, callers-1)
	}
}

func TestFinalizeCaptureLinksRedirectCaptures(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	orig := finishActionCapture(t, s, newHTTPCapture("p", "http://example.test/orig", time.Now()))
	resv, err := s.ReserveAction(ctx, replayReservation("p", "op-redirect", "d-redirect", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, resv.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	first := newHTTPCapture("p", "http://example.test/step1", time.Now())
	first.ActionOperationID = "op-redirect"
	first.ActionKind = model.ActionKindReplay
	first.ActionVariantIndex = 0
	first = finishActionCapture(t, s, first)
	v, _ := s.ActionVariantStatus(ctx, resv.Action.ID, 0)
	if v.State != model.ActionStateTerminal || v.CaptureID != first.ID {
		t.Fatalf("after first redirect capture = %+v", v)
	}
	second := newHTTPCapture("p", "http://example.test/step2", time.Now())
	second.ActionOperationID = "op-redirect"
	second.ActionKind = model.ActionKindReplay
	second.ActionVariantIndex = 0
	second = finishActionCapture(t, s, second)
	v, _ = s.ActionVariantStatus(ctx, resv.Action.ID, 0)
	if v.State != model.ActionStateTerminal || v.CaptureID != second.ID {
		t.Fatalf("after final redirect capture = %+v, want capture %s", v, second.ID)
	}
	caps, err := s.ListCapturesByAction(ctx, "p", model.ActionKindReplay, "op-redirect", 0)
	if err != nil || len(caps) != 2 || caps[0].ID != first.ID || caps[1].ID != second.ID {
		t.Fatalf("captures by action = %+v err=%v", caps, err)
	}
	rec, _, _ := s.GetAction(ctx, "p", model.ActionKindReplay, "op-redirect")
	if rec.State != model.ActionStateTerminal || rec.CaptureID != orig.ID {
		t.Fatalf("action = %+v", rec)
	}
}

func TestRecoverActionsBoundaries(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := Options{DataDir: dir, ReaderLimit: 2, QuotaBytes: 8 << 20, StateReserveBytes: 64 << 10}
	s, err := Open(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	orig := finishActionCapture(t, s, newHTTPCapture("p", "http://example.test/orig", time.Now()))

	// reserved without sending → terminal not_sent.
	reserved, err := s.ReserveAction(ctx, replayReservation("p", "op-reserved", "d-res", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	// dispatching with complete capture → terminal.
	dispOK, err := s.ReserveAction(ctx, replayReservation("p", "op-disp-ok", "d-dok", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, dispOK.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	capOK := newHTTPCapture("p", "http://example.test/disp-ok", time.Now())
	capOK.ActionOperationID = "op-disp-ok"
	capOK.ActionKind = model.ActionKindReplay
	capOK.ActionVariantIndex = 0
	// Complete evidence in the corpus without closing the variant (crash).
	capOK = finishActionCapture(t, s, capOK)
	// finishActionCapture linked the variant; we force it back to dispatching
	// to simulate the crash before FinalizeCapture.
	if _, err := s.db.Exec(`UPDATE action_variants SET state = 'dispatching', capture_id = '' WHERE action_id = ?`, dispOK.Action.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE actions SET state = 'dispatching' WHERE id = ?`, dispOK.Action.ID); err != nil {
		t.Fatal(err)
	}
	// dispatching without capture → unresolved.
	dispNo, err := s.ReserveAction(ctx, replayReservation("p", "op-disp-no", "d-dno", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, dispNo.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	// unresolved with complete capture → terminal.
	unresolved, err := s.ReserveAction(ctx, replayReservation("p", "op-unres-ok", "d-uok", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, unresolved.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	capU := newHTTPCapture("p", "http://example.test/unres-ok", time.Now())
	capU.ActionOperationID = "op-unres-ok"
	capU.ActionKind = model.ActionKindReplay
	capU.ActionVariantIndex = 0
	// We insert the capture without ActionOperationID? finishActionCapture would
	// link it; we link it and then force unresolved to simulate a crash.
	capU = finishActionCapture(t, s, capU)
	if _, err := s.db.Exec(`UPDATE action_variants SET state = 'unresolved', capture_id = '' WHERE action_id = ?`, unresolved.Action.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE actions SET state = 'unresolved' WHERE id = ?`, unresolved.Action.ID); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(ctx, opts)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()

	recRes, _, _ := s2.GetAction(ctx, "p", model.ActionKindReplay, "op-reserved")
	if recRes.ID != reserved.Action.ID || recRes.State != model.ActionStateTerminal || recRes.PossiblySent {
		t.Fatalf("reserved recovered = %+v", recRes)
	}
	rv, _ := s2.ActionVariantStatus(ctx, recRes.ID, 0)
	if rv.State != model.ActionStateTerminal || rv.PossiblySent || rv.ErrorClass != model.ActionErrorNotSent {
		t.Fatalf("reserved variant = %+v", rv)
	}
	recDOK, _, _ := s2.GetAction(ctx, "p", model.ActionKindReplay, "op-disp-ok")
	if recDOK.State != model.ActionStateTerminal {
		t.Fatalf("dispatching with capture = %+v", recDOK)
	}
	dv, _ := s2.ActionVariantStatus(ctx, recDOK.ID, 0)
	if dv.CaptureID != capOK.ID || dv.State != model.ActionStateTerminal {
		t.Fatalf("dispatching recovered variant = %+v", dv)
	}
	recDNo, _, _ := s2.GetAction(ctx, "p", model.ActionKindReplay, "op-disp-no")
	if recDNo.State != model.ActionStateUnresolved {
		t.Fatalf("dispatching without capture = %+v", recDNo)
	}
	recU, _, _ := s2.GetAction(ctx, "p", model.ActionKindReplay, "op-unres-ok")
	if recU.State != model.ActionStateTerminal {
		t.Fatalf("unresolved with capture = %+v", recU)
	}
	uv, _ := s2.ActionVariantStatus(ctx, recU.ID, 0)
	if uv.CaptureID != capU.ID || uv.State != model.ActionStateTerminal {
		t.Fatalf("unresolved recovered variant = %+v", uv)
	}
}

func TestAbandonActionAuditAndIdempotency(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	orig := finishActionCapture(t, s, newHTTPCapture("p", "http://example.test/orig", time.Now()))
	resv, err := s.ReserveAction(ctx, replayReservation("p", "op-abandon", "d-ab", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, resv.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkActionVariantUnresolved(ctx, resv.Action.ID, 0, "timeout"); err != nil {
		t.Fatal(err)
	}
	rec, err := s.AbandonAction(ctx, "p", resv.Action.ID, "operator", "revisado manualmente")
	if err != nil || rec.State != model.ActionStateAbandoned {
		t.Fatalf("abandon = %+v err=%v", rec, err)
	}
	v, _ := s.ActionVariantStatus(ctx, resv.Action.ID, 0)
	if v.State != model.ActionStateAbandoned {
		t.Fatalf("variant after abandon = %+v", v)
	}
	if n, _ := s.countActionAudit(ctx, resv.Action.ID); n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}
	// Idempotent by operation_id and without duplicating audit.
	again, err := s.AbandonAction(ctx, "p", "op-abandon", "operator", "retry")
	if err != nil || again.State != model.ActionStateAbandoned {
		t.Fatalf("second abandon = %+v err=%v", again, err)
	}
	if n, _ := s.countActionAudit(ctx, resv.Action.ID); n != 1 {
		t.Fatalf("audit rows after retry = %d, want 1", n)
	}
	// A terminal action is not abandoned.
	terminal, err := s.ReserveAction(ctx, replayReservation("p", "op-term-ab", "d-term-ab", orig.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, terminal.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishActionVariantNotSent(ctx, terminal.Action.ID, 0, "not_sent"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AbandonAction(ctx, "p", terminal.Action.ID, "operator", ""); !errors.Is(err, model.ErrOperationConflict) {
		t.Fatalf("abandon terminal = %v, want conflict", err)
	}
}

func TestRetentionExcludesActiveActionsAndExpiresTombstones(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	old := time.Now().UTC().Add(-30 * 24 * time.Hour)
	oldCapture := func(url string) model.Capture {
		c := newHTTPCapture("p", url, old)
		return finishActionCaptureAt(t, s, c, old)
	}

	origActive := oldCapture("http://example.test/active-orig")
	activeCap := oldCapture("http://example.test/active-sent")
	active, err := s.ReserveAction(ctx, replayReservation("p", "op-active", "d-active", origActive.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, active.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkActionVariantUnresolved(ctx, active.Action.ID, 0, "timeout"); err != nil {
		t.Fatal(err)
	}
	// We also reference the sent capture from the variant.
	if _, err := s.db.Exec(`UPDATE action_variants SET capture_id = ? WHERE action_id = ? AND variant_index = 0`,
		activeCap.ID, active.Action.ID); err != nil {
		t.Fatal(err)
	}

	origTerm := oldCapture("http://example.test/term-orig")
	finalTerm := oldCapture("http://example.test/term-final")
	terminal, err := s.ReserveAction(ctx, replayReservation("p", "op-terminal", "d-terminal", origTerm.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BeginActionVariant(ctx, terminal.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	// We associate the terminal variant with the final capture.
	if _, err := s.db.Exec(`UPDATE action_variants SET state = 'terminal', possibly_sent = 1, capture_id = ? WHERE action_id = ? AND variant_index = 0`,
		finalTerm.ID, terminal.Action.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE actions SET state = 'terminal', possibly_sent = 1, completed_at = ? WHERE id = ?`,
		old.UnixNano(), terminal.Action.ID); err != nil {
		t.Fatal(err)
	}

	report, err := s.EnforceRetention(ctx, RetentionPolicy{MaxAge: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatalf("EnforceRetention: %v", err)
	}
	if report.CapturesDeleted != 2 {
		t.Fatalf("CapturesDeleted = %d, want 2 (only terminal action captures)", report.CapturesDeleted)
	}
	for _, id := range []string{origActive.ID, activeCap.ID} {
		if _, err := s.GetCapture(ctx, "p", id); err != nil {
			t.Fatalf("active action capture %s was deleted: %v", id, err)
		}
	}
	for _, id := range []string{origTerm.ID, finalTerm.ID} {
		if _, err := s.GetCapture(ctx, "p", id); !errors.Is(err, model.ErrNotFound) {
			t.Fatalf("terminal action capture %s still present: %v", id, err)
		}
	}
	rec, ok, err := s.GetAction(ctx, "p", model.ActionKindReplay, "op-terminal")
	if err != nil || !ok {
		t.Fatalf("tombstone missing: ok=%v err=%v", ok, err)
	}
	if rec.State != model.ActionStateExpired || rec.CaptureID != "" || rec.OutcomeJSON != "" ||
		rec.CommandSHA256 != "d-terminal" || rec.OperationID != "op-terminal" {
		t.Fatalf("tombstone = %+v", rec)
	}
	if len(rec.Variants) != 1 || rec.Variants[0].State != model.ActionStateExpired || rec.Variants[0].CaptureID != "" {
		t.Fatalf("tombstone variant = %+v", rec.Variants)
	}
	if _, err := s.ReserveAction(ctx, replayReservation("p", "op-terminal", "d-terminal", origTerm.ID)); !errors.Is(err, model.ErrOperationExpired) {
		t.Fatalf("expired retry = %v", err)
	}
	if _, err := s.ReserveAction(ctx, replayReservation("p", "op-terminal", "other", origTerm.ID)); !errors.Is(err, model.ErrOperationConflict) {
		t.Fatalf("expired different digest = %v", err)
	}
	// The active action remains unresolved.
	activeRec, _, _ := s.GetAction(ctx, "p", model.ActionKindReplay, "op-active")
	if activeRec.State != model.ActionStateUnresolved {
		t.Fatalf("active action changed: %+v", activeRec)
	}
}

func finishActionCaptureAt(t *testing.T, s *Store, c model.Capture, completed time.Time) model.Capture {
	t.Helper()
	got, err := s.BeginCapture(context.Background(), c)
	if err != nil {
		t.Fatalf("BeginCapture: %v", err)
	}
	got.State = model.CaptureStateComplete
	got.CompletedAt = &completed
	got.Response = &model.Response{Status: 200}
	if err := s.FinalizeCapture(context.Background(), got); err != nil {
		t.Fatalf("FinalizeCapture: %v", err)
	}
	return got
}

func TestMigrationV4FromV3PreservesCaptures(t *testing.T) {
	dir := t.TempDir()
	createLegacyVolume(t, dir, 3, func(db *sql.DB) {
		if _, err := db.Exec(`INSERT INTO captures(id, project_id, agent_id, started_at, state, protocol,
			destination, source_name, source_version, request_method, request_url,
			request_protocol, created_at, session, replay_of)
			VALUES ('cap_v3', 'p', 'agent', 1, 'complete', 'http', 'example.test:80',
			'src', '1', 'GET', 'http://example.test/', 'HTTP/1.1', 1, 'sess', '')`); err != nil {
			t.Fatalf("seed v3 capture: %v", err)
		}
	})
	s, err := Open(context.Background(), Options{
		DataDir:           dir,
		ReaderLimit:       1,
		QuotaBytes:        8 << 20,
		StateReserveBytes: 64 << 10,
	})
	if err != nil {
		t.Fatalf("Open v3 volume: %v", err)
	}
	defer s.Close()
	var version int
	if err := s.rdb.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 4 {
		t.Fatalf("schema version = %d, want 4", version)
	}
	c, err := s.GetCapture(context.Background(), "p", "cap_v3")
	if err != nil {
		t.Fatalf("GetCapture: %v", err)
	}
	if c.Session != "sess" || c.ActionOperationID != "" || c.ActionKind != "" || c.ActionVariantIndex != 0 {
		t.Fatalf("migrated capture = %+v", c)
	}
	var n int
	if err := s.rdb.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'captures_action_op'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("captures_action_op index missing")
	}
}

func TestCaptureActionMetadataPersistsInListAndVersions(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	c := newHTTPCapture("p", "http://example.test/meta", time.Now())
	c.ActionOperationID = "op-meta"
	c.ActionKind = model.ActionKindReplay
	c.ActionVariantIndex = 2
	got, err := s.BeginCapture(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.ListCaptures(ctx, "p", model.CaptureFilter{CaptureQuery: model.CaptureQuery{CaptureID: got.ID}})
	if err != nil {
		t.Fatal(err)
	}
	got.State = model.CaptureStateComplete
	now := time.Now().UTC()
	got.CompletedAt = &now
	got.Response = &model.Response{Status: 201}
	if err := s.FinalizeCapture(ctx, got); err != nil {
		t.Fatal(err)
	}
	live, err := s.GetCapture(ctx, "p", got.ID)
	if err != nil || live.ActionOperationID != "op-meta" || live.ActionKind != model.ActionKindReplay || live.ActionVariantIndex != 2 {
		t.Fatalf("live capture = %+v err=%v", live, err)
	}
	frozen, err := s.ListCaptures(ctx, "p", model.CaptureFilter{
		CaptureQuery: model.CaptureQuery{CaptureID: got.ID},
		SnapshotSeq:  first.SnapshotSeq,
	})
	if err != nil || len(frozen.Items) != 1 {
		t.Fatalf("frozen list = %+v err=%v", frozen, err)
	}
	if frozen.Items[0].ActionOperationID != "op-meta" || frozen.Items[0].ActionKind != model.ActionKindReplay || frozen.Items[0].ActionVariantIndex != 2 {
		t.Fatalf("frozen capture action metadata = %+v", frozen.Items[0])
	}
}
