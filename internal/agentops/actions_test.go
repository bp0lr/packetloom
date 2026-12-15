package agentops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/capture"
	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/store"
)

type actionEnv struct {
	cfg    *config.Config
	auth   *config.Authenticator
	st     *store.Store
	mgr    *capture.Manager
	active *Active
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitProxy(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy %s not ready: %v", addr, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func newActionEnv(t *testing.T) *actionEnv {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "agent.token")
	if err := os.WriteFile(tokenPath, []byte("token-abcdef1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxyAddr := freeAddr(t)
	apiAddr := freeAddr(t)
	rawCfg, err := json.Marshal(map[string]any{
		"features":   []string{"auth", "scope", "redaction", "active", "context", "search"},
		"data_dir":   dataDir,
		"proxy_addr": proxyAddr,
		"api_addr":   apiAddr,
		"identities": []any{
			map[string]any{
				"agent_id":    "agent-a",
				"project_id":  "proj",
				"token_file":  tokenPath,
				"permissions": []string{"capture", "read", "raw", "active"},
			},
		},
		"projects": []any{
			map[string]any{"id": "proj", "allow_private": true},
		},
		"shutdown_timeout": "5s",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, auth, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	st, err := store.Open(context.Background(), store.Options{
		DataDir:           cfg.DataDir,
		ReaderLimit:       4,
		QuotaBytes:        64 << 20,
		StateReserveBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr, err := capture.New(capture.OptionsFromConfig(cfg, auth, st, logger))
	if err != nil {
		st.Close()
		t.Fatalf("capture.New: %v", err)
	}
	if err := mgr.Start(); err != nil {
		st.Close()
		t.Fatalf("mgr.Start: %v", err)
	}
	waitProxy(t, cfg.ProxyAddr)
	active := &Active{
		Store:       st,
		Auth:        auth,
		CA:          mgr,
		ProxyAddr:   cfg.ProxyAddr,
		RPS:         1000,
		Burst:       1000,
		Concurrency: 16,
		Logger:      logger,
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mgr.Shutdown(ctx)
		_ = st.Close()
	})
	return &actionEnv{cfg: cfg, auth: auth, st: st, mgr: mgr, active: active}
}

func (e *actionEnv) seedCapture(t *testing.T, rawURL, method string, reqHeaders []model.Header, respBody string, respHeaders []model.Header, status int) model.Capture {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	c := model.Capture{
		ProjectID:   "proj",
		AgentID:     "agent-a",
		StartedAt:   now,
		State:       model.CaptureStateCapturing,
		Protocol:    model.ProtocolHTTP,
		Destination: strings.TrimPrefix(rawURL, "http://"),
		Request: model.Request{
			Method: method,
			URL:    rawURL,
			Message: model.Message{
				Protocol:        "HTTP/1.1",
				HeadersComplete: true,
				Headers:         reqHeaders,
			},
		},
		Source: model.Producer{Name: model.SourcePacketloomCapture, Version: "test"},
	}
	got, err := e.st.BeginCapture(ctx, c)
	if err != nil {
		t.Fatalf("BeginCapture: %v", err)
	}
	var bw model.BodyWriter
	if respBody != "" {
		bw, err = e.st.NewBodyWriter(ctx, "proj", 1<<20)
		if err != nil {
			t.Fatalf("NewBodyWriter: %v", err)
		}
		if _, err := bw.Write([]byte(respBody)); err != nil {
			t.Fatalf("body write: %v", err)
		}
		ref, err := bw.Finish()
		if err != nil {
			t.Fatalf("body finish: %v", err)
		}
		ref.ContentType = "text/plain"
		got.Response = &model.Response{
			Message: model.Message{Protocol: "HTTP/1.1", HeadersComplete: true, Headers: respHeaders, Body: &ref},
			Status:  status,
		}
	} else {
		got.Response = &model.Response{
			Message: model.Message{Protocol: "HTTP/1.1", HeadersComplete: true, Headers: respHeaders},
			Status:  status,
		}
	}
	if err := e.st.UpdateCapture(ctx, got); err != nil {
		t.Fatalf("UpdateCapture: %v", err)
	}
	if bw != nil {
		if err := bw.Abort(); err != nil {
			t.Fatalf("body abort: %v", err)
		}
	}
	got.State = model.CaptureStateComplete
	got.CompletedAt = &now
	if err := e.st.FinalizeCapture(ctx, got); err != nil {
		t.Fatalf("FinalizeCapture: %v", err)
	}
	return got
}

func TestReplayIdempotentReconstructAndRedaction(t *testing.T) {
	env := newActionEnv(t)
	ctx := context.Background()
	var hits atomic.Int32
	var (
		mu          sync.Mutex
		lastHeaders http.Header
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		lastHeaders = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "sid=supersecret")
		fmt.Fprint(w, "upstream-ok")
	}))
	defer upstream.Close()

	orig := env.seedCapture(t, upstream.URL+"/orig?access_token=supersecret", http.MethodGet,
		[]model.Header{{Name: "Authorization", Value: "Bearer origsecret"}}, "original-body",
		[]model.Header{{Name: "Content-Type", Value: "text/plain"}}, 200)
	noRaw := config.Principal{ProjectID: "proj", AgentID: "agent-a",
		Permissions: config.PermissionRead | config.PermissionActive}
	withRaw := noRaw
	withRaw.Permissions |= config.PermissionRaw

	req := model.ReplayRequest{ClientOperationID: "op-replay-1"}
	res1, err := env.active.Replay(ctx, noRaw, orig.ID, req)
	if err != nil {
		t.Fatalf("Replay 1: %v", err)
	}
	if res1.OperationID != "op-replay-1" || res1.CaptureID == "" || res1.Status != 200 {
		t.Fatalf("result 1 = %+v", res1)
	}
	if res1.Body != "" || res1.BodyBase64 != "" {
		t.Fatalf("read caller received body: %q %q", res1.Body, res1.BodyBase64)
	}
	if strings.Contains(res1.URL, "supersecret") {
		t.Fatalf("URL not redacted: %q", res1.URL)
	}
	for _, h := range res1.Headers {
		if strings.Contains(h.Value, "supersecret") {
			t.Fatalf("header not redacted: %+v", h)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}
	mu.Lock()
	for name := range lastHeaders {
		if strings.HasPrefix(strings.ToLower(name), "x-packetloom-") {
			t.Fatalf("upstream received internal header %s", name)
		}
	}
	mu.Unlock()
	final, err := env.st.GetCapture(ctx, "proj", res1.CaptureID)
	if err != nil {
		t.Fatal(err)
	}
	if final.ActionOperationID != "op-replay-1" || final.ActionKind != model.ActionKindReplay || final.ActionVariantIndex != 0 {
		t.Fatalf("captured action metadata = %+v", final)
	}

	// Identical retry with raw: reconstructs from captures without resending
	// and without consuming rate limit.
	res2, err := env.active.Replay(ctx, withRaw, orig.ID, req)
	if err != nil {
		t.Fatalf("Replay 2: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("retry sent network: hits = %d", hits.Load())
	}
	if res2.CaptureID != res1.CaptureID || res2.OperationID != "op-replay-1" || res2.Body != "upstream-ok" {
		t.Fatalf("reconstructed raw result = %+v", res2)
	}
	if !strings.Contains(res2.URL, "access_token=supersecret") {
		t.Fatalf("raw URL lost query: %q", res2.URL)
	}
	foundCookie := false
	for _, h := range res2.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") && strings.Contains(h.Value, "supersecret") {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatalf("raw result lost Set-Cookie: %+v", res2.Headers)
	}

	// Identical retry without raw: reconstruction redacts again and hides the body.
	res3, err := env.active.Replay(ctx, noRaw, orig.ID, req)
	if err != nil {
		t.Fatalf("Replay 3: %v", err)
	}
	if hits.Load() != 1 || res3.Body != "" || strings.Contains(res3.URL, "supersecret") {
		t.Fatalf("read retry leaked: hits=%d result=%+v", hits.Load(), res3)
	}
	for _, h := range res3.Headers {
		if strings.Contains(h.Value, "supersecret") {
			t.Fatalf("read retry header leaked: %+v", h)
		}
	}
	// Same operation_id with a different command → conflict without sending.
	_, err = env.active.Replay(ctx, withRaw, orig.ID, model.ReplayRequest{
		ClientOperationID: "op-replay-1",
		Mutations:         model.ReplayMutations{Method: "POST"},
	})
	if !errors.Is(err, model.ErrOperationConflict) {
		t.Fatalf("different command = %v, want conflict", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("conflict sent network: hits = %d", hits.Load())
	}
	caps, err := env.st.ListCapturesByAction(ctx, "proj", model.ActionKindReplay, "op-replay-1", 0)
	if err != nil || len(caps) != 1 || caps[0].ID != res1.CaptureID {
		t.Fatalf("captures by action = %+v err=%v", caps, err)
	}
}

func TestReplayConcurrentSameOperationID(t *testing.T) {
	env := newActionEnv(t)
	ctx := context.Background()
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(200 * time.Millisecond)
		fmt.Fprint(w, "slow-ok")
	}))
	defer upstream.Close()
	orig := env.seedCapture(t, upstream.URL+"/slow", http.MethodGet, nil, "orig", nil, 200)
	p := config.Principal{ProjectID: "proj", AgentID: "agent-a",
		Permissions: config.PermissionRead | config.PermissionActive | config.PermissionRaw}
	req := model.ReplayRequest{ClientOperationID: "op-replay-race"}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var success, inProgress, other int32
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := env.active.Replay(ctx, p, orig.ID, req)
			switch {
			case err == nil:
				atomic.AddInt32(&success, 1)
			case errors.Is(err, model.ErrOperationInProgress):
				atomic.AddInt32(&inProgress, 1)
			default:
				atomic.AddInt32(&other, 1)
				t.Errorf("unexpected err: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if success != 1 || inProgress != 1 || other != 0 {
		t.Fatalf("success=%d inProgress=%d other=%d", success, inProgress, other)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}
}

func TestProbeRetryDeterministicUUIDAndConcurrency(t *testing.T) {
	env := newActionEnv(t)
	ctx := context.Background()
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.Contains(r.URL.Path, "slow") {
			time.Sleep(200 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "probe-resp")
	}))
	defer upstream.Close()
	uuidVal := "0b7d2a9e-2c2c-4c1e-9d0e-6a3b1f0c9e11"
	orig := env.seedCapture(t, upstream.URL+"/items/"+uuidVal, http.MethodGet, nil, "probe-orig",
		[]model.Header{{Name: "Content-Type", Value: "text/plain"}}, 200)
	p := config.Principal{ProjectID: "proj", AgentID: "agent-a",
		Permissions: config.PermissionRead | config.PermissionActive | config.PermissionRaw}
	req := model.ProbeRequest{Template: "id_swap", ClientOperationID: "probe-op-1"}

	first, err := env.active.Probe(ctx, p, orig.ID, req)
	if err != nil {
		t.Fatalf("Probe 1: %v", err)
	}
	if first.OperationID != "probe-op-1" || len(first.Variants) != 1 || hits.Load() != 1 {
		t.Fatalf("probe 1 = %+v hits=%d", first, hits.Load())
	}
	fv := first.Variants[0]
	if fv.CaptureID == "" || fv.Status != 200 || fv.Variant != "path[2]#0" || strings.Contains(fv.Variant, uuidVal) {
		t.Fatalf("variant 1 = %+v", fv)
	}
	second, err := env.active.Probe(ctx, p, orig.ID, req)
	if err != nil {
		t.Fatalf("Probe retry: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("probe retry sent network: hits=%d", hits.Load())
	}
	if second.OperationID != "probe-op-1" || len(second.Variants) != 1 {
		t.Fatalf("probe retry = %+v", second)
	}
	sv := second.Variants[0]
	if sv.Variant != fv.Variant || sv.CaptureID != fv.CaptureID || sv.Status != fv.Status ||
		sv.LengthDelta != fv.LengthDelta || sv.Similarity != fv.Similarity {
		t.Fatalf("reconstructed variant differs: first=%+v second=%+v", fv, sv)
	}

	// Real concurrency of two probes with the same operation_id.
	origSlow := env.seedCapture(t, upstream.URL+"/slow/items/"+uuidVal, http.MethodGet, nil, "probe-orig",
		[]model.Header{{Name: "Content-Type", Value: "text/plain"}}, 200)
	hits.Store(0)
	raceReq := model.ProbeRequest{Template: "id_swap", ClientOperationID: "probe-race"}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var success, inProgress, other int32
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := env.active.Probe(ctx, p, origSlow.ID, raceReq)
			switch {
			case err == nil:
				atomic.AddInt32(&success, 1)
			case errors.Is(err, model.ErrOperationInProgress):
				atomic.AddInt32(&inProgress, 1)
			default:
				atomic.AddInt32(&other, 1)
				t.Errorf("unexpected err: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if success != 1 || inProgress != 1 || other != 0 {
		t.Fatalf("probe race: success=%d inProgress=%d other=%d", success, inProgress, other)
	}
	if hits.Load() != 1 {
		t.Fatalf("probe race hits = %d, want 1", hits.Load())
	}
	// The retry's deterministic UUID does not change with the same operation_id.
	v1 := idSwapVariantsFor(orig, nil, nil, "op-a")
	v2 := idSwapVariantsFor(orig, nil, nil, "op-a")
	if len(v1) != 1 || len(v2) != 1 || v1[0].name != v2[0].name {
		t.Fatalf("deterministic uuid differs: %+v vs %+v", variantNames(v1), variantNames(v2))
	}
}

func TestReplayRedirectsShareActionAndReconstructFinal(t *testing.T) {
	env := newActionEnv(t)
	ctx := context.Background()
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			hits.Add(1)
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			hits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "final-body")
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	orig := env.seedCapture(t, upstream.URL+"/start", http.MethodGet, nil, "redirect-orig",
		[]model.Header{{Name: "Content-Type", Value: "text/plain"}}, 302)
	p := config.Principal{ProjectID: "proj", AgentID: "agent-a",
		Permissions: config.PermissionRead | config.PermissionActive | config.PermissionRaw}
	req := model.ReplayRequest{ClientOperationID: "op-redirect", FollowRedirects: true}

	res, err := env.active.Replay(ctx, p, orig.ID, req)
	if err != nil {
		t.Fatalf("Replay redirect: %v", err)
	}
	if res.Status != 200 || res.Body != "final-body" || hits.Load() != 2 {
		t.Fatalf("redirect result = %+v hits=%d", res, hits.Load())
	}
	caps, err := env.st.ListCapturesByAction(ctx, "proj", model.ActionKindReplay, "op-redirect", 0)
	if err != nil || len(caps) != 2 {
		t.Fatalf("redirect captures = %d err=%v", len(caps), err)
	}
	rec, _, err := env.st.GetAction(ctx, "proj", model.ActionKindReplay, "op-redirect")
	if err != nil || rec.State != model.ActionStateTerminal || len(rec.Variants) != 1 || rec.Variants[0].CaptureID != res.CaptureID {
		t.Fatalf("redirect action = %+v err=%v", rec, err)
	}
	retry, err := env.active.Replay(ctx, p, orig.ID, req)
	if err != nil {
		t.Fatalf("Replay redirect retry: %v", err)
	}
	if hits.Load() != 2 || retry.Status != 200 || retry.Body != "final-body" || retry.CaptureID != res.CaptureID {
		t.Fatalf("redirect retry = %+v hits=%d", retry, hits.Load())
	}
}

func TestReplayExpiredTombstoneAndUnresolvedRetry(t *testing.T) {
	env := newActionEnv(t)
	ctx := context.Background()
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok-body")
	}))
	defer upstream.Close()
	orig := env.seedCapture(t, upstream.URL+"/exp", http.MethodGet, nil, "orig-body", nil, 200)
	p := config.Principal{ProjectID: "proj", AgentID: "agent-a",
		Permissions: config.PermissionRead | config.PermissionActive | config.PermissionRaw}
	req := model.ReplayRequest{ClientOperationID: "op-expire"}
	if _, err := env.active.Replay(ctx, p, orig.ID, req); err != nil {
		t.Fatalf("Replay seed: %v", err)
	}
	hitsBefore := hits.Load()
	// Retention advances into the future and purges the terminal action's captures:
	// the identity row remains as an expired tombstone.
	if _, err := env.st.EnforceRetention(ctx, store.RetentionPolicy{
		MaxAge: 7 * 24 * time.Hour,
		Now:    time.Now().UTC().Add(30 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("EnforceRetention: %v", err)
	}
	rec, ok, err := env.st.GetAction(ctx, "proj", model.ActionKindReplay, "op-expire")
	if err != nil || !ok || rec.State != model.ActionStateExpired {
		t.Fatalf("expired action = %+v ok=%v err=%v", rec, ok, err)
	}
	if _, err := env.active.Replay(ctx, p, orig.ID, req); !errors.Is(err, model.ErrOperationExpired) {
		t.Fatalf("retry expired = %v, want ErrOperationExpired", err)
	}
	if hits.Load() != hitsBefore {
		t.Fatalf("expired retry sent network")
	}

	// Unresolved action: the retry does not resend.
	orig2 := env.seedCapture(t, upstream.URL+"/unres", http.MethodGet, nil, "orig2", nil, 200)
	session := effectiveReplaySession(p, orig2, "")
	digest := replayCommandDigest(p.ProjectID, p.AgentID, orig2.ID, model.ReplayRequest{}, session)
	resv, err := env.st.ReserveAction(ctx, model.ActionReservation{
		ProjectID:     p.ProjectID,
		Action:        model.ActionKindReplay,
		OperationID:   "op-unresolved-retry",
		CommandSHA256: digest,
		AgentID:       p.AgentID,
		Session:       session,
		CaptureID:     orig2.ID,
		Variants:      []model.ActionVariantReservation{{VariantIndex: 0, VariantSHA256: "v0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.BeginActionVariant(ctx, resv.Action.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := env.st.MarkActionVariantUnresolved(ctx, resv.Action.ID, 0, "timeout"); err != nil {
		t.Fatal(err)
	}
	hitsBefore = hits.Load()
	_, err = env.active.Replay(ctx, p, orig2.ID, model.ReplayRequest{ClientOperationID: "op-unresolved-retry"})
	if !errors.Is(err, model.ErrOperationUnresolved) {
		t.Fatalf("unresolved retry = %v, want ErrOperationUnresolved", err)
	}
	if hits.Load() != hitsBefore {
		t.Fatalf("unresolved retry sent network")
	}
}
