package capture

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

// sessionAuthenticator returns a principal with session and optional internal.
type sessionAuthenticator struct {
	internal bool
}

func (a sessionAuthenticator) AuthenticateProxy(string) (config.Principal, error) {
	return config.Principal{
		AgentID:     "agent-a",
		ProjectID:   "proj",
		Permissions: config.PermissionCapture,
		Session:     "run-1",
		Internal:    a.internal,
	}, nil
}

func startTestManager(t *testing.T, store *fakeStore, auth ProxyAuthenticator, projects []config.Project, opts ...func(*Options)) string {
	t.Helper()
	proxyAddr := reserveTestAddr(t)
	o := Options{
		ProxyAddr: proxyAddr,
		DataDir:   t.TempDir(),
		Limits: config.Limits{
			MaxConcurrentCaptures: 8,
			AdmissionQueue:        8,
			MaxBodyBytes:          1 << 20,
			MaxWSMessageBytes:     1 << 20,
		},
		Projects:        projects,
		Authenticator:   auth,
		Store:           store,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		DialTimeout:     2 * time.Second,
		StoreTimeout:    2 * time.Second,
		CaptureIDHeader: true,
	}
	for _, fn := range opts {
		fn(&o)
	}
	m, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := m.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = m.Shutdown(ctx)
	})
	waitTestProxyReady(t, proxyAddr)
	return proxyAddr
}

func rawProxyGet(t *testing.T, proxyAddr, target string, extra map[string]string) (*http.Response, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	host := strings.TrimPrefix(target, "http://")
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic cnVuLTE6dG9rZW4=\r\nConnection: close\r\n", target, host)
	for k, v := range extra {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func waitFinalized(t *testing.T, store *fakeStore, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		store.mu.Lock()
		got := len(store.finalized)
		store.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("finalized captures = %d, want %d", got, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A normal HTTP GET is confirmed in Begin + Finalize, without UpdateCapture.
func TestPlainHTTPHasNoIntermediateUpdates(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello")
	}))
	defer upstream.Close()
	store := &fakeStore{}
	proxyAddr := startTestManager(t, store, sessionAuthenticator{}, []config.Project{{ID: "proj", AllowPrivate: true}})

	resp, body := rawProxyGet(t, proxyAddr, upstream.URL+"/x", nil)
	if resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	waitFinalized(t, store, 1)
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.updates != 0 {
		t.Fatalf("UpdateCapture calls = %d, want 0 for a plain GET", store.updates)
	}
	if got := store.finalized[0].Session; got != "run-1" {
		t.Fatalf("session = %q, want run-1", got)
	}
	if id := resp.Header.Get(CaptureIDHeader); id == "" || id != store.begun[0].ID {
		t.Fatalf("capture id header = %q, want %q", id, store.begun[0].ID)
	}
	for _, h := range store.finalized[0].Response.Headers {
		if strings.EqualFold(h.Name, CaptureIDHeader) {
			t.Fatal("capture id header must not be persisted")
		}
	}
}

// An SSE is persisted in Responseheaders to be queryable in flight.
func TestEventStreamPersistsInFlight(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: one\n\n")
	}))
	defer upstream.Close()
	store := &fakeStore{}
	proxyAddr := startTestManager(t, store, sessionAuthenticator{}, []config.Project{{ID: "proj", AllowPrivate: true}})

	rawProxyGet(t, proxyAddr, upstream.URL+"/sse", nil)
	waitFinalized(t, store, 1)
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.updates < 1 {
		t.Fatalf("UpdateCapture calls = %d, want >= 1 for SSE", store.updates)
	}
}

// X-Packetloom-* headers never reach upstream or the capture; for a normal
// principal they do not change agent/session/replay_of.
func TestInternalHeadersAreStrippedForEveryPrincipal(t *testing.T) {
	for _, internal := range []bool{false, true} {
		t.Run(fmt.Sprintf("internal=%v", internal), func(t *testing.T) {
			var seen http.Header
			var mu sync.Mutex
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = r.Header.Clone()
				mu.Unlock()
				fmt.Fprint(w, "ok")
			}))
			defer upstream.Close()
			store := &fakeStore{}
			proxyAddr := startTestManager(t, store, sessionAuthenticator{internal: internal}, []config.Project{{ID: "proj", AllowPrivate: true}})
			rawProxyGet(t, proxyAddr, upstream.URL+"/r", map[string]string{
				HeaderReplayOf:      "cap_original",
				HeaderReplayAgent:   "agent-b",
				HeaderReplaySession: "replay-7",
			})
			waitFinalized(t, store, 1)
			mu.Lock()
			for name := range seen {
				if strings.HasPrefix(strings.ToLower(name), "x-packetloom-") {
					t.Fatalf("upstream received internal header %s", name)
				}
			}
			mu.Unlock()
			store.mu.Lock()
			defer store.mu.Unlock()
			c := store.finalized[0]
			for _, h := range c.Request.Headers {
				if strings.HasPrefix(strings.ToLower(h.Name), "x-packetloom-") {
					t.Fatalf("capture persisted internal header %s", h.Name)
				}
			}
			if internal {
				if c.AgentID != "agent-b" || c.Session != "replay-7" || c.ReplayOf != "cap_original" {
					t.Fatalf("internal meta not applied: agent=%q session=%q replay_of=%q", c.AgentID, c.Session, c.ReplayOf)
				}
			} else if c.AgentID != "agent-a" || c.Session != "run-1" || c.ReplayOf != "" {
				t.Fatalf("non-internal principal changed attribution: agent=%q session=%q replay_of=%q", c.AgentID, c.Session, c.ReplayOf)
			}
		})
	}
}

// Internal action headers: only honored with an Internal=true principal, they
// are validated (charset/index) and never reach upstream or the corpus.
func TestInternalActionHeadersRequireInternalAndValidCharset(t *testing.T) {
	run := func(t *testing.T, internal bool, extra map[string]string, wantAction, wantKind string, wantVariant int) {
		t.Helper()
		var seen http.Header
		var mu sync.Mutex
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = r.Header.Clone()
			mu.Unlock()
			fmt.Fprint(w, "ok")
		}))
		defer upstream.Close()
		store := &fakeStore{}
		proxyAddr := startTestManager(t, store, sessionAuthenticator{internal: internal},
			[]config.Project{{ID: "proj", AllowPrivate: true}})
		rawProxyGet(t, proxyAddr, upstream.URL+"/action", extra)
		waitFinalized(t, store, 1)
		mu.Lock()
		for name := range seen {
			if strings.HasPrefix(strings.ToLower(name), "x-packetloom-") {
				t.Fatalf("upstream received internal header %s", name)
			}
		}
		mu.Unlock()
		store.mu.Lock()
		defer store.mu.Unlock()
		c := store.finalized[0]
		for _, h := range c.Request.Headers {
			if strings.HasPrefix(strings.ToLower(h.Name), "x-packetloom-") {
				t.Fatalf("capture persisted internal header %s", h.Name)
			}
		}
		if c.ActionOperationID != wantAction || c.ActionKind != wantKind || c.ActionVariantIndex != wantVariant {
			t.Fatalf("action meta = %q/%q/%d, want %q/%q/%d",
				c.ActionOperationID, c.ActionKind, c.ActionVariantIndex, wantAction, wantKind, wantVariant)
		}
	}

	valid := map[string]string{
		HeaderActionID:           "op:valid.1_2-3",
		HeaderActionKind:         "replay",
		HeaderActionVariantIndex: "7",
		"X-Packetloom-Extra":     "spoof",
	}
	t.Run("non_internal_spoof_ignored", func(t *testing.T) {
		extra := map[string]string{}
		for k, v := range valid {
			extra[k] = v
		}
		extra[HeaderReplayOf] = "cap_orig"
		extra[HeaderReplayAgent] = "agent-evil"
		extra[HeaderReplaySession] = "evil-session"
		run(t, false, extra, "", "", 0)
	})
	t.Run("internal_valid", func(t *testing.T) {
		run(t, true, valid, "op:valid.1_2-3", "replay", 7)
	})
	t.Run("internal_invalid_charset_ignored", func(t *testing.T) {
		for _, bad := range []map[string]string{
			{HeaderActionID: "bad#id", HeaderActionKind: "replay", HeaderActionVariantIndex: "0"},
			{HeaderActionID: "op-1", HeaderActionKind: "evil", HeaderActionVariantIndex: "0"},
			{HeaderActionID: "op-1", HeaderActionKind: "probe", HeaderActionVariantIndex: "60"},
			{HeaderActionID: "op-1", HeaderActionKind: "probe", HeaderActionVariantIndex: "-1"},
			{HeaderActionID: strings.Repeat("a", 65), HeaderActionKind: "probe", HeaderActionVariantIndex: "0"},
		} {
			run(t, true, bad, "", "", 0)
		}
	})
}

// countingResolver cuenta resoluciones.
type countingResolver struct {
	calls   atomic.Int32
	answers map[string][]string
}

func (r *countingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	raw, ok := r.answers[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, a := range raw {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

// allow_private=false: 403 for loopback/link-local/private destinations without
// invoking the dialer; explicit lists govern over the filter.
func TestPrivateDestinationsRejectedEarly(t *testing.T) {
	store := &fakeStore{}
	proxyAddr := startTestManager(t, store, sessionAuthenticator{}, []config.Project{{ID: "proj"}}, func(o *Options) {
		o.Resolver = &countingResolver{answers: map[string][]string{"internal.test": {"10.1.2.3"}}}
	})
	for _, target := range []string{
		"http://127.0.0.1:9/x",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.5/x",
		"http://internal.test/x",
	} {
		resp, body := rawProxyGet(t, proxyAddr, target, nil)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "allow_private") {
			t.Fatalf("%s: status=%d body=%q, want 403 private", target, resp.StatusCode, body)
		}
	}
	store.mu.Lock()
	begun := len(store.begun)
	store.mu.Unlock()
	if begun != 0 {
		t.Fatalf("private destinations opened %d captures, want 0", begun)
	}

	// Explicit list: the list governs even if the destination is private.
	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "listed",
		AllowedHosts: []HostPort{{Host: "internal.test", Port: 80}},
	}}, &countingResolver{answers: map[string][]string{"internal.test": {"10.1.2.3"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := checker.EarlyPrivateCheck(context.Background(), "listed", "internal.test"); err != nil {
		t.Fatalf("explicit list must win over private filter: %v", err)
	}
	if _, err := checker.ResolveAndAuthorize(context.Background(), "listed", "internal.test", 80); err != nil {
		t.Fatalf("explicit list must authorize private address: %v", err)
	}
}

// Early check resolves nothing with allow_private and the cache avoids
// resolving again for each request.
func TestEarlyCheckResolverCalls(t *testing.T) {
	open := &countingResolver{answers: map[string][]string{"pub.test": {"93.184.216.34"}}}
	checker, err := newScopeChecker([]ProjectScope{{ProjectID: "priv", AllowPrivate: true}, {ProjectID: "open"}}, open)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := checker.EarlyPrivateCheck(context.Background(), "priv", "pub.test"); err != nil {
			t.Fatal(err)
		}
	}
	if got := open.calls.Load(); got != 0 {
		t.Fatalf("allow_private project resolved %d times, want 0", got)
	}
	for i := 0; i < 20; i++ {
		if err := checker.EarlyPrivateCheck(context.Background(), "open", "pub.test"); err != nil {
			t.Fatal(err)
		}
		if _, err := checker.ResolveAndAuthorize(context.Background(), "open", "pub.test", 443); err != nil {
			t.Fatal(err)
		}
	}
	if got := open.calls.Load(); got != 1 {
		t.Fatalf("resolver calls = %d, want 1 (cached)", got)
	}
	// A DNS error does not turn into an early rejection and is not cached.
	if err := checker.EarlyPrivateCheck(context.Background(), "open", "missing.test"); err != nil {
		t.Fatalf("dns failure must not reject early: %v", err)
	}
	before := open.calls.Load()
	_ = checker.EarlyPrivateCheck(context.Background(), "open", "missing.test")
	if open.calls.Load() != before+1 {
		t.Fatal("dns failures must not be cached")
	}
}

// An upstream cannot forge X-Packetloom-Capture-Id: the like-named header is
// replaced (or removed if the header is disabled).
func TestUpstreamCannotSpoofCaptureID(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(CaptureIDHeader, "cap_forged")
		fmt.Fprint(w, "x")
	}))
	defer upstream.Close()
	for _, enabled := range []bool{true, false} {
		store := &fakeStore{}
		proxyAddr := startTestManager(t, store, sessionAuthenticator{}, []config.Project{{ID: "proj", AllowPrivate: true}},
			func(o *Options) { o.CaptureIDHeader = enabled })
		resp, _ := rawProxyGet(t, proxyAddr, upstream.URL+"/s", nil)
		got := resp.Header.Get(CaptureIDHeader)
		if got == "cap_forged" {
			t.Fatalf("enabled=%v: upstream spoofed capture id", enabled)
		}
		if enabled && got == "" {
			t.Fatal("capture id header missing")
		}
	}
}

// A failed in-flight update does not mark the capture or cut the flow:
// Finalize remains the authoritative confirmation.
func TestFailedInFlightUpdateIsNotFatal(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: one\n\n")
	}))
	defer upstream.Close()
	store := &fakeStore{updateErr: errors.New("writer busy")}
	proxyAddr := startTestManager(t, store, sessionAuthenticator{}, []config.Project{{ID: "proj", AllowPrivate: true}})
	resp, body := rawProxyGet(t, proxyAddr, upstream.URL+"/sse", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "data: one") {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	waitFinalized(t, store, 1)
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.updates < 1 {
		t.Fatal("expected an in-flight update attempt")
	}
	if got := store.finalized[0].State; got != model.CaptureStateComplete {
		t.Fatalf("state = %s, want complete despite failed in-flight update", got)
	}
}

func TestIsPrivateAddrCoversEmbeddedAndThisNet(t *testing.T) {
	for _, a := range []string{"0.1.2.3", "64:ff9b::a00:1", "64:ff9b::7f00:1", "2002:a00:1::1", "2002:a9fe:a9fe::1", "::ffff:10.0.0.1"} {
		if !isPrivateAddr(netip.MustParseAddr(a)) {
			t.Fatalf("%s must be private", a)
		}
	}
	for _, a := range []string{"93.184.216.34", "64:ff9b::5db8:d822", "2002:5db8:d822::1", "2606:4700::1111"} {
		if isPrivateAddr(netip.MustParseAddr(a)) {
			t.Fatalf("%s must be public", a)
		}
	}
}
