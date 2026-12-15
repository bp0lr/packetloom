package capture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	uuid "github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
	realstore "github.com/packetloom/packetloom/internal/store"
)

// ---- fixtures ----

type fakeResolver struct {
	answers map[string][]string
	err     error
}

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if r.err != nil {
		return nil, r.err
	}
	raw, ok := r.answers[host]
	if !ok {
		return nil, errors.New("no answer")
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

type fakeBodyWriter struct {
	mu         sync.Mutex
	ctx        context.Context
	max        int64
	stored     int64
	observed   int64
	hash       hashWriter
	aborted    bool
	finished   bool
	failWrite  bool
	failFinish bool
	ref        model.BodyRef
}

type hashWriter interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
}

func newFakeBodyWriter(max int64) *fakeBodyWriter {
	return &fakeBodyWriter{max: max, hash: sha256.New()}
}

var errFakeWrite = errors.New("fake body write failure")

func (w *fakeBodyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// The real BodyWriter retains the context received in NewBodyWriter and
	// consults it on each Write; the fake replicates that observable contract.
	if w.ctx != nil {
		if err := w.ctx.Err(); err != nil {
			return 0, err
		}
	}
	if w.finished || w.aborted {
		return 0, errors.New("writer closed")
	}
	if w.failWrite {
		w.observed += int64(len(p))
		return 0, errFakeWrite
	}
	w.observed += int64(len(p))
	room := w.max - w.stored
	if room > 0 {
		take := int64(len(p))
		if take > room {
			take = room
		}
		_, _ = w.hash.Write(p[:take])
		w.stored += take
	}
	return len(p), nil
}

func (w *fakeBodyWriter) Finish() (model.BodyRef, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.aborted {
		return model.BodyRef{}, errors.New("aborted")
	}
	if w.failFinish {
		return model.BodyRef{}, errors.New("fake finish failure")
	}
	if w.finished {
		return w.ref, nil
	}
	w.finished = true
	w.ref = model.BodyRef{
		StoredSHA256:  hex.EncodeToString(w.hash.Sum(nil)),
		StoredBytes:   w.stored,
		ObservedBytes: w.observed,
		Truncated:     w.observed > w.stored,
	}
	if w.ref.Truncated {
		w.ref.Reason = model.TruncationReasonMaxStoredBytes
	}
	return w.ref, nil
}

func (w *fakeBodyWriter) Abort() error {
	w.mu.Lock()
	w.aborted = true
	w.mu.Unlock()
	return nil
}

type fakeStore struct {
	mu        sync.Mutex
	updates   int
	updateErr error
	begun     []model.Capture
	finalized []model.Capture
	ws        []model.WebSocketMessage
	beginErr  error
	appendErr error
	writers   []*fakeBodyWriter
	wsSeq     int64
}

func (s *fakeStore) BeginCapture(_ context.Context, c model.Capture) (model.Capture, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.beginErr != nil {
		return model.Capture{}, s.beginErr
	}
	c.ID = "cap-" + uuid.NewString()
	c.Sequence = int64(len(s.begun) + 1)
	s.begun = append(s.begun, c)
	return c, nil
}

func (s *fakeStore) UpdateCapture(context.Context, model.Capture) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updates++
	return s.updateErr
}

func (s *fakeStore) FinalizeCapture(_ context.Context, c model.Capture) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finalized = append(s.finalized, c)
	return nil
}

func (s *fakeStore) NewBodyWriter(ctx context.Context, _ string, max int64) (model.BodyWriter, error) {
	w := newFakeBodyWriter(max)
	w.ctx = ctx
	s.mu.Lock()
	s.writers = append(s.writers, w)
	s.mu.Unlock()
	return w, nil
}

func (s *fakeStore) AppendWebSocket(_ context.Context, m model.WebSocketMessage) (model.WebSocketMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.appendErr != nil {
		return model.WebSocketMessage{}, s.appendErr
	}
	s.wsSeq++
	m.ID = "ws-" + uuid.NewString()
	m.Sequence = s.wsSeq
	s.ws = append(s.ws, m)
	return m, nil
}

func testManager(t *testing.T, store model.Writer, resolver Resolver) *Manager {
	t.Helper()
	m := &Manager{
		opts: Options{
			Limits: config.Limits{
				MaxConcurrentCaptures: 8,
				AdmissionQueue:        8,
				MaxBodyBytes:          16 << 20,
				MaxWSMessageBytes:     1 << 20,
			},
			MaxWebSocketStoredBytesPerConnection: 64 << 20,
			StoreTimeout:                         time.Second,
		},
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		store:    store,
		lim:      newLimiter(8, 8, time.Second),
		baseCtx:  context.Background(),
		flows:    make(map[uuid.UUID]*flowState),
		conns:    make(map[uuid.UUID]net.Conn),
		connData: make(map[uuid.UUID]*connState),
	}
	scope, err := newScopeChecker([]ProjectScope{{
		ProjectID: "proj",
		AllowedHosts: []HostPort{
			{Host: "allowed.test", Port: 443},
			{Host: "lab.test", Port: 8443},
			{Host: "127.0.0.1", Port: 8080},
		},
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	}}, resolver)
	if err != nil {
		t.Fatalf("scope: %v", err)
	}
	m.scope = scope
	m.dial = NewDialer(scope, time.Second)
	return m
}

func newFlow(method, rawURL string) *proxy.Flow {
	u, _ := url.Parse(rawURL)
	conn := &proxy.ConnContext{ClientConn: &proxy.ClientConn{Id: uuid.New()}}
	return &proxy.Flow{
		Id:          uuid.New(),
		ConnContext: conn,
		Request: &proxy.Request{
			Method: method,
			URL:    u,
			Proto:  "HTTP/1.1",
			Header: make(map[string][]string),
		},
		Response:  nil,
		StartTime: time.Now(),
	}
}

func attachState(m *Manager, f *proxy.Flow, principal configPrincipal) *connState {
	st := &connState{principal: principal}
	f.ConnContext.UserData = st
	return st
}

// ---- scope ----

func TestScopeExplicitHostAllowlistDeniesUnlisted(t *testing.T) {
	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "proj",
		AllowedHosts: []HostPort{{Host: "allowed.test", Port: 443}},
	}}, fakeResolver{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		project, host string
		port          int
	}{
		{"unknown", "allowed.test", 443},
		{"proj", "other.test", 443},
		{"proj", "allowed.test", 8443},
	} {
		if err := checker.HostAllowed(tc.project, tc.host, tc.port); err == nil {
			t.Fatalf("expected denial for %s %s:%d", tc.project, tc.host, tc.port)
		}
	}
	if err := checker.HostAllowed("proj", "ALLOWED.test.", 443); err != nil {
		t.Fatalf("exact host should be allowed: %v", err)
	}
}

func TestScopeOpenProjectAllowsEveryDestination(t *testing.T) {
	resolver := fakeResolver{answers: map[string][]string{
		"mixed.test": {
			"93.184.216.34", "10.1.2.3", "127.0.0.1", "169.254.1.1",
			"100.64.0.1", "192.0.2.5", "2001:4860:4860::8888", "fd00::1",
			"fe80::1", "::ffff:10.0.0.1", "10.1.2.3",
		},
	}}
	checker, err := newScopeChecker([]ProjectScope{{ProjectID: "open", AllowPrivate: true}}, resolver)
	if err != nil {
		t.Fatal(err)
	}

	// With no declared lists, any valid host/port passes the static check; no
	// `deny` is inferred from being private, loopback or link-local.
	for _, hp := range []struct {
		host string
		port int
	}{
		{"public.test", 443},
		{"private.test", 8080},
		{"localhost", 80},
		{"allowed.test", 8443},
		{"169.254.169.254", 80},
		{"[::1]", 65535},
	} {
		if err := checker.HostAllowed("open", hp.host, hp.port); err != nil {
			t.Fatalf("open project rejected %s:%d: %v", hp.host, hp.port, err)
		}
	}

	// Resolution preserves order, deduplicates and unmaps without filtering by
	// range: all families and classes are approved.
	addrs, err := checker.ResolveAndAuthorize(context.Background(), "open", "mixed.test", 443)
	if err != nil {
		t.Fatalf("open resolve: %v", err)
	}
	want := []string{
		"93.184.216.34", "10.1.2.3", "127.0.0.1", "169.254.1.1",
		"100.64.0.1", "192.0.2.5", "2001:4860:4860::8888", "fd00::1",
		"fe80::1", "10.0.0.1",
	}
	if len(addrs) != len(want) {
		t.Fatalf("open resolve returned %v, want %v", addrs, want)
	}
	for i, addr := range addrs {
		if addr.String() != want[i] {
			t.Fatalf("open resolve[%d] = %s, want %s (order/dedup/unmap)", i, addr, want[i])
		}
	}

	// IP literals require neither allowed_hosts nor allowed_cidrs.
	for _, literal := range []string{
		"127.0.0.1", "169.254.169.254", "10.255.255.254",
		"100.64.0.7", "2001:db8::1", "::1",
		// 0.0.0.0 and :: are valid addresses: they are not blocked on their own.
		"0.0.0.0", "::",
	} {
		addrs, err := checker.ResolveAndAuthorize(context.Background(), "open", literal, 80)
		if err != nil || len(addrs) != 1 || addrs[0].String() != literal {
			t.Fatalf("open literal %s = %v, %v", literal, addrs, err)
		}
	}
}

func TestScopeOpenProjectStillValidatesHostAndPort(t *testing.T) {
	checker, err := newScopeChecker([]ProjectScope{{ProjectID: "open"}}, fakeResolver{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		host string
		port int
	}{
		{"", 443},
		{"bad/host", 443},
		{"host.test", 0},
		{"host.test", -1},
		{"host.test", 65536},
	} {
		if err := checker.HostAllowed("open", bad.host, bad.port); err == nil {
			t.Fatalf("open project accepted invalid target %q:%d", bad.host, bad.port)
		}
	}
	if err := checker.HostAllowed("missing", "host.test", 443); err == nil {
		t.Fatal("unknown project must always be rejected")
	}
}

func TestScopeHostAllowlistDoesNotRequireCIDRForPrivateDNS(t *testing.T) {
	resolver := fakeResolver{answers: map[string][]string{
		"lab.test": {"10.0.0.5", "127.0.0.1"},
	}}
	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "proj",
		AllowedHosts: []HostPort{{Host: "lab.test", Port: 8443}},
	}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	// The listed host resolves to non-public addresses and there is no CIDR:
	// the host+port allowlist is the only declared limit.
	addrs, err := checker.ResolveAndAuthorize(context.Background(), "proj", "lab.test", 8443)
	if err != nil || len(addrs) != 2 {
		t.Fatalf("allowlisted private DNS = %v, %v", addrs, err)
	}
	if err := checker.HostAllowed("proj", "other.test", 8443); err == nil {
		t.Fatal("host outside the explicit allowlist must be rejected")
	}
	if err := checker.HostAllowed("proj", "lab.test", 443); err == nil {
		t.Fatal("port outside the explicit allowlist must be rejected")
	}
}

func TestScopeCIDRRestrictsLiteralsAndDNS(t *testing.T) {
	resolver := fakeResolver{answers: map[string][]string{
		"mixed.test":   {"93.184.216.34", "10.0.0.7", "2001:db8::9"},
		"outside.test": {"93.184.216.34"},
	}}
	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID: "proj",
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("2001:db8::/32"),
		},
	}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	addrs, err := checker.ResolveAndAuthorize(ctx, "proj", "mixed.test", 443)
	if err != nil || len(addrs) != 2 || addrs[0].String() != "10.0.0.7" || addrs[1].String() != "2001:db8::9" {
		t.Fatalf("CIDR-filtered DNS = %v, %v; want the two matching addresses", addrs, err)
	}

	// A public literal does not bypass the explicit CIDR filter.
	if _, err := checker.ResolveAndAuthorize(ctx, "proj", "93.184.216.34", 80); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("public literal outside allowed CIDRs must be rejected, got %v", err)
	}
	if _, err := checker.ResolveAndAuthorize(ctx, "proj", "2001:4860:4860::8888", 80); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("public IPv6 literal outside allowed CIDRs must be rejected, got %v", err)
	}
	// A private literal authorized by the declared network does pass.
	if addrs, err := checker.ResolveAndAuthorize(ctx, "proj", "10.1.2.3", 80); err != nil || len(addrs) != 1 {
		t.Fatalf("literal inside allowed CIDR = %v, %v", addrs, err)
	}
	if addrs, err := checker.ResolveAndAuthorize(ctx, "proj", "2001:db8::5", 80); err != nil || len(addrs) != 1 {
		t.Fatalf("IPv6 literal inside allowed CIDR = %v, %v", addrs, err)
	}
	// A name that only resolves outside the filter is rejected with the real
	// cause.
	if _, err := checker.ResolveAndAuthorize(ctx, "proj", "outside.test", 443); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("DNS entirely outside allowed CIDRs must be rejected, got %v", err)
	}
}

func TestScopeIPv4MappedCIDRIsUsable(t *testing.T) {
	resolver := fakeResolver{answers: map[string][]string{
		"mapped.test":  {"10.1.2.3"},
		"outside.test": {"192.168.1.5"},
	}}
	ctx := context.Background()
	mapped := netip.MustParsePrefix("::ffff:10.0.0.0/104")

	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "proj",
		AllowedCIDRs: []netip.Prefix{mapped},
	}}, resolver)
	if err != nil {
		t.Fatalf("usable IPv4-mapped CIDR must be accepted: %v", err)
	}
	if addrs, err := checker.ResolveAndAuthorize(ctx, "proj", "10.1.2.3", 80); err != nil || len(addrs) != 1 {
		t.Fatalf("mapped CIDR must allow literal inside: %v, %v", addrs, err)
	}
	if addrs, err := checker.ResolveAndAuthorize(ctx, "proj", "mapped.test", 80); err != nil || len(addrs) != 1 {
		t.Fatalf("mapped CIDR must allow DNS inside: %v, %v", addrs, err)
	}
	if _, err := checker.ResolveAndAuthorize(ctx, "proj", "11.1.2.3", 80); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("mapped CIDR must reject literal outside, got %v", err)
	}
	if _, err := checker.ResolveAndAuthorize(ctx, "proj", "outside.test", 80); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("mapped CIDR must reject DNS outside, got %v", err)
	}

	// With allowed_hosts declared, the same CIDR remains the IP limit and
	// intersects with host+port.
	withHost, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "proj",
		AllowedHosts: []HostPort{{Host: "mapped.test", Port: 80}},
		AllowedCIDRs: []netip.Prefix{mapped},
	}}, resolver)
	if err != nil {
		t.Fatalf("mapped CIDR with host allowlist must be accepted: %v", err)
	}
	if addrs, err := withHost.ResolveAndAuthorize(ctx, "proj", "mapped.test", 80); err != nil || len(addrs) != 1 {
		t.Fatalf("mapped CIDR with host allowlist must allow inside: %v, %v", addrs, err)
	}

	// A mapped prefix shorter than the 96 mapping bits is rejected without
	// being reinterpreted as another network.
	if _, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "proj",
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/95")},
	}}, resolver); err == nil {
		t.Fatal("IPv4-mapped CIDR shorter than /96 must be rejected")
	}
}

func TestScopeHostAndCIDRFiltersIntersect(t *testing.T) {
	resolver := fakeResolver{answers: map[string][]string{
		"allowed.test": {"93.184.216.34", "10.0.0.9"},
		"other.test":   {"10.0.0.9"},
	}}
	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID: "proj",
		AllowedHosts: []HostPort{
			{Host: "allowed.test", Port: 443},
			{Host: "192.168.1.10", Port: 443},
		},
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	addrs, err := checker.ResolveAndAuthorize(ctx, "proj", "allowed.test", 443)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "10.0.0.9" {
		t.Fatalf("AND filter DNS = %v, %v", addrs, err)
	}
	// The literal is in allowed_hosts but outside the CIDR: rejected by IP.
	if _, err := checker.ResolveAndAuthorize(ctx, "proj", "192.168.1.10", 443); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("literal listed as host but outside CIDR must be rejected, got %v", err)
	}
	// The host is not listed even though its IP falls in the CIDR: rejected.
	if _, err := checker.ResolveAndAuthorize(ctx, "proj", "other.test", 443); !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("host outside allowlist must be rejected even inside CIDR, got %v", err)
	}
}

func TestScopeRejectsFailedOrEmptyResolution(t *testing.T) {
	ctx := context.Background()
	empty, err := newScopeChecker([]ProjectScope{{ProjectID: "open"}},
		fakeResolver{answers: map[string][]string{"empty.test": {}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := empty.ResolveAndAuthorize(ctx, "open", "empty.test", 443); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("empty resolution must be rejected, got %v", err)
	}
	failing, err := newScopeChecker([]ProjectScope{{ProjectID: "open"}},
		fakeResolver{err: errors.New("dns unavailable")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failing.ResolveAndAuthorize(ctx, "open", "down.test", 443); !errors.Is(err, ErrUntrustedDestination) {
		t.Fatalf("resolution error must be rejected, got %v", err)
	}
}

func TestDialPinsApprovedAddress(t *testing.T) {
	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "proj",
		AllowedHosts: []HostPort{{Host: "mix.test", Port: 443}},
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("93.184.216.34/32")},
	}}, fakeResolver{answers: map[string][]string{"mix.test": {"10.0.0.9", "93.184.216.34"}}})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(checker, time.Second)
	var dialed []string
	d.dialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return &fakeConn{}, nil
	}
	if _, err := d.dialAuthorized(context.Background(), "proj", "", "tcp", "mix.test:443"); err != nil {
		t.Fatalf("dial: %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("expected pinned CIDR-approved IP, got %v", dialed)
	}

	dialed = nil
	if _, err := d.dialAuthorized(context.Background(), "proj", "other.test:443", "tcp", "mix.test:443"); !errors.Is(err, ErrHostMismatch) {
		t.Fatalf("expected host mismatch, got %v", err)
	}
	if len(dialed) != 0 {
		t.Fatal("no dial may happen on host mismatch")
	}
}

func TestDialOpenScopePinsFirstResolvedAddress(t *testing.T) {
	checker, err := newScopeChecker([]ProjectScope{{ProjectID: "proj", AllowPrivate: true}},
		fakeResolver{answers: map[string][]string{"mixed.test": {"10.0.0.9", "93.184.216.34"}}})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(checker, time.Second)
	var dialed []string
	d.dialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return &fakeConn{}, nil
	}
	if _, err := d.dialAuthorized(context.Background(), "proj", "", "tcp", "mixed.test:443"); err != nil {
		t.Fatalf("open dial: %v", err)
	}
	// Without filters, resolver order is preserved and no IP class is
	// discarded; pinning uses the first approved address.
	if len(dialed) != 1 || dialed[0] != "10.0.0.9:443" {
		t.Fatalf("open scope must pin the first resolved address, got %v", dialed)
	}
}

func TestDialRejectsWhenPolicyHasNoApprovedAddress(t *testing.T) {
	checker, err := newScopeChecker([]ProjectScope{{
		ProjectID:    "proj",
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}}, fakeResolver{answers: map[string][]string{"outside.test": {"93.184.216.34"}}})
	if err != nil {
		t.Fatal(err)
	}
	d := NewDialer(checker, time.Second)
	called := false
	d.dialContext = func(context.Context, string, string) (net.Conn, error) {
		called = true
		return &fakeConn{}, nil
	}
	for _, target := range []string{"outside.test:443", "93.184.216.34:443"} {
		if _, err := d.dialAuthorized(context.Background(), "proj", "", "tcp", target); !errors.Is(err, ErrUntrustedDestination) {
			t.Fatalf("expected ErrUntrustedDestination for %s, got %v", target, err)
		}
	}
	if called {
		t.Fatal("must not dial an address outside the explicit CIDR")
	}

	for name, resolver := range map[string]Resolver{
		"error": fakeResolver{err: errors.New("dns unavailable")},
		"empty": fakeResolver{answers: map[string][]string{"down.test": {}}},
	} {
		scope, err := newScopeChecker([]ProjectScope{{ProjectID: "proj"}}, resolver)
		if err != nil {
			t.Fatal(err)
		}
		d := NewDialer(scope, time.Second)
		called = false
		d.dialContext = func(context.Context, string, string) (net.Conn, error) {
			called = true
			return &fakeConn{}, nil
		}
		if _, err := d.dialAuthorized(context.Background(), "proj", "", "tcp", "down.test:443"); !errors.Is(err, ErrUntrustedDestination) {
			t.Fatalf("%s resolution must reject the dial, got %v", name, err)
		}
		if called {
			t.Fatalf("must not dial after %s resolution failure", name)
		}
	}
}

// ---- auth / conn state ----

func TestConnStateBindsPrincipalOnce(t *testing.T) {
	m := testManager(t, &fakeStore{}, fakeResolver{})
	conn := &proxy.ConnContext{ClientConn: &proxy.ClientConn{Id: uuid.New()}}
	principal := config.Principal{
		AgentID:     "agent-a",
		ProjectID:   "proj",
		Identity:    "user-a",
		Permissions: config.PermissionCapture | config.PermissionRead,
	}
	first, err := m.ensureConnState(conn, principal)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if conn.UserData != first {
		t.Fatal("principal must be stored in ConnContext.UserData")
	}
	second, err := m.ensureConnState(conn, principal)
	if err != nil || second != first {
		t.Fatalf("re-auth on same connection must reuse state: %v", err)
	}
	if _, err := m.ensureConnState(conn, config.Principal{AgentID: "agent-b", ProjectID: "proj"}); !errors.Is(err, model.ErrPermissionDenied) {
		t.Fatalf("expected permission denial for credential switch, got %v", err)
	}
}

func TestRejectOutOfScopeStripsProxyCredentials(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, fakeResolver{answers: map[string][]string{"allowed.test": {"93.184.216.34"}}})
	addon := &captureAddon{m: m}
	f := newFlow("GET", "https://evil.test/path")
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	f.Request.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	f.Request.Header.Set("Proxy-Connection", "keep-alive")

	addon.Requestheaders(f)

	if f.Response == nil || f.Response.StatusCode != 403 {
		t.Fatalf("expected 403, got %+v", f.Response)
	}
	if got := f.Request.Header.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("proxy credentials must be stripped before forwarding/evidence, got %q", got)
	}
	if len(store.begun) != 0 {
		t.Fatal("out-of-scope request must not begin a capture")
	}
}

func TestRejectHostMismatch(t *testing.T) {
	m := testManager(t, &fakeStore{}, fakeResolver{answers: map[string][]string{"allowed.test": {"93.184.216.34"}}})
	addon := &captureAddon{m: m}
	f := newFlow("GET", "https://allowed.test/path")
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	f.Request.Header.Set("Host", "evil.test")

	addon.Requestheaders(f)

	if f.Response == nil || f.Response.StatusCode != 403 {
		t.Fatalf("expected 403 on Host mismatch, got %+v", f.Response)
	}
}

func TestInnerHostMustMatchConnectAuthority(t *testing.T) {
	m := testManager(t, &fakeStore{}, fakeResolver{answers: map[string][]string{
		"allowed.test": {"93.184.216.34"},
		"lab.test":     {"10.0.0.9"},
	}})
	addon := &captureAddon{m: m}
	f := newFlow("GET", "https://lab.test/path")
	st := attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	st.setTunnel("allowed.test:443", "https")

	addon.Requestheaders(f)

	if f.Response == nil || f.Response.StatusCode != 403 {
		t.Fatalf("expected 403 for inner host mismatch, got %+v", f.Response)
	}
}

// ---- streaming ----

func startedState(m *Manager, f *proxy.Flow) *flowState {
	st := &flowState{
		flowID:    f.Id,
		projectID: "proj",
		capture: model.Capture{
			ID:        "cap-test",
			ProjectID: "proj",
			State:     model.CaptureStateCapturing,
		},
		started: true,
	}
	m.mu.Lock()
	m.flows[f.Id] = st
	m.mu.Unlock()
	return st
}

func TestBodyHooksStorePrefixAndEmptyBody(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	m.opts.Limits.MaxBodyBytes = 4
	addon := &captureAddon{m: m}

	f := newFlow("POST", "https://allowed.test/path")
	f.Request.Header.Set("Content-Type", "application/octet-stream")
	st := startedState(m, f)
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})

	if err := addon.RequestBodyStart(f); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := addon.RequestBodyChunk(f, []byte("0123456789")); err != nil {
		t.Fatalf("chunk: %v", err)
	}
	addon.RequestBodyEnd(f, nil)

	st.mu.Lock()
	ref := st.reqRef
	st.mu.Unlock()
	if ref == nil {
		t.Fatal("request body ref must be attached")
	}
	if ref.StoredBytes != 4 || ref.ObservedBytes != 10 || !ref.Truncated {
		t.Fatalf("unexpected body accounting: %+v", ref)
	}
	if ref.ContentType != "application/octet-stream" {
		t.Fatalf("content type not preserved: %+v", ref)
	}

	empty := newFlow("GET", "https://allowed.test/empty")
	est := startedState(m, empty)
	if err := addon.RequestBodyStart(empty); err != nil {
		t.Fatalf("empty start: %v", err)
	}
	addon.RequestBodyEnd(empty, nil)
	est.mu.Lock()
	emptyRef := est.reqRef
	est.mu.Unlock()
	if emptyRef == nil {
		t.Fatal("an observed empty body must produce a BodyRef, not nil")
	}
	if emptyRef.ObservedBytes != 0 || emptyRef.StoredBytes != 0 || emptyRef.Truncated {
		t.Fatalf("unexpected empty body ref: %+v", emptyRef)
	}
	if emptyRef.StoredSHA256 == "" {
		t.Fatal("empty body must declare SHA-256 of the empty prefix")
	}
}

func TestBodyWriteErrorAbortsAndClassifiesPersistence(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	addon := &captureAddon{m: m}
	f := newFlow("POST", "https://allowed.test/path")
	st := startedState(m, f)
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})

	if err := addon.RequestBodyStart(f); err != nil {
		t.Fatalf("start: %v", err)
	}
	store.mu.Lock()
	writer := store.writers[len(store.writers)-1]
	store.mu.Unlock()
	writer.mu.Lock()
	writer.failWrite = true
	writer.mu.Unlock()

	err := addon.RequestBodyChunk(f, []byte("data"))
	if err == nil {
		t.Fatal("chunk must surface the persistence error to abort forwarding")
	}
	f.Err = err
	addon.RequestBodyEnd(f, err)

	state, capErr := m.classify(f, st, "")
	if state != model.CaptureStateError {
		t.Fatalf("expected error state, got %s", state)
	}
	if capErr == nil || capErr.Kind != model.CaptureErrorKindPersistence {
		t.Fatalf("expected persistence kind, got %+v", capErr)
	}
	if m.LastError() == nil {
		t.Fatal("persistence failure must degrade readiness")
	}
}

func TestWebSocketMessagesAreIncrementalAndBounded(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	m.opts.MaxWebSocketStoredBytesPerConnection = 5
	addon := &captureAddon{m: m}
	f := newFlow("GET", "wss://allowed.test/socket")
	st := startedState(m, f)
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	st.mu.Lock()
	st.capture.Protocol = model.ProtocolWSS
	st.ws = &wsState{capBytes: 5}
	st.mu.Unlock()

	addon.WebSocketMessageEvent(f, &proxy.WebSocketMessage{
		Type: 1, Content: []byte("hello world"), FromClient: true, Timestamp: time.Now(),
	})
	addon.WebSocketMessageEvent(f, &proxy.WebSocketMessage{
		Type: 2, Content: []byte("tail"), FromClient: false, Timestamp: time.Now(),
	})

	// Snapshot under lock and release before any hook: AppendWebSocket takes
	// store.mu again.
	store.mu.Lock()
	initial := append([]model.WebSocketMessage(nil), store.ws...)
	store.mu.Unlock()
	if len(initial) != 2 {
		t.Fatalf("expected two incremental messages, got %d", len(initial))
	}
	first := initial[0]
	if first.Direction != model.DirectionClientToServer || first.Opcode != model.OpcodeText {
		t.Fatalf("unexpected direction/opcode: %+v", first)
	}
	if first.Body.StoredBytes != 5 || first.Body.ObservedBytes != 11 || !first.Body.Truncated {
		t.Fatalf("unexpected first body accounting: %+v", first.Body)
	}
	if first.Body.Reason != wsConnectionBudgetReason || first.State != model.WSMessageTruncated {
		t.Fatalf("unexpected truncation declaration: %+v state=%s", first.Body, first.State)
	}
	second := initial[1]
	if second.Direction != model.DirectionServerToClient || second.Opcode != model.OpcodeBinary {
		t.Fatalf("unexpected second message: %+v", second)
	}
	if second.Body.StoredBytes != 0 || second.Body.ObservedBytes != 4 || !second.Body.Truncated {
		t.Fatalf("unexpected second body accounting: %+v", second.Body)
	}

	// The connection body budget is exhausted: a real empty Close must still be
	// persisted (opcode/direction/sequence) with an empty observed BodyRef,
	// without inventing bytes or discarding metadata.
	addon.WebSocketMessageEvent(f, &proxy.WebSocketMessage{
		Type: 8, Content: nil, FromClient: true, Timestamp: time.Now(),
	})

	store.mu.Lock()
	final := append([]model.WebSocketMessage(nil), store.ws...)
	store.mu.Unlock()
	if len(final) != 3 {
		t.Fatalf("expected close event even with exhausted budget, got %d", len(final))
	}
	closeMsg := final[2]
	if closeMsg.Opcode != model.OpcodeClose || closeMsg.Direction != model.DirectionClientToServer {
		t.Fatalf("unexpected close event: %+v", closeMsg)
	}
	if closeMsg.Body.ObservedBytes != 0 || closeMsg.Body.StoredBytes != 0 || closeMsg.Body.Truncated {
		t.Fatalf("empty close must keep an empty observed BodyRef: %+v", closeMsg.Body)
	}
	if closeMsg.State != model.WSMessageComplete {
		t.Fatalf("empty close state=%s, want complete", closeMsg.State)
	}
	if closeMsg.Sequence <= second.Sequence {
		t.Fatalf("close sequence=%d must follow previous=%d", closeMsg.Sequence, second.Sequence)
	}
}

func TestWebSocketAppendFailureDegradesAndCloses(t *testing.T) {
	store := &fakeStore{appendErr: errors.New("store unavailable")}
	m := testManager(t, store, nil)
	addon := &captureAddon{m: m}
	f := newFlow("GET", "wss://allowed.test/socket")
	conn := &fakeConn{}
	f.ConnContext.ClientConn.Conn = conn
	st := startedState(m, f)
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	st.mu.Lock()
	st.ws = &wsState{capBytes: 1024}
	st.mu.Unlock()

	addon.WebSocketMessageEvent(f, &proxy.WebSocketMessage{
		Type: 1, Content: []byte("x"), FromClient: true, Timestamp: time.Now(),
	})

	st.mu.Lock()
	persistErr := st.persistErr
	ws := st.ws
	st.mu.Unlock()
	if persistErr == nil || !ws.appendFailed {
		t.Fatal("append failure must be recorded")
	}
	if m.LastError() == nil {
		t.Fatal("append failure must degrade readiness")
	}
	if !conn.closed.Load() {
		t.Fatal("uncapturable websocket traffic must be closed explicitly")
	}
}

func TestClassifyWebSocketOversizeClose(t *testing.T) {
	m := testManager(t, &fakeStore{}, nil)
	f := newFlow("GET", "wss://allowed.test/socket")
	f.WebSocket = &proxy.WebSocketData{
		CloseCode:   1009,
		CloseReason: "message_too_big",
		Err:         ErrWebSocketMessageTooLarge,
	}
	state, capErr := m.classify(f, &flowState{}, "")
	if state != model.CaptureStateError || capErr == nil || capErr.Kind != model.CaptureErrorKindProtocol {
		t.Fatalf("oversize close must be protocol error, got %s %+v", state, capErr)
	}

	normal := newFlow("GET", "wss://allowed.test/socket")
	normal.WebSocket = &proxy.WebSocketData{CloseCode: 1000}
	state, capErr = m.classify(normal, &flowState{}, "")
	if state != model.CaptureStateComplete || capErr != nil {
		t.Fatalf("normal close must complete, got %s %+v", state, capErr)
	}
}

func TestClassifyWebSocketCleanCloseCodes(t *testing.T) {
	m := testManager(t, &fakeStore{}, nil)

	for _, code := range []int{wsCloseNormalClosure, wsCloseGoingAway, wsCloseNoStatusReceived} {
		f := newFlow("GET", "wss://allowed.test/socket")
		f.WebSocket = &proxy.WebSocketData{CloseCode: code, CloseReason: "closed"}
		state, capErr := m.classify(f, &flowState{}, "")
		if state != model.CaptureStateComplete || capErr != nil {
			t.Fatalf("clean close %d must complete, got %s %+v", code, state, capErr)
		}
	}

	// Abrupt/truncated close: protocol error, never complete or "dial".
	abrupt := newFlow("GET", "wss://allowed.test/socket")
	abrupt.WebSocket = &proxy.WebSocketData{
		CloseCode:   1006,
		CloseReason: "peer_error",
		Err:         errors.New("websocket: close 1006 (abnormal closure): unexpected EOF"),
	}
	abrupt.Err = abrupt.WebSocket.Err
	state, capErr := m.classify(abrupt, &flowState{}, "")
	if state != model.CaptureStateError || capErr == nil || capErr.Kind != model.CaptureErrorKindProtocol {
		t.Fatalf("abnormal close must be protocol error, got %s %+v", state, capErr)
	}

	// A pre-upgrade failure (dial/TLS) has no WS close and keeps the terminal
	// classification (here, dial), not protocol.
	dialFailure := newFlow("GET", "wss://allowed.test/socket")
	dialFailure.WebSocket = &proxy.WebSocketData{Err: errors.New("dial tcp 10.0.0.1:443: connect: connection refused")}
	dialFailure.Err = dialFailure.WebSocket.Err
	state, capErr = m.classify(dialFailure, &flowState{}, "")
	if state != model.CaptureStateError || capErr == nil || capErr.Kind == model.CaptureErrorKindProtocol {
		t.Fatalf("pre-upgrade failure must stay a dial/TLS terminal, got %s %+v", state, capErr)
	}

	// An explicit protocol failure remains protocol.
	protocolFailure := newFlow("GET", "wss://allowed.test/socket")
	protocolFailure.WebSocket = &proxy.WebSocketData{
		CloseCode:   1009,
		CloseReason: "message_too_big",
		Err:         ErrWebSocketMessageTooLarge,
	}
	state, capErr = m.classify(protocolFailure, &flowState{}, "")
	if state != model.CaptureStateError || capErr == nil || capErr.Kind != model.CaptureErrorKindProtocol {
		t.Fatalf("protocol close must stay a protocol error, got %s %+v", state, capErr)
	}
}

func TestClassifyShutdownIsInterrupted(t *testing.T) {
	m := testManager(t, &fakeStore{}, nil)
	f := newFlow("GET", "https://allowed.test/x")
	state, capErr := m.classify(f, &flowState{}, "shutdown deadline")
	if state != model.CaptureStateInterrupted || capErr == nil || capErr.Kind != model.CaptureErrorKindCanceled {
		t.Fatalf("shutdown must interrupt, got %s %+v", state, capErr)
	}
}

// ---- fakes for net.Conn ----

type fakeAddr struct{}

func (fakeAddr) Network() string { return "tcp" }
func (fakeAddr) String() string  { return "127.0.0.1:0" }

type fakeConn struct {
	closed atomicBool
}

func (c *fakeConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *fakeConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *fakeConn) Close() error                     { c.closed.Store(true); return nil }
func (c *fakeConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (c *fakeConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBool) Store(v bool) { b.mu.Lock(); b.v = v; b.mu.Unlock() }
func (b *atomicBool) Load() bool   { b.mu.Lock(); defer b.mu.Unlock(); return b.v }

// ---- CA persistence ----

func TestCAPersistsAndRefusesPartialMaterial(t *testing.T) {
	dir := t.TempDir()
	first, err := OpenCA(dir)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	pemPublic, err := first.RootCertPEM()
	if err != nil {
		t.Fatalf("root pem: %v", err)
	}
	if bytes.Contains(pemPublic, []byte("PRIVATE KEY")) {
		t.Fatal("public CA export must never contain the private key")
	}
	block, _ := pem.Decode(pemPublic)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("public CA export must be a CERTIFICATE block")
	}

	second, err := OpenCA(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	pemAgain, err := second.RootCertPEM()
	if err != nil {
		t.Fatalf("root pem again: %v", err)
	}
	if !bytes.Equal(pemPublic, pemAgain) {
		t.Fatal("CA identity must persist across openings")
	}

	if err := os.Remove(filepath.Join(dir, caBundleFile)); err != nil {
		t.Fatalf("remove bundle: %v", err)
	}
	if _, err := OpenCA(dir); !errors.Is(err, ErrCAInconsistent) {
		t.Fatalf("partial CA material must fail closed, got %v", err)
	}
}

func TestAllowedRequestBeginsCaptureWithPrincipal(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, fakeResolver{answers: map[string][]string{"allowed.test": {"93.184.216.34"}}})
	addon := &captureAddon{m: m}
	f := newFlow("POST", "https://allowed.test/v1/items")
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj", Identity: "user-a"})
	f.Request.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	f.Request.Header.Set("Content-Type", "application/json")

	addon.Requestheaders(f)
	if f.Response != nil {
		t.Fatalf("allowed request must not be rejected: %+v", f.Response)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.begun) != 1 {
		t.Fatalf("expected one admitted capture, got %d", len(store.begun))
	}
	c := store.begun[0]
	if c.ProjectID != "proj" || c.AgentID != "agent-a" {
		t.Fatalf("capture must use the credential principal: %+v", c)
	}
	if c.Identity == nil || c.Identity.Value != "user-a" || c.Identity.Source != model.IdentitySourceCredential {
		t.Fatalf("explicit credential identity not preserved: %+v", c.Identity)
	}
	if c.Destination != "allowed.test:443" || c.Protocol != model.ProtocolHTTPS {
		t.Fatalf("unexpected destination/protocol: %s %s", c.Destination, c.Protocol)
	}
	if c.State != model.CaptureStateCapturing || c.Request.Method != "POST" {
		t.Fatalf("unexpected capture state/method: %s %s", c.State, c.Request.Method)
	}
	if !c.Request.HeadersComplete {
		t.Fatal("observed request header block must set headers_complete=true")
	}
	for _, h := range c.Request.Headers {
		if h.Name == "Proxy-Authorization" {
			t.Fatal("proxy credentials must never enter evidence")
		}
	}
}

func TestPlainWebSocketTunnelCaptureIsWS(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	addon := &captureAddon{m: m}
	f := newFlow("CONNECT", "https://lab.test:8443")
	st := attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	st.setTunnel("lab.test:8443", "https")

	handshakeURL, err := url.Parse("ws://lab.test:8443/socket")
	if err != nil {
		t.Fatal(err)
	}
	f.WebSocket = &proxy.WebSocketData{
		Handshake: &proxy.Request{
			Method: "GET",
			URL:    handshakeURL,
			Proto:  "HTTP/1.1",
			Header: http.Header{"Host": {"lab.test:8443"}},
		},
		HandshakeStatus: 101,
	}

	addon.WebSocketStart(f)

	store.mu.Lock()
	begun := len(store.begun)
	store.mu.Unlock()
	if begun != 1 {
		t.Fatalf("expected one WS capture, got %d", begun)
	}

	// The response is applied after BeginCapture (via UpdateCapture); the Begin
	// snapshot does not contain it. The real consumer state is verified.
	fs := m.flowState(f)
	if fs == nil {
		t.Fatal("websocket start should have opened a capture")
	}
	fs.mu.Lock()
	current := fs.capture
	fs.mu.Unlock()
	if current.Protocol != model.ProtocolWS {
		t.Fatalf("plain ws inside CONNECT must be ws, got %s", current.Protocol)
	}
	if current.Destination != "lab.test:8443" {
		t.Fatalf("unexpected destination %q", current.Destination)
	}
	if current.Response == nil || current.Response.Status != 101 {
		t.Fatalf("unexpected handshake response: %+v", current.Response)
	}
	if current.Request.URL != "ws://lab.test:8443/socket" {
		t.Fatalf("unexpected handshake URL %q", current.Request.URL)
	}
	if current.Response.Headers != nil {
		t.Fatalf("status-only handshake must not fabricate headers: %+v", current.Response.Headers)
	}
	if current.Response.HeadersComplete {
		t.Fatal("status-only handshake must leave headers_complete=false")
	}

	// The same metadata must reach the consumer's durable close.
	m.active.Add(1)
	addon.FlowEnd(f)
	store.mu.Lock()
	finalized := append([]model.Capture(nil), store.finalized...)
	store.mu.Unlock()
	if len(finalized) != 1 {
		t.Fatalf("expected one finalized capture, got %d", len(finalized))
	}
	if finalized[0].Response == nil || finalized[0].Response.Status != 101 {
		t.Fatalf("finalize lost handshake response: %+v", finalized[0].Response)
	}
	if finalized[0].Response.HeadersComplete {
		t.Fatal("finalize must keep headers_complete=false for status-only")
	}
}

func TestWebSocketStartPreservesHandshakeResponseHeaders(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	addon := &captureAddon{m: m}
	f := newFlow("GET", "https://allowed.test/socket")
	f.ConnContext.ClientConn.Tls = true
	st := startedState(m, f)
	st.capture.Protocol = model.ProtocolWSS
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	f.WebSocket = &proxy.WebSocketData{
		HandshakeResponse: &proxy.Response{
			StatusCode: 101,
			Proto:      "HTTP/1.1",
			Header: http.Header{
				"Set-Cookie": {"a=1", "b=2"},
				"Upgrade":    {"websocket"},
			},
		},
		HandshakeStatus: 101,
	}

	addon.WebSocketStart(f)

	st.mu.Lock()
	resp := st.capture.Response
	st.mu.Unlock()
	if resp == nil || resp.Status != 101 || resp.Protocol != "HTTP/1.1" {
		t.Fatalf("handshake response not preserved: %+v", resp)
	}
	if !resp.HeadersComplete {
		t.Fatal("observed handshake response must set headers_complete=true")
	}
	cookies := 0
	for _, h := range resp.Headers {
		if h.Name == "Set-Cookie" {
			cookies++
		}
	}
	if cookies != 2 {
		t.Fatalf("multivalued handshake headers must preserve duplicates: %+v", resp.Headers)
	}
}

func TestFailedHandshakeResponseIsExplicit(t *testing.T) {
	t.Run("absent observed response does not fabricate headers", func(t *testing.T) {
		store := &fakeStore{}
		m := testManager(t, store, nil)
		addon := &captureAddon{m: m}
		f := newFlow("GET", "https://allowed.test/socket")
		startedState(m, f)
		attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
		f.WebSocket = &proxy.WebSocketData{Err: errors.New("handshake failed")}
		f.Err = errors.New("handshake failed")
		m.active.Add(1)

		addon.FlowEnd(f)

		store.mu.Lock()
		defer store.mu.Unlock()
		if len(store.finalized) != 1 {
			t.Fatalf("expected one finalize, got %d", len(store.finalized))
		}
		got := store.finalized[0]
		if got.State != model.CaptureStateError {
			t.Fatalf("failed handshake must be error, got %s", got.State)
		}
		if got.Response != nil {
			t.Fatalf("absent handshake response must stay nil, got %+v", got.Response)
		}
	})

	t.Run("observed failure response is preserved", func(t *testing.T) {
		store := &fakeStore{}
		m := testManager(t, store, nil)
		addon := &captureAddon{m: m}
		f := newFlow("GET", "https://allowed.test/socket")
		startedState(m, f)
		attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
		f.WebSocket = &proxy.WebSocketData{
			HandshakeStatus: 403,
			HandshakeResponse: &proxy.Response{
				StatusCode: 403,
				Proto:      "HTTP/1.1",
				Header:     http.Header{"X-Denied": {"one", "two"}},
			},
			Err: errors.New("bad handshake"),
		}
		f.Err = errors.New("bad handshake")
		m.active.Add(1)

		addon.FlowEnd(f)

		store.mu.Lock()
		defer store.mu.Unlock()
		got := store.finalized[0]
		if got.State != model.CaptureStateError {
			t.Fatalf("failed handshake must be error, got %s", got.State)
		}
		if got.Error == nil || got.Error.Kind != model.CaptureErrorKindProtocol {
			t.Fatalf("upstream handshake rejection must be protocol kind, got %+v", got.Error)
		}
		if got.Response == nil || got.Response.Status != 403 || got.Response.Protocol != "HTTP/1.1" {
			t.Fatalf("observed failure response not preserved: %+v", got.Response)
		}
		if !got.Response.HeadersComplete {
			t.Fatal("observed failure response must set headers_complete=true")
		}
		count := 0
		for _, h := range got.Response.Headers {
			if h.Name == "X-Denied" {
				count++
			}
		}
		if count != 2 {
			t.Fatalf("failure headers must preserve duplicates: %+v", got.Response.Headers)
		}
	})
}

func TestResponseheadersMarksObservedHeaders(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	addon := &captureAddon{m: m}

	f := newFlow("GET", "https://allowed.test/x")
	st := startedState(m, f)
	f.Response = &proxy.Response{
		StatusCode: 200,
		Proto:      "HTTP/2.0",
		Header:     http.Header{"X-Multi": {"a", "b"}},
	}
	addon.Responseheaders(f)
	st.mu.Lock()
	resp := st.capture.Response
	st.mu.Unlock()
	if resp == nil || !resp.HeadersComplete || resp.Protocol != "HTTP/2.0" {
		t.Fatalf("observed response headers not marked complete: %+v", resp)
	}
	count := 0
	for _, h := range resp.Headers {
		if h.Name == "X-Multi" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("duplicates must survive: %+v", resp.Headers)
	}

	// Observed empty header block: HeadersComplete=true with an empty list.
	empty := newFlow("GET", "https://allowed.test/empty")
	est := startedState(m, empty)
	empty.Response = &proxy.Response{StatusCode: 204, Proto: "HTTP/1.1", Header: http.Header{}}
	addon.Responseheaders(empty)
	est.mu.Lock()
	emptyResp := est.capture.Response
	est.mu.Unlock()
	if emptyResp == nil || !emptyResp.HeadersComplete {
		t.Fatalf("empty observed header block must be complete: %+v", emptyResp)
	}
	if emptyResp.Headers == nil || len(emptyResp.Headers) != 0 {
		t.Fatalf("empty observed header block must be an empty list, got %+v", emptyResp.Headers)
	}
}

func TestConnectTunnelResponseIsNotHandshakeResponse(t *testing.T) {
	store := &fakeStore{}
	m := testManager(t, store, nil)
	addon := &captureAddon{m: m}
	f := newFlow("CONNECT", "https://lab.test:8443")
	connSt := attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	connSt.setTunnel("lab.test:8443", "https")
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{}}

	handshakeURL, err := url.Parse("ws://lab.test:8443/socket")
	if err != nil {
		t.Fatal(err)
	}
	f.WebSocket = &proxy.WebSocketData{
		Handshake: &proxy.Request{
			Method: "GET",
			URL:    handshakeURL,
			Proto:  "HTTP/1.1",
			Header: http.Header{},
		},
	}

	addon.WebSocketStart(f)

	fs := m.flowState(f)
	if fs == nil {
		t.Fatal("websocket start should have opened a capture for the tunnel flow")
	}
	fs.mu.Lock()
	resp := fs.capture.Response
	fs.mu.Unlock()
	if resp != nil {
		t.Fatalf("CONNECT 200 must not be recorded as WS handshake response: %+v", resp)
	}
}

// fullLab regression: the real BodyWriter retains the NewBodyWriter context and
// consults it in Write. Capture cannot cancel it on returning from the hook. It
// uses a real Store in t.TempDir and verifies readable evidence after the
// lifecycle.
func TestBodyWriterContextOutlivesStartRealStore(t *testing.T) {
	real, err := realstore.Open(context.Background(), realstore.Options{
		DataDir:           t.TempDir(),
		ReaderLimit:       2,
		QuotaBytes:        64 << 20,
		StateReserveBytes: 256 << 10,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = real.Close() })

	m := testManager(t, real, nil)
	m.opts.Limits.MaxBodyBytes = 1 << 20
	m.opts.StoreTimeout = 10 * time.Second
	addon := &captureAddon{m: m}
	f := newFlow("POST", "https://allowed.test/x")
	attachState(m, f, configPrincipal{AgentID: "agent-a", ProjectID: "proj"})
	f.Request.Header.Set("Content-Type", "text/plain")

	// The real consumer admits the capture with BeginCapture.
	addon.Requestheaders(f)
	fs := m.flowState(f)
	if fs == nil {
		t.Fatal("request should have opened a capture")
	}
	fs.mu.Lock()
	captureID := fs.capture.ID
	fs.mu.Unlock()

	payload := []byte("hello-real-store")
	if err := addon.RequestBodyStart(f); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := addon.RequestBodyChunk(f, payload); err != nil {
		t.Fatalf("chunk after start must not see a canceled writer context: %v", err)
	}
	addon.RequestBodyEnd(f, nil)

	// Closes the lifecycle (finish/finalize/abort) and verifies the real
	// evidence.
	addon.FlowEnd(f)

	reader, ref, err := real.OpenBody(context.Background(), "proj", captureID, model.BodySideRequest)
	if err != nil {
		t.Fatalf("OpenBody after lifecycle: %v", err)
	}
	defer reader.Close()
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stored body: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("stored body mismatch: got %q want %q", got, payload)
	}
	if ref.StoredBytes != int64(len(payload)) || ref.ObservedBytes != int64(len(payload)) || ref.Truncated {
		t.Fatalf("unexpected stored ref: %+v", ref)
	}
	stored, err := real.GetCapture(context.Background(), "proj", captureID)
	if err != nil {
		t.Fatalf("GetCapture: %v", err)
	}
	if stored.State != model.CaptureStateComplete {
		t.Fatalf("capture must be complete after lifecycle, got %s (%+v)", stored.State, stored.Error)
	}
}
