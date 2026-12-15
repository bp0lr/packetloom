package capture

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	uuid "github.com/google/uuid"
	mitmcert "github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/ratelimit"
)

const (
	// captureVersion is the version declared in Capture.Source.
	captureVersion = "0.1.0"

	// streamChunkHint is the engine's buffering threshold. With
	// StreamAllBodies=true it does not buffer, but a low value is still set so
	// an incomplete configuration never falls back to the 5 MiB default.
	streamChunkHint int64 = 64 << 10

	defaultAdmissionWait   = 15 * time.Second
	defaultStoreTimeout    = 10 * time.Second
	defaultDialTimeout     = 10 * time.Second
	defaultShutdownTimeout = 30 * time.Second

	// defaultWSStoredBytesPerConnection bounds the WS payload bytes retained
	// per long connection. Metadata and sequence continue beyond the budget,
	// marking explicit truncation.
	defaultWSStoredBytesPerConnection int64 = 64 << 20

	// wsConnectionBudgetReason explains connection budget truncation in
	// BodyRef.Reason (open reason per model.BodyRef).
	wsConnectionBudgetReason = "ws_connection_budget"

	// WebSocket close codes for terminal state. 1005 (no status) is what
	// gorilla synthesizes for a valid empty Close frame; 1006 is left out on
	// purpose because it means abnormal/truncated close.
	wsCloseNormalClosure    = 1000
	wsCloseGoingAway        = 1001
	wsCloseNoStatusReceived = 1005
)

// ProxyAuthenticator is the proxy authentication boundary. It is implemented by
// *config.Authenticator; capture does not store or log tokens.
type ProxyAuthenticator interface {
	AuthenticateProxy(headerValue string) (config.Principal, error)
}

// Options configures the Manager. Values derive from config.Config at
// composition time (see OptionsFromConfig), except the documented local
// operational settings, which are not part of the JSON file.
type Options struct {
	ProxyAddr       string
	DataDir         string
	Limits          config.Limits
	UpstreamCAFile  string
	ShutdownTimeout time.Duration
	Projects        []config.Project
	Authenticator   ProxyAuthenticator
	Store           model.Writer
	Logger          *slog.Logger

	// DialTimeout bounds each connection attempt to an approved IP.
	DialTimeout time.Duration
	// AdmissionWait is the maximum wait in the bounded admission queue.
	AdmissionWait time.Duration
	// StoreTimeout bounds each store call from capture hooks.
	StoreTimeout time.Duration
	// MaxWebSocketStoredBytesPerConnection limits the WS payload retained per
	// connection; 0 uses 64 MiB.
	MaxWebSocketStoredBytesPerConnection int64
	// Resolver allows injecting a resolver in scope tests.
	Resolver Resolver
	// CaptureIDHeader adds X-Packetloom-Capture-Id to the response toward the
	// client (not persisted).
	CaptureIDHeader bool
	// InsecurePrivateUpstream accepts unverifiable TLS only toward private IPs.
	InsecurePrivateUpstream bool
	// InsecureUpstream accepts unverifiable TLS toward any destination.
	InsecureUpstream bool
	// AllowedClients restricts remote proxy clients by CIDR (loopback always allowed).
	AllowedClients []netip.Prefix
	// AuthLimiter applies failed Proxy-Authorization backoff per client IP.
	AuthLimiter *ratelimit.Limiter
	// TLSConfig enables HTTPS-proxy mode (TLS on the proxy listener).
	TLSConfig *tls.Config
	// OwnerKeyConfigured means only the owner credential resets failed-auth backoff.
	OwnerKeyConfigured bool
	// Features controls auth/scope behavior. Zero preserves legacy full behavior
	// for direct library callers; production always passes resolved config flags.
	Features config.Features
}

// OptionsFromConfig projects the validated configuration into the Manager.
func OptionsFromConfig(cfg *config.Config, auth ProxyAuthenticator, store model.Writer, logger *slog.Logger) Options {
	opts := Options{Authenticator: auth, Store: store, Logger: logger}
	if cfg == nil {
		return opts
	}
	opts.ProxyAddr = cfg.ProxyAddr
	opts.DataDir = cfg.DataDir
	opts.Limits = cfg.Limits
	opts.UpstreamCAFile = cfg.UpstreamCAFile
	opts.ShutdownTimeout = cfg.ShutdownTimeout.Std()
	opts.Projects = cfg.Projects
	opts.CaptureIDHeader = cfg.CaptureIDHeaderEnabled()
	opts.InsecurePrivateUpstream = cfg.UpstreamInsecurePrivateEnabled()
	opts.InsecureUpstream = cfg.UpstreamInsecureEnabled()
	opts.AllowedClients = cfg.AllowedClientPrefixes()
	opts.OwnerKeyConfigured = cfg.OwnerKeyConfigured
	opts.Features = cfg.FeatureFlags()
	return opts
}

// Manager owns the MITM engine, the CA, destination authorization and capture
// lifecycle. It is the only capture boundary composed by cmd.
type Manager struct {
	opts  Options
	log   *slog.Logger
	ca    *CAStore
	scope *ScopeChecker
	store model.Writer
	auth  ProxyAuthenticator
	proxy *proxy.Proxy
	dial  *Dialer
	lim   *limiter
	addon *captureAddon

	baseCtx context.Context
	cancel  context.CancelFunc

	mu       sync.Mutex
	flows    map[uuid.UUID]*flowState
	conns    map[uuid.UUID]net.Conn
	connData map[uuid.UUID]*connState
	started  bool
	draining bool
	degraded error
	// degradeSeq counts failures registered by degrade.
	degradeSeq uint64
	startErr   error

	active sync.WaitGroup

	// Counters for /metrics.
	admissionRejected atomic.Int64

	// warnAt limits repeated WARNs per reason (1/s).
	warnMu sync.Mutex
	warnAt map[string]time.Time
}

// warnLimited emits a WARN at most once per second per reason, so saturation
// does not flood the logs but remains visible.
func (m *Manager) warnLimited(reason, msg string, args ...any) {
	now := time.Now()
	m.warnMu.Lock()
	if m.warnAt == nil {
		m.warnAt = make(map[string]time.Time)
	}
	if last, ok := m.warnAt[reason]; ok && now.Sub(last) < time.Second {
		m.warnMu.Unlock()
		return
	}
	m.warnAt[reason] = now
	m.warnMu.Unlock()
	m.log.Warn(msg, append([]any{"reason", reason}, args...)...)
}

// CaptureStats are proxy counters for /metrics and /v1/status.
type CaptureStats struct {
	Inflight          int
	MaxConcurrent     int
	Waiting           int
	AdmissionRejected int64
}

// Stats returns the proxy's current counters.
func (m *Manager) Stats() CaptureStats {
	m.mu.Lock()
	inflight := len(m.flows)
	m.mu.Unlock()
	st := CaptureStats{Inflight: inflight, AdmissionRejected: m.admissionRejected.Load()}
	if m.lim != nil {
		st.MaxConcurrent = cap(m.lim.slots)
		m.lim.mu.Lock()
		st.Waiting = m.lim.waiting
		m.lim.mu.Unlock()
	}
	return st
}

// CloseConnectionsForToken closes open proxy connections using a revoked
// dynamic token (best effort).
func (m *Manager) CloseConnectionsForToken(tokenID string) {
	if tokenID == "" {
		return
	}
	m.mu.Lock()
	var toClose []net.Conn
	for id, st := range m.connData {
		if st != nil && st.principal.TokenID == tokenID {
			if c := m.conns[id]; c != nil {
				toClose = append(toClose, c)
			}
		}
	}
	m.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

// New validates options, opens the persistent CA and builds the engine without
// opening the listener. Start performs the bind.
func New(opts Options) (*Manager, error) {
	if opts.ProxyAddr == "" {
		return nil, fmt.Errorf("%w: proxy_addr is empty", model.ErrInvalidArgument)
	}
	if opts.DataDir == "" {
		return nil, fmt.Errorf("%w: data_dir is empty", model.ErrInvalidArgument)
	}
	if opts.Authenticator == nil {
		return nil, fmt.Errorf("%w: authenticator is required", model.ErrInvalidArgument)
	}
	if opts.Store == nil {
		return nil, fmt.Errorf("%w: store is required", model.ErrInvalidArgument)
	}
	if opts.Limits.MaxConcurrentCaptures < 0 {
		return nil, fmt.Errorf("%w: limits.max_concurrent_captures must be >= 0 (0 = unlimited)", model.ErrInvalidArgument)
	}
	if opts.Limits.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("%w: limits.max_body_bytes must be >= 0 (0 = unlimited)", model.ErrInvalidArgument)
	}
	if opts.Limits.MaxWSMessageBytes < 0 {
		return nil, fmt.Errorf("%w: limits.max_ws_message_bytes must be >= 0 (0 = unlimited)", model.ErrInvalidArgument)
	}
	if opts.Limits.AdmissionQueue < 0 {
		return nil, fmt.Errorf("%w: limits.admission_queue must be >= 0", model.ErrInvalidArgument)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultDialTimeout
	}
	if opts.AdmissionWait <= 0 {
		opts.AdmissionWait = defaultAdmissionWait
	}
	if opts.StoreTimeout <= 0 {
		opts.StoreTimeout = defaultStoreTimeout
	}
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = defaultShutdownTimeout
	}
	if opts.MaxWebSocketStoredBytesPerConnection <= 0 {
		opts.MaxWebSocketStoredBytesPerConnection = defaultWSStoredBytesPerConnection
	}

	scopeFeature := opts.Features == 0 || opts.Features.Has(config.FeatureScope)
	scopes := make([]ProjectScope, 0, len(opts.Projects))
	for _, project := range opts.Projects {
		scope := ProjectScope{ProjectID: project.ID, AllowPrivate: project.AllowPrivate || !scopeFeature}
		for _, h := range project.AllowedHosts {
			scope.AllowedHosts = append(scope.AllowedHosts, HostPort{Host: h.Host, Port: h.Port})
		}
		for _, raw := range project.AllowedCIDRs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("%w: project %s: %v", model.ErrInvalidArgument, project.ID, err)
			}
			scope.AllowedCIDRs = append(scope.AllowedCIDRs, prefix)
		}
		scopes = append(scopes, scope)
	}
	scope, err := newScopeChecker(scopes, opts.Resolver)
	if err != nil {
		return nil, err
	}

	caDir := filepath.Join(opts.DataDir, "ca")
	ca, err := OpenCA(caDir)
	if err != nil {
		return nil, err
	}
	upstreamPool, err := LoadUpstreamPool(opts.UpstreamCAFile)
	if err != nil {
		return nil, err
	}

	baseCtx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		opts:     opts,
		log:      opts.Logger,
		ca:       ca,
		scope:    scope,
		store:    opts.Store,
		auth:     opts.Authenticator,
		lim:      newLimiter(opts.Limits.MaxConcurrentCaptures, opts.Limits.AdmissionQueue, opts.AdmissionWait),
		baseCtx:  baseCtx,
		cancel:   cancel,
		flows:    make(map[uuid.UUID]*flowState),
		conns:    make(map[uuid.UUID]net.Conn),
		connData: make(map[uuid.UUID]*connState),
	}
	m.dial = NewDialer(scope, opts.DialTimeout)

	engine, err := proxy.NewProxy(&proxy.Options{
		Addr:                             opts.ProxyAddr,
		TLSConfig:                        opts.TLSConfig,
		StreamLargeBodies:                streamChunkHint,
		StreamAllBodies:                  true,
		CaRootPath:                       caDir,
		NewCaFunc:                        func() (mitmcert.CA, error) { return ca.ca, nil },
		UpstreamRootCAs:                  upstreamPool,
		InsecurePrivateUpstream:          opts.InsecurePrivateUpstream,
		SslInsecure:                      opts.InsecureUpstream,
		MaxWebSocketMessageBytes:         opts.Limits.MaxWSMessageBytes,
		DisableWebSocketMessageRetention: true,
		DisableSSEEventRetention:         true,
		MaxSSEEventBytes:                 opts.Limits.MaxWSMessageBytes,
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("packetloom/capture: create proxy: %w", err)
	}
	engine.SetUpstreamDial(m.dial.Dial)
	engine.SetAuthProxy(m.authenticate)
	m.addon = &captureAddon{m: m}
	engine.AddAddon(m.addon)
	m.proxy = engine
	return m, nil
}

// Start validates the bind and starts the proxy listener. The engine does not
// expose a "listening" callback; a test bind is done to turn a busy port or
// insufficient permissions into a startup error before readiness.
func (m *Manager) Start() error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return nil
	}
	if m.draining {
		m.mu.Unlock()
		return ErrDraining
	}
	m.mu.Unlock()

	preflight, err := net.Listen("tcp", m.opts.ProxyAddr)
	if err != nil {
		return fmt.Errorf("packetloom/capture: listen %s: %w", m.opts.ProxyAddr, err)
	}
	_ = preflight.Close()

	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = true
	m.mu.Unlock()

	go func() {
		if err := m.proxy.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			m.mu.Lock()
			m.startErr = err
			m.mu.Unlock()
			m.log.Error("capture proxy stopped", "error", err)
			_ = m.proxy.Close()
		}
	}()
	return nil
}

// Ready reports whether capture can admit traffic.
func (m *Manager) Ready() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case !m.started:
		return ErrNotStarted
	case m.draining:
		return ErrDraining
	case m.startErr != nil:
		return fmt.Errorf("packetloom/capture: proxy failed: %w", m.startErr)
	case m.degraded != nil:
		return fmt.Errorf("packetloom/capture: degraded: %w", m.degraded)
	default:
		return nil
	}
}

// LastError returns the last recorded degradation (nil if healthy).
func (m *Manager) LastError() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.degraded
}

func (m *Manager) isDraining() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.draining
}

// CAPEM implements model.CAProvider: only the public certificate.
func (m *Manager) CAPEM(context.Context) ([]byte, error) {
	return m.ca.RootCertPEM()
}

// RootCert exposes a copy of the root certificate (without private key).
func (m *Manager) RootCert() *x509.Certificate {
	return m.ca.RootCert()
}

// Shutdown closes admissions, waits for the given deadline and finalizes as
// interrupted any captures that did not close. It never leaves an active
// capture recognized as complete.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	if !m.started {
		m.draining = true
		m.mu.Unlock()
		m.cancel()
		return nil
	}
	m.draining = true
	m.mu.Unlock()

	var shutdownErr error
	if err := m.proxy.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		shutdownErr = fmt.Errorf("packetloom/capture: proxy shutdown: %w", err)
	}

	// The engine closes long WS/SSE on return from Shutdown; in case hijacked
	// connections remain, capture closes the ones it registered.
	m.forceCloseConnections()

	done := make(chan struct{})
	go func() {
		m.active.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		m.forceCloseConnections()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}

	m.finalizeLeftovers("shutdown deadline: capture did not finish")
	m.cancel()
	return shutdownErr
}

// forceCloseConnections closes all registered client connections.
func (m *Manager) forceCloseConnections() {
	m.mu.Lock()
	conns := make([]net.Conn, 0, len(m.conns))
	for _, c := range m.conns {
		conns = append(conns, c)
	}
	m.mu.Unlock()
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
}

func (m *Manager) finalizeLeftovers(reason string) {
	m.mu.Lock()
	states := make([]*flowState, 0, len(m.flows))
	for _, st := range m.flows {
		states = append(states, st)
	}
	m.mu.Unlock()
	for _, st := range states {
		m.finalize(st, nil, reason)
	}
}

// degrade records an operational failure visible in readiness. It keeps the
// first error of the episode and notes the time of the last failure: only a
// store operation started after that time can declare recovery (see
// recoverIfHealthy).
func (m *Manager) degrade(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	if m.degraded == nil {
		m.degraded = err
	}
	m.degradeSeq++
	m.mu.Unlock()
	m.log.Error("capture degraded", "error", err)
}

// storeOpStart returns the mark to pass to recoverIfHealthy when a store write
// finishes.
func (m *Manager) storeOpStart() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.degradeSeq
}

// recoverIfHealthy clears degradation when a real store write finished well
// and no new failures occurred since it started (mark from storeOpStart):
// persistence works again. Without this, a single transient timeout left
// readiness at 503 until the process restarted. A counter is used instead of
// time because on Windows two consecutive time.Now() calls can coincide.
func (m *Manager) recoverIfHealthy(mark uint64) {
	m.mu.Lock()
	prev := m.degraded
	if prev == nil || m.degradeSeq != mark {
		m.mu.Unlock()
		return
	}
	m.degraded = nil
	m.mu.Unlock()
	m.log.Info("capture recovered", "previous_error", prev)
}

// storeCtx bounds a store operation tied to the lifecycle.
func (m *Manager) storeCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(m.baseCtx, m.opts.StoreTimeout)
}

// storeCtxDetached bounds a closing operation even if the root context was
// already canceled (emergency finalization in shutdown).
func (m *Manager) storeCtxDetached() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(m.baseCtx), m.opts.StoreTimeout)
}

func clientAllowed(prefixes []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	if len(prefixes) == 0 {
		return true
	}
	for _, prefix := range prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// authenticate runs before any dial (the engine's authProxy).
func (m *Manager) authRequired() bool {
	return m.opts.Features == 0 || m.opts.Features.Has(config.FeatureAuth)
}

func (m *Manager) authenticate(_ http.ResponseWriter, req *http.Request) (bool, error) {
	ip, okIP := config.RemoteIP(req.RemoteAddr)
	authRequired := m.authRequired()
	networkGuard := authRequired || (m.opts.Features != 0 && m.opts.Features.Has(config.FeatureNetworkGuard))
	if networkGuard && okIP && !clientAllowed(m.opts.AllowedClients, ip) {
		return false, fmt.Errorf("%w: client address not allowed", proxy.ErrAuthForbidden)
	}
	if authRequired && m.opts.AuthLimiter != nil && okIP {
		if retry, blocked := m.opts.AuthLimiter.Blocked(ip); blocked {
			return false, &proxy.AuthRateLimitError{RetryAfter: retry}
		}
	}
	principal, err := m.auth.AuthenticateProxy(req.Header.Get("Proxy-Authorization"))
	if err != nil {
		if authRequired && m.opts.AuthLimiter != nil && okIP {
			m.opts.AuthLimiter.Failed(ip)
		}
		return false, err
	}
	if !principal.Permits(config.PermissionCapture) {
		return false, fmt.Errorf("%w: capture permission required", proxy.ErrAuthForbidden)
	}
	if authRequired && m.opts.AuthLimiter != nil && okIP && (!m.opts.OwnerKeyConfigured || principal.Owner) {
		m.opts.AuthLimiter.Succeeded(ip)
	}
	connCtx := proxy.ConnContextFromRequest(req)
	if connCtx == nil {
		return false, fmt.Errorf("%w: request without connection context", ErrNoPrincipal)
	}
	if _, err := m.ensureConnState(connCtx, principal); err != nil {
		return false, fmt.Errorf("%w: %v", proxy.ErrAuthForbidden, err)
	}
	return true, nil
}

// ensureConnState sets the Principal in the ConnContext (once per connection).
// A second agent on the same connection is rejected: identity is not changed
// mid-tunnel.
func (m *Manager) ensureConnState(connCtx *proxy.ConnContext, principal config.Principal) (*connState, error) {
	if connCtx == nil || connCtx.ClientConn == nil {
		return nil, fmt.Errorf("%w: connection context without client connection", ErrNoPrincipal)
	}
	view := configPrincipal{
		AgentID:   principal.AgentID,
		ProjectID: principal.ProjectID,
		Identity:  principal.Identity,
		Session:   principal.Session,
		TokenID:   principal.TokenID,
		Internal:  principal.Internal,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.connData[connCtx.ClientConn.Id]; ok {
		if existing.principal.AgentID != view.AgentID || existing.principal.ProjectID != view.ProjectID {
			return nil, fmt.Errorf("%w: connection already bound to another credential", model.ErrPermissionDenied)
		}
		connCtx.UserData = existing
		return existing, nil
	}
	state := &connState{principal: view}
	m.connData[connCtx.ClientConn.Id] = state
	connCtx.UserData = state
	return state, nil
}

func (m *Manager) connStateFor(connCtx *proxy.ConnContext) *connState {
	if connCtx == nil || connCtx.ClientConn == nil {
		return nil
	}
	if state, ok := connCtx.UserData.(*connState); ok && state != nil {
		return state
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connData[connCtx.ClientConn.Id]
}

// flowState returns the flow's capture state, if already admitted.
func (m *Manager) flowState(f *proxy.Flow) *flowState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flows[f.Id]
}

func (m *Manager) registerConn(conn *proxy.ClientConn) {
	if conn == nil || conn.Conn == nil {
		return
	}
	m.mu.Lock()
	m.conns[conn.Id] = conn.Conn
	m.mu.Unlock()
}

func (m *Manager) unregisterConn(conn *proxy.ClientConn) {
	if conn == nil {
		return
	}
	m.mu.Lock()
	delete(m.conns, conn.Id)
	delete(m.connData, conn.Id)
	m.mu.Unlock()
}

// beginCapture reserves admission, registers the flow and persists the
// capturing state. It returns the flowState only if BeginCapture was confirmed.
func (m *Manager) beginCapture(ctx context.Context, f *proxy.Flow, capture model.Capture) (*flowState, error) {
	if err := m.lim.acquire(ctx); err != nil {
		return nil, err
	}
	st := &flowState{
		flowID:    f.Id,
		capture:   capture,
		projectID: capture.ProjectID,
	}
	m.mu.Lock()
	if m.draining {
		m.mu.Unlock()
		m.lim.release()
		return nil, ErrDraining
	}
	m.active.Add(1)
	m.flows[f.Id] = st
	m.mu.Unlock()

	storeCtx, cancel := m.storeCtx()
	defer cancel()
	beginAt := m.storeOpStart()
	admitted, err := m.store.BeginCapture(storeCtx, capture)
	if err == nil {
		m.recoverIfHealthy(beginAt)
	}
	if err != nil {
		st.mu.Lock()
		st.finalized = true
		st.mu.Unlock()
		// Idempotent: if shutdown already finalized this flow (finalizeLeftovers
		// with BeginCapture in flight) the reservation was already released.
		m.releaseFlow(st)
		return nil, err
	}
	st.mu.Lock()
	if st.finalized {
		// Shutdown finalized the flow while BeginCapture was in flight: the
		// reservation was already released, but the capture was confirmed as
		// capturing and is closed here as interrupted.
		st.mu.Unlock()
		now := time.Now().UTC()
		admitted.State = model.CaptureStateInterrupted
		admitted.CompletedAt = &now
		admitted.Error = &model.CaptureError{
			Kind:    model.CaptureErrorKindCanceled,
			Message: "shutdown deadline: capture did not finish",
		}
		finCtx, finCancel := m.storeCtxDetached()
		if err := m.store.FinalizeCapture(finCtx, admitted); err != nil {
			m.log.Error("capture finalize failed", "capture_id", admitted.ID, "project_id", admitted.ProjectID, "error", err)
		}
		finCancel()
		return nil, ErrDraining
	}
	st.capture = admitted
	st.started = true
	if b, err := json.Marshal(admitted); err == nil {
		st.persisted = b
	}
	st.mu.Unlock()
	if m.addon != nil {
		m.addon.armLongTimer(st)
	}
	return st, nil
}

// finalize closes a capture exactly once. reason forces an interrupted state
// when closing was not orderly (shutdown).
func (m *Manager) finalize(st *flowState, f *proxy.Flow, reason string) {
	// Wait for an in-flight update and block subsequent ones: terminal
	// metadata must not be overwritten by an older version.
	st.updateMu.Lock()
	defer st.updateMu.Unlock()

	st.mu.Lock()
	if st.finalized {
		st.mu.Unlock()
		return
	}
	st.finalized = true
	if st.longTimer != nil {
		st.longTimer.Stop()
		st.longTimer = nil
	}
	if !st.started {
		// Without confirmed BeginCapture there is no capture to close (shutdown
		// with admission in flight): only the reservation is released.
		// beginCapture sees finalized and closes the capture itself if it ends
		// up confirming.
		st.mu.Unlock()
		m.abortWriters(st)
		m.releaseFlow(st)
		return
	}

	// Writers keep their pin until the FinalizeCapture attempt finishes (even
	// if they already received End/Finish). Finish is idempotent per writer.
	var reqHeaders, respHeaders http.Header
	if f != nil {
		if f.Request != nil {
			reqHeaders = f.Request.Header
		}
		if f.Response != nil {
			respHeaders = f.Response.Header
		}
	}
	m.settleWriterLocked(st, &st.reqWriter, &st.reqRef, reqHeaders)
	m.settleWriterLocked(st, &st.respWriter, &st.respRef, respHeaders)

	capture := st.capture
	now := time.Now().UTC()
	capture.CompletedAt = &now
	capture.Request.Body = st.reqRef
	if capture.Response != nil {
		capture.Response.Body = st.respRef
	} else if st.respRef != nil {
		capture.Response = &model.Response{Message: model.Message{Body: st.respRef}}
	}
	// A failed WS handshake may expose an upstream response/status after
	// Requestheaders: what was observed is recorded before classifying the
	// error.
	applyHandshakeResponse(f, &capture)

	state, captureErr := m.classify(f, st, reason)
	capture.State = state
	capture.Error = captureErr
	persistOK := st.persistErr == nil
	st.mu.Unlock()

	storeCtx, cancel := m.storeCtxDetached()
	finalizeAt := m.storeOpStart()
	err := m.store.FinalizeCapture(storeCtx, capture)
	cancel()
	if err == nil && persistOK {
		m.recoverIfHealthy(finalizeAt)
	}
	// Only after the final attempt (success or error) are the pins of ALL
	// writers released, including those that had already done Finish. Abort
	// does not delete a durable/referenced blob.
	m.abortWriters(st)
	if err != nil {
		m.degrade(fmt.Errorf("finalize capture %s: %w", capture.ID, err))
		m.log.Error("capture finalize failed", "capture_id", capture.ID, "project_id", capture.ProjectID, "error", err)
	}

	m.releaseFlow(st)
}

// releaseFlow removes the flow from the registry and returns its admission
// reservation and its place in active exactly once, even when finalize
// (shutdown) and beginCapture's error path compete.
func (m *Manager) releaseFlow(st *flowState) {
	st.mu.Lock()
	if st.released {
		st.mu.Unlock()
		return
	}
	st.released = true
	st.mu.Unlock()

	m.mu.Lock()
	delete(m.flows, st.flowID)
	m.mu.Unlock()

	m.lim.release()
	m.active.Done()
}

// settleWriterLocked does Finish (idempotent) to attach the BodyRef, but does
// NOT release the writer's pin: that happens in abortWriters after the final
// FinalizeCapture attempt. Must be called with st.mu held.
func (m *Manager) settleWriterLocked(st *flowState, w *model.BodyWriter, ref **model.BodyRef, headers http.Header) {
	if w == nil || *w == nil {
		return
	}
	bodyRef, err := (*w).Finish()
	if err != nil {
		if st.persistErr == nil {
			st.persistErr = err
		}
		m.degrade(fmt.Errorf("body finish: %w", err))
		return
	}
	applyBodyMeta(&bodyRef, headers)
	*ref = &bodyRef
}

// abortWriters releases each writer's pin, including those that already did
// Finish. Abort after Finish does not delete durable/referenced blobs; it only
// drops ownership of THAT writer. Idempotent: it clears the references.
func (m *Manager) abortWriters(st *flowState) {
	st.mu.Lock()
	req := st.reqWriter
	resp := st.respWriter
	st.reqWriter = nil
	st.respWriter = nil
	st.mu.Unlock()

	if req != nil {
		_ = req.Abort()
	}
	if resp != nil {
		_ = resp.Abort()
	}
}

// classify derives the flow's final state and structured error.
func (m *Manager) classify(f *proxy.Flow, st *flowState, reason string) (model.CaptureState, *model.CaptureError) {
	if st.persistErr != nil {
		return model.CaptureStateError, &model.CaptureError{
			Kind:    model.CaptureErrorKindPersistence,
			Message: "capture persistence failed; evidence after the failure was not stored",
		}
	}
	if reason != "" {
		return model.CaptureStateInterrupted, &model.CaptureError{
			Kind:    model.CaptureErrorKindCanceled,
			Message: reason,
		}
	}
	// An upgrade rejected by upstream (403/500, etc.) is not a dial failure:
	// the observed status/headers are kept and protocol is declared.
	if f != nil && f.WebSocket != nil && f.WebSocket.Err != nil {
		status := f.WebSocket.HandshakeStatus
		if status != 0 && status != 101 {
			return model.CaptureStateError, &model.CaptureError{
				Kind:    model.CaptureErrorKindProtocol,
				Message: fmt.Sprintf("websocket handshake rejected with status %d", status),
			}
		}
	}

	// Post-upgrade WS close has its own semantics and precedes the generic
	// error: the engine mirrors the close into Flow.Err, but the code/reason is
	// the precise classification. 1005 is a valid empty Close; 1009/1006/1011
	// and other non-clean codes remain protocol failures. A failure before the
	// upgrade (dial/TLS) has no CloseCode or CloseReason and falls into the
	// generic terminal classification.
	if f != nil && f.WebSocket != nil && (f.WebSocket.CloseCode != 0 || f.WebSocket.CloseReason != "") {
		if f.WebSocket.CloseReason == "shutdown" {
			return model.CaptureStateInterrupted, &model.CaptureError{
				Kind:    model.CaptureErrorKindCanceled,
				Message: "websocket closed by capture shutdown",
			}
		}
		if code, _, err := f.WebSocket.CloseCode, f.WebSocket.CloseReason, f.WebSocket.Err; err != nil || !cleanWebSocketClose(code) {
			msg := "websocket closed abnormally"
			if code != 0 {
				msg = fmt.Sprintf("websocket closed with code %d", code)
			}
			// Never persist the peer-supplied close reason: it can carry
			// arbitrary text and secrets observed in traffic.
			return model.CaptureStateError, &model.CaptureError{
				Kind:    model.CaptureErrorKindProtocol,
				Message: msg,
			}
		}
	}

	terminal := error(nil)
	if f != nil {
		terminal = f.Err
	}
	if terminal == nil {
		terminal = st.bodyErr
	}
	if terminal != nil {
		if isInterruption(terminal) {
			return model.CaptureStateInterrupted, &model.CaptureError{
				Kind:    model.CaptureErrorKindCanceled,
				Message: "connection ended before the capture completed",
			}
		}
		return model.CaptureStateError, &model.CaptureError{
			Kind:    errorKind(terminal),
			Message: safeError(terminal),
		}
	}
	if f != nil && f.SSE != nil && f.SSE.Err != nil {
		return model.CaptureStateError, &model.CaptureError{
			Kind:    model.CaptureErrorKindProtocol,
			Message: "SSE stream aborted before completion",
		}
	}
	return model.CaptureStateComplete, nil
}

// cleanWebSocketClose reports a peer-initiated completion. A zero code means no
// close information was observed; 1005 (no status) is synthesized by gorilla
// for a valid empty Close frame. 1006 and any other code remain failures so a
// truncated connection is never reported as complete.
func cleanWebSocketClose(code int) bool {
	switch code {
	case 0, wsCloseNormalClosure, wsCloseGoingAway, wsCloseNoStatusReceived:
		return true
	}
	return false
}

func isInterruption(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, proxy.ErrBodyAborted) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "unexpected eof")
}

func errorKind(err error) string {
	switch {
	case errors.Is(err, ErrScopeDenied), errors.Is(err, ErrHostMismatch), errors.Is(err, ErrUntrustedDestination):
		return model.CaptureErrorKindScopeDenied
	case errors.Is(err, context.Canceled):
		return model.CaptureErrorKindCanceled
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameError x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var systemRoots x509.SystemRootsError
	var recordHeader tls.RecordHeaderError
	switch {
	case errors.As(err, &unknownAuthority),
		errors.As(err, &hostnameError),
		errors.As(err, &certInvalid),
		errors.As(err, &systemRoots),
		errors.As(err, &recordHeader):
		return model.CaptureErrorKindUpstreamTLS
	}
	return model.CaptureErrorKindUpstreamDial
}

var urlInErrorRe = regexp.MustCompile(`https?://[^\s"']+`)

func sanitizeErrorURLs(msg string) string {
	msg = urlInErrorRe.ReplaceAllStringFunc(msg, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return "[url]"
		}
		return u.Scheme + "://" + u.Host
	})
	if len(msg) > 256 {
		msg = msg[:256]
	}
	return msg
}

// safeError trims the terminal message, strips path/query/userinfo from URLs
// and avoids long internal paths. It must never persist observed secrets.
func safeError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		op := urlErr.Op
		if op == "" {
			op = "request"
		}
		target := "[url]"
		if u, parseErr := url.Parse(urlErr.URL); parseErr == nil && u.Scheme != "" && u.Host != "" {
			target = u.Scheme + "://" + u.Host
		}
		inner := "transport error"
		if urlErr.Err != nil {
			inner = sanitizeErrorURLs(urlErr.Err.Error())
		}
		return sanitizeErrorURLs(op + " " + target + ": " + inner)
	}
	return sanitizeErrorURLs(err.Error())
}

// limiter implements bounded admission: max concurrent captures and up to
// admission_queue waits, each bounded by AdmissionWait.
type limiter struct {
	slots     chan struct{}
	maxWait   int
	wait      time.Duration
	mu        sync.Mutex
	waiting   int
	unlimited bool
}

func newLimiter(maxConcurrent, maxWaiting int, wait time.Duration) *limiter {
	if maxConcurrent <= 0 {
		return &limiter{unlimited: true, wait: wait}
	}
	return &limiter{
		slots:   make(chan struct{}, maxConcurrent),
		maxWait: maxWaiting,
		wait:    wait,
	}
}

func (l *limiter) acquire(ctx context.Context) error {
	if l.unlimited {
		return nil
	}
	select {
	case l.slots <- struct{}{}:
		return nil
	default:
	}
	l.mu.Lock()
	if l.maxWait == 0 || l.waiting >= l.maxWait {
		l.mu.Unlock()
		return ErrAdmissionFull
	}
	l.waiting++
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.waiting--
		l.mu.Unlock()
	}()
	timer := time.NewTimer(l.wait)
	defer timer.Stop()
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrAdmissionFull
	}
}

func (l *limiter) release() {
	if l.unlimited {
		return
	}
	select {
	case <-l.slots:
	default:
	}
}
