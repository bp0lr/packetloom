package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// connState is the caller-owned state capture attaches to each
// proxy.ConnContext via UserData. It survives CONNECT and all inner flows of
// that connection, so the authenticated Principal and tunnel authority do not
// depend on inferences from headers.
type connState struct {
	principal configPrincipal

	mu sync.Mutex
	// tunnelAuthority is "host:port" of the accepted CONNECT; empty on absolute
	// HTTP requests without a tunnel.
	tunnelAuthority string
	// tunnelScheme is "https" for intercepted CONNECT (or "http" if a TLS-less
	// tunnel were enabled in the future).
	tunnelScheme string
}

// setTunnel sets the accepted CONNECT authority for inner flows.
func (s *connState) setTunnel(authority, scheme string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.tunnelAuthority = authority
	s.tunnelScheme = scheme
	s.mu.Unlock()
}

// tunnel returns the CONNECT authority and scheme (empty if no tunnel).
func (s *connState) tunnel() (authority, scheme string) {
	if s == nil {
		return "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunnelAuthority, s.tunnelScheme
}

// configPrincipal is a minimal view of config's Principal, so the dialer and
// addon do not depend on fields outside the capture scope.
type configPrincipal struct {
	AgentID   string
	ProjectID string
	Identity  string
	// Session is the label declared as the proxy username.
	Session string
	// TokenID identifies a dynamic token (to close connections on revocation).
	TokenID string
	// Internal marks the replay principal: only it can set
	// agent/session/replay_of with internal headers.
	Internal bool
}

// Dialer resolves, authorizes and pins the IP for the proxy's actual dial.
//
// It is the ONLY capture upstream connection path: it is installed with
// proxy.SetUpstreamDial and the engine uses it for absolute HTTP, eager/lazy
// CONNECT, TLS h1/h2 and WSS.
//
// Guarantees:
//   - Fail closed if the context carries no ConnContext/Principal.
//   - The requested host must match the CONNECT tunnel authority.
//   - It resolves once and dials exactly one approved IP (without
//     re-resolving). Project host/CIDR filters are opt-in: if none are
//     declared, any resolved IP is approved and order is preserved.
//   - An upstream proxy is never used: the absence of that route is deliberate.
type Dialer struct {
	scope     *ScopeChecker
	timeout   time.Duration
	keepAlive time.Duration

	// dialContext is the effective dial; nil uses net.Dialer. Boundary tests
	// replace it to verify pinning without network.
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewDialer constructs the dialer. timeout <= 0 uses 10s per attempt.
func NewDialer(scope *ScopeChecker, timeout time.Duration) *Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Dialer{scope: scope, timeout: timeout, keepAlive: 30 * time.Second}
}

// Dial implements func(ctx, network, addr) (net.Conn, error).
func (d *Dialer) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("packetloom/capture: unsupported dial network %q", network)
	}

	connCtx := proxy.ConnContextFromContext(ctx)
	if connCtx == nil {
		return nil, fmt.Errorf("%w: dial without connection context", ErrNoPrincipal)
	}
	state, ok := connCtx.UserData.(*connState)
	if !ok || state == nil || state.principal.ProjectID == "" {
		return nil, fmt.Errorf("%w: dial without project principal", ErrNoPrincipal)
	}
	tunnel, _ := state.tunnel()
	return d.dialAuthorized(ctx, state.principal.ProjectID, tunnel, network, addr)
}

// dialAuthorized resolves, authorizes and dials the approved IP. It is
// separated from the engine context to test pinning without building its
// private context.
func (d *Dialer) dialAuthorized(ctx context.Context, projectID, tunnelAuthority, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("packetloom/capture: unsupported dial network %q", network)
	}

	host, portRaw, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: dial address %q: %v", ErrScopeDenied, addr, err)
	}
	port, err := parsePort(portRaw)
	if err != nil {
		return nil, err
	}
	authority, err := CanonicalAuthority("http", host, strconv.Itoa(port))
	if err != nil {
		return nil, err
	}

	if tunnelAuthority != "" && !sameAuthority(authority, tunnelAuthority) {
		return nil, fmt.Errorf("%w: dial %s does not match CONNECT authority %s", ErrHostMismatch, authority, tunnelAuthority)
	}

	resolveCtx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	addrs, err := d.scope.ResolveAndAuthorize(resolveCtx, projectID, host, port)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, addrIP := range addrs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attemptCtx, attemptCancel := d.attemptContext(ctx)
		dialAddr := net.JoinHostPort(addrIP.String(), strconv.Itoa(port))
		var conn net.Conn
		var err error
		if d.dialContext != nil {
			conn, err = d.dialContext(attemptCtx, network, dialAddr)
		} else {
			dialer := &net.Dialer{
				Timeout:   d.timeout,
				KeepAlive: d.keepAlive,
			}
			conn, err = dialer.DialContext(attemptCtx, network, dialAddr)
		}
		attemptCancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no approved address to dial")
	}
	return nil, fmt.Errorf("packetloom/capture: dial %s (approved %s): %w", authority, displayAddrs(addrs), lastErr)
}

func (d *Dialer) attemptContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, d.timeout)
}
