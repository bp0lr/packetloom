package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

// ErrUpstreamDialWithProxy is returned when a controlled upstream dial is
// installed together with an upstream proxy. Failing closed prevents a request
// from bypassing the dialer's scope/IP validation through the proxy.
var ErrUpstreamDialWithProxy = errors.New("proxy: upstream proxy is not supported together with a controlled upstream dial")

var (
	// ErrAuthForbidden asks the proxy listener to answer 403 instead of 407.
	ErrAuthForbidden = errors.New("proxy: client forbidden")
	// ErrAuthRateLimited asks the proxy listener to answer 429.
	ErrAuthRateLimited = errors.New("proxy: authentication rate limited")
)

// AuthRateLimitError carries the Retry-After duration while matching
// ErrAuthRateLimited with errors.Is.
type AuthRateLimitError struct {
	RetryAfter time.Duration
}

func (e *AuthRateLimitError) Error() string {
	return "proxy: authentication rate limited; retry after " + e.RetryAfter.String()
}

func (e *AuthRateLimitError) Unwrap() error { return ErrAuthRateLimited }

type Options struct {
	Debug             int
	Addr              string
	StreamLargeBodies int64 // 当请求或响应体大于此字节时，转为 stream 模式
	SslInsecure       bool
	CaRootPath        string
	NewCaFunc         func() (cert.CA, error) //创建 Ca 的函数
	Upstream          string
	LogFilePath       string // Path to write logs to file

	// TLSConfig enables TLS on the proxy listener (HTTPS proxy mode). It is
	// independent from SslInsecure/UpstreamRootCAs, which control upstream TLS.
	// Callers should set MinVersion and restrict ALPN to http/1.1.
	TLSConfig *tls.Config

	// StreamAllBodies makes every flow use streaming mode: the engine never
	// buffers request or response bodies and Addon.Request/Addon.Response are
	// skipped for bodies. Headers, error, BodyStreamAddon and FlowEnd hooks
	// still run. Packetloom uses this mode so memory does not scale with body
	// size; StreamLargeBodies remains the fallback threshold for other users.
	StreamAllBodies bool

	// UpstreamRootCAs verifies upstream TLS servers against these roots in
	// addition to the system pool. It never disables verification; SslInsecure
	// is only kept for upstream compatibility and must stay false in Packetloom.
	UpstreamRootCAs *x509.CertPool

	// InsecurePrivateUpstream accepts unverifiable (self-signed) certificates
	// only when the destination is a private, loopback or link-local IP (devices
	// on the operator's LAN). Public destinations are always verified.
	InsecurePrivateUpstream bool

	// DisableWebSocketMessageRetention stops appending forwarded messages to
	// Flow.WebSocket.Messages. WebSocketMessageAddon is still notified.
	DisableWebSocketMessageRetention bool
	// MaxRetainedWebSocketMessages bounds Flow.WebSocket.Messages when
	// retention is enabled. Zero means defaultMaxRetainedWebSocketMessages.
	MaxRetainedWebSocketMessages int
	// MaxRetainedWebSocketBytes bounds retained WebSocket payload bytes.
	// Zero means defaultMaxRetainedWebSocketBytes.
	MaxRetainedWebSocketBytes int64

	// DisableSSEEventRetention stops appending parsed events to
	// Flow.SSE.Events. SSEEventAddon is still notified.
	DisableSSEEventRetention bool
	// MaxRetainedSSEEvents bounds Flow.SSE.Events when retention is enabled.
	// Zero means defaultMaxRetainedSSEEvents.
	MaxRetainedSSEEvents int
	// MaxRetainedSSEBytes bounds retained SSE raw event bytes.
	// Zero means defaultMaxRetainedSSEBytes.
	MaxRetainedSSEBytes int64

	// MaxWebSocketMessageBytes is the maximum reassembled message the engine
	// accepts. A larger message is closed with code 1009 and recorded in
	// WebSocketData. Zero means defaultMaxWebSocketMessageBytes.
	MaxWebSocketMessageBytes int64

	// MaxSSEEventBytes is the maximum buffered size of a single SSE event.
	// A larger event aborts the stream with ErrSSEEventTooLarge.
	// Zero means defaultMaxSSEEventBytes.
	MaxSSEEventBytes int64
}

const (
	defaultMaxWebSocketMessageBytes     int64 = 1 << 20 // 1 MiB
	defaultMaxSSEEventBytes             int64 = 1 << 20 // 1 MiB
	defaultMaxRetainedWebSocketMessages       = 4096
	defaultMaxRetainedSSEEvents               = 4096
	defaultMaxRetainedWebSocketBytes    int64 = 8 << 20 // 8 MiB
	defaultMaxRetainedSSEBytes          int64 = 8 << 20 // 8 MiB
)

type Proxy struct {
	Opts    *Options
	Version string
	Addons  []Addon

	entry            *entry
	attacker         *attacker
	webSocketHandler *webSocketHandler
	shouldIntercept  func(req *http.Request) bool              // req is received by proxy.server
	upstreamProxy    func(req *http.Request) (*url.URL, error) // req is received by proxy.server, not client request
	authProxy        func(res http.ResponseWriter, req *http.Request) (bool, error)
	upstreamDial     func(ctx context.Context, network, addr string) (net.Conn, error)

	clientConns  *connRegistry
	shutdownCh   chan struct{}
	shutdownOnce sync.Once
}

// proxy.server req context key
var proxyReqCtxKey = new(struct{})

// Version is the release version of the proxy library.
var Version = "1.9.4"

func NewProxy(opts *Options) (*Proxy, error) {
	if opts.StreamLargeBodies <= 0 {
		opts.StreamLargeBodies = 1024 * 1024 * 5 // default: 5mb
	}
	if opts.MaxWebSocketMessageBytes <= 0 {
		opts.MaxWebSocketMessageBytes = defaultMaxWebSocketMessageBytes
	}
	if opts.MaxSSEEventBytes <= 0 {
		opts.MaxSSEEventBytes = defaultMaxSSEEventBytes
	}
	if opts.MaxRetainedWebSocketMessages <= 0 {
		opts.MaxRetainedWebSocketMessages = defaultMaxRetainedWebSocketMessages
	}
	if opts.MaxRetainedSSEEvents <= 0 {
		opts.MaxRetainedSSEEvents = defaultMaxRetainedSSEEvents
	}
	if opts.MaxRetainedWebSocketBytes <= 0 {
		opts.MaxRetainedWebSocketBytes = defaultMaxRetainedWebSocketBytes
	}
	if opts.MaxRetainedSSEBytes <= 0 {
		opts.MaxRetainedSSEBytes = defaultMaxRetainedSSEBytes
	}

	proxy := &Proxy{
		Opts:        opts,
		Version:     Version,
		Addons:      make([]Addon, 0),
		clientConns: newConnRegistry(),
		shutdownCh:  make(chan struct{}),
	}

	proxy.entry = newEntry(proxy)

	attacker, err := newAttacker(proxy)
	if err != nil {
		return nil, err
	}
	proxy.attacker = attacker

	proxy.webSocketHandler = newWebSocketHandler(proxy)

	return proxy, nil
}

func (proxy *Proxy) AddAddon(addon Addon) {
	proxy.Addons = append(proxy.Addons, addon)
}

func (proxy *Proxy) Start() error {
	go func() {
		if err := proxy.attacker.start(); err != nil {
			log.Error(safeLogError(err))
		}
	}()
	return proxy.entry.start()
}

func (proxy *Proxy) Close() error {
	proxy.shutdownOnce.Do(func() { close(proxy.shutdownCh) })
	err := proxy.entry.close()
	proxy.clientConns.closeAll()
	return err
}

func (proxy *Proxy) Shutdown(ctx context.Context) error {
	proxy.shutdownOnce.Do(func() { close(proxy.shutdownCh) })
	err := proxy.entry.shutdown(ctx)
	// http.Server does not track hijacked connections (CONNECT tunnels and
	// WebSockets), so they are closed here once the grace period is over.
	proxy.clientConns.closeAll()
	return err
}

func (proxy *Proxy) GetCertificate() x509.Certificate {
	return *proxy.attacker.ca.GetRootCA()
}

func (proxy *Proxy) GetCertificateByCN(commonName string) (*tls.Certificate, error) {
	return proxy.attacker.ca.GetCert(commonName)
}

func (proxy *Proxy) SetShouldInterceptRule(rule func(req *http.Request) bool) {
	proxy.shouldIntercept = rule
}

func (proxy *Proxy) SetUpstreamProxy(fn func(req *http.Request) (*url.URL, error)) {
	proxy.upstreamProxy = fn
}

func (proxy *Proxy) realUpstreamProxy() func(*http.Request) (*url.URL, error) {
	return func(cReq *http.Request) (*url.URL, error) {
		req := cReq.Context().Value(proxyReqCtxKey).(*http.Request)
		return proxy.getUpstreamProxyUrl(req)
	}
}

func (proxy *Proxy) getUpstreamProxyUrl(req *http.Request) (*url.URL, error) {
	if proxy.upstreamProxy != nil {
		return proxy.upstreamProxy(req)
	}
	if len(proxy.Opts.Upstream) > 0 {
		return url.Parse(proxy.Opts.Upstream)
	}
	if proxy.upstreamDial != nil {
		return nil, nil
	}
	cReq := &http.Request{URL: &url.URL{Scheme: "https", Host: req.Host}}
	return http.ProxyFromEnvironment(cReq)
}

func (proxy *Proxy) getUpstreamConn(ctx context.Context, req *http.Request) (net.Conn, error) {
	proxyUrl, err := proxy.getUpstreamProxyUrl(req)
	if err != nil {
		return nil, err
	}
	address := helper.CanonicalAddr(req.URL)
	if proxyUrl != nil {
		if proxy.upstreamDial != nil {
			return nil, ErrUpstreamDialWithProxy
		}
		return helper.GetProxyConn(ctx, proxyUrl, address, proxy.Opts.SslInsecure)
	}
	return proxy.dialUpstream(ctx, "tcp", address)
}

func (proxy *Proxy) SetAuthProxy(fn func(res http.ResponseWriter, req *http.Request) (bool, error)) {
	proxy.authProxy = fn
}

// SetUpstreamDial installs the dialer used for every direct upstream TCP
// connection: eager and lazy CONNECT, absolute-form HTTP, upstream TLS (h1/h2)
// and WSS. The callback receives the request context, so
// ConnContextFromContext(ctx) resolves the connection that originated the dial.
// network is "tcp". Returning an error aborts the flow before any byte reaches
// the destination.
//
// While an upstream dial is installed, environment and configured upstream
// proxies are ignored; if an upstream proxy is explicitly configured the engine
// fails closed with ErrUpstreamDialWithProxy instead of bypassing the hook.
// It must be called before Start.
func (proxy *Proxy) SetUpstreamDial(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	proxy.upstreamDial = fn
}

// dialUpstream resolves the effective dialer for a direct upstream connection.
func (proxy *Proxy) dialUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	if proxy.upstreamDial != nil {
		return proxy.upstreamDial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// upstreamTLSConfigFor is the upstream TLS config for a specific destination:
// it sets ServerName to the destination host when missing and, with
// InsecurePrivateUpstream, accepts unverifiable certificates only for a
// private IP destination.
func (proxy *Proxy) upstreamTLSConfigFor(address string, remote net.Addr) *tls.Config {
	cfg := proxy.upstreamTLSConfig()
	cfg.ServerName = sniOrHost("", address)
	if proxy.Opts.InsecurePrivateUpstream && privateAddress(address, remote) {
		cfg.InsecureSkipVerify = true // #nosec G402 -- explicit upstream_insecure_private setting
	}
	return cfg
}

// upstreamTLSConfig is the base TLS configuration for upstream connections.
func (proxy *Proxy) upstreamTLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: proxy.Opts.SslInsecure, // #nosec G402 -- explicit upstream_insecure setting
		RootCAs:            proxy.Opts.UpstreamRootCAs,
		KeyLogWriter:       helper.GetTlsKeyLogWriter(),
	}
}

// upstreamProxyForTransport returns the proxy selector for out-of-connection
// HTTP clients. It is evaluated per request and returns nil while a controlled
// upstream dial is installed, so no request can bypass it through a proxy.
func (proxy *Proxy) upstreamProxyForTransport() func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		if proxy.upstreamDial != nil {
			if proxy.upstreamProxy != nil || len(proxy.Opts.Upstream) > 0 {
				return nil, ErrUpstreamDialWithProxy
			}
			return nil, nil
		}
		return proxy.realUpstreamProxy()(req)
	}
}

func (proxy *Proxy) isShuttingDown() bool {
	select {
	case <-proxy.shutdownCh:
		return true
	default:
		return false
	}
}
