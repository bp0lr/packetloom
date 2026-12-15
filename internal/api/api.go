// Package api exposes the Packetloom corpus over REST v1 and MCP Streamable
// HTTP. Both transports share the same authentication, the same projectID
// derived from the credential, the same permissions, and the same redaction.
//
// Corpus reads go through model.Reader, model.ContextBuilder, and
// model.CAProvider; the API does not access SQL or perform arbitrary fetches.
// The optional dependencies AgentBackend (search, site map, status, metrics),
// TokenAdmin (dynamic tokens, admin permission), and ActiveEngine (replay/probe
// to the host of an existing capture, read+active permissions) extend the
// surface; without them their routes respond 503.
//
// Lifecycle: New validates dependencies and builds an immutable handler.
// Handler returns the http.Handler so cmd/packetloom can mount it in its
// http.Server. The package opens no listeners, spawns no background goroutines,
// and requires no Close; graceful shutdown is the integrator's http.Server
// responsibility.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	cfgpkg "github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/ratelimit"
)

// MaxWSMPayloadBytes is the maximum raw bytes of a WS message returned by MCP
// in tools/call with include_payload. Excess is truncated and declared; it is
// not turned into an executable string.
const MaxWSMPayloadBytes int64 = 64 << 10

// MCPDefaultResponseBytes bounds the serialized JSON of an MCP tool. The
// Context Pack budget is already bounded separately.
const MCPDefaultResponseBytes int64 = model.MaxContextBytes + 128<<10

// MaxRESTResponseBytes bounds the JSON of an individual REST response. A larger
// result is rejected with payload_too_large instead of being returned
// truncated; the client must narrow filters or budget.
const MaxRESTResponseBytes int64 = MCPDefaultResponseBytes

// DefaultMaxRequestBodyBytes bounds the body of any API/MCP request.
const DefaultMaxRequestBodyBytes int64 = 1 << 20

// ReadinessProbe is the persistence/admission check. model.Store satisfies it.
type ReadinessProbe interface {
	Ready(ctx context.Context) error
}

// Limits groups the API/MCP layer's own caps. Limits for captured bodies,
// snapshots, and retention belong to the store/capture.
type Limits struct {
	// MaxRequestBodyBytes bounds the body of HTTP requests (REST and MCP).
	MaxRequestBodyBytes int64
	// MaxMCPResponseBytes bounds the JSON returned by an MCP tool.
	MaxMCPResponseBytes int64
	// MaxRESTResponseBytes bounds the JSON of a REST response.
	MaxRESTResponseBytes int64
	// MaxWSPayloadBytes bounds the raw WS payload returned by MCP.
	MaxWSPayloadBytes int64
	// ReadyTimeout bounds the /readyz check.
	ReadyTimeout time.Duration
}

// DefaultLimits returns the initial operational values from the PLAN.
func DefaultLimits() Limits {
	return Limits{
		MaxRequestBodyBytes:  DefaultMaxRequestBodyBytes,
		MaxMCPResponseBytes:  MCPDefaultResponseBytes,
		MaxRESTResponseBytes: MaxRESTResponseBytes,
		MaxWSPayloadBytes:    MaxWSMPayloadBytes,
		ReadyTimeout:         2 * time.Second,
	}
}

// Config holds the API's dependencies and edge policy.
type Config struct {
	// Reader is the corpus read boundary. Required.
	Reader model.Reader
	// ContextBuilder builds redacted Context Packs. Required.
	ContextBuilder model.ContextBuilder
	// Auth authenticates agent Bearer credentials. Required.
	Auth *cfgpkg.Authenticator
	// Ready reports persistence/admission. Required for /readyz.
	Ready ReadinessProbe
	// CA returns the CA's public PEM certificate. Optional: when absent,
	// /v1/ca.pem responds 503.
	CA model.CAProvider
	// Logger records accesses and failures without bodies, tokens, or URLs with
	// a query.
	Logger *slog.Logger
	// Version identifies the implementation in MCP serverInfo.
	Version string
	// AllowedHosts is the exact Host allowlist (host or host:port). Empty
	// accepts only loopback (127.0.0.1, ::1, localhost).
	AllowedHosts []string
	// Limits bounds requests/responses. Zero uses DefaultLimits.
	Limits Limits
	// Agent provides search, site map, status, and metrics. Optional.
	Agent AgentBackend
	// Tokens issues/revokes dynamic tokens. Optional.
	Tokens TokenAdmin
	// Active runs replay/probe. Optional.
	Active ActiveEngine
	// AllowedClients restricts remote API clients by CIDR. Loopback is
	// always allowed for local healthchecks/internal replay.
	AllowedClients []netip.Prefix
	// AuthLimiter applies failed-authentication backoff per client IP.
	AuthLimiter *ratelimit.Limiter
	// RemoteMode protects /docs, /openapi.json and disables local-only
	// conveniences when a key is configured or a listener is non-loopback.
	RemoteMode bool
	// OwnerKeyConfigured controls failed-auth bucket reset: only the owner
	// credential resets IP backoff when a key is configured.
	OwnerKeyConfigured bool
	// Features selects the server's optional capabilities. Zero uses the bare
	// default (core+search).
	Features cfgpkg.Features
	// DefaultProjectID is the project used by anonymous requests when auth is
	// disabled.
	DefaultProjectID string
}

// Server composes the REST and MCP API. It is immutable after New.
type Server struct {
	cfg       Config
	service   *service
	auth      *cfgpkg.Authenticator
	logger    *slog.Logger
	limits    Limits
	mcpServer *mcp.Server
	mcpActive *mcp.Server
	handler   http.Handler
}

// New validates dependencies and builds the complete handler. It opens no
// listeners and starts no goroutines.
func New(cfg Config) (*Server, error) {
	if cfg.Features == 0 {
		cfg.Features = cfgpkg.DefaultFeatures
	}
	cfg.Features |= cfgpkg.FeatureCore
	switch {
	case cfg.Reader == nil:
		return nil, errors.New("api: Reader is required")
	case cfg.Features.Has(cfgpkg.FeatureAuth) && cfg.Auth == nil:
		return nil, errors.New("api: Authenticator is required when feature auth is enabled")
	case cfg.Features.Has(cfgpkg.FeatureContext) && cfg.ContextBuilder == nil:
		return nil, errors.New("api: ContextBuilder is required when feature context is enabled")
	case cfg.Ready == nil:
		return nil, errors.New("api: ReadinessProbe is required")
	}
	limits := cfg.Limits
	defaults := DefaultLimits()
	if limits.MaxRequestBodyBytes <= 0 {
		limits.MaxRequestBodyBytes = defaults.MaxRequestBodyBytes
	}
	if limits.MaxMCPResponseBytes <= 0 {
		limits.MaxMCPResponseBytes = defaults.MaxMCPResponseBytes
	}
	if limits.MaxRESTResponseBytes <= 0 {
		limits.MaxRESTResponseBytes = defaults.MaxRESTResponseBytes
	}
	if limits.MaxWSPayloadBytes <= 0 {
		limits.MaxWSPayloadBytes = defaults.MaxWSPayloadBytes
	}
	if limits.ReadyTimeout <= 0 {
		limits.ReadyTimeout = defaults.ReadyTimeout
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	logger := loggerOrDiscard(cfg.Logger)

	server := &Server{
		cfg:    cfg,
		auth:   cfg.Auth,
		logger: logger,
		limits: limits,
		service: &service{
			reader:   cfg.Reader,
			contexts: cfg.ContextBuilder,
			ca:       cfg.CA,
		},
	}
	server.mcpServer = server.newMCPServer()
	if cfg.Features.Has(cfgpkg.FeatureActive) && cfg.Active != nil {
		server.mcpActive = server.newMCPActiveServer()
	}
	mux := server.buildMux()
	server.handler = server.wrapHandler(mux)
	return server, nil
}

// Handler returns the root REST + MCP handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// buildMux registers public routes (health and documentation) and v1 routes.
// Routes use their own method guards so every 404/405/413/401/403 is
// consistent JSON.
func (s *Server) buildMux() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/cert", s.handleCert)
	mux.HandleFunc("/cert/download", s.handleCertDownload)
	mux.HandleFunc("/v1/capabilities", s.handleCapabilities)

	mux.Handle("/v1/ca.pem", s.serveWithAuth(s.handleCA))
	mux.Handle("/v1/captures", s.serveWithAuth(s.handleCapturesList))
	mux.Handle("/v1/captures/{id}", s.serveWithAuth(s.handleCaptureGet))
	mux.Handle("/v1/captures/{id}/body", s.serveWithAuth(s.handleCaptureBody))
	mux.Handle("/v1/captures/{id}/websocket", s.serveWithAuth(s.handleWebSocketList))
	mux.Handle("/v1/captures/{id}/websocket/{sequence}/body", s.serveWithAuth(s.handleWebSocketBody))
	mux.Handle("/v1/captures/{id}/context", s.featureRoute(cfgpkg.FeatureContext, s.handleCaptureContext))
	mux.Handle("/v1/context", s.featureRoute(cfgpkg.FeatureContext, s.handleContext))

	mux.Handle("/mcp", s.authenticateRead(s.mcpEndpoint()))

	// Public documentation: contract metadata without secrets and local static
	// UI. The spec is served by the spec.go handler; here it is only registered.
	mux.HandleFunc("/openapi.json", s.docsWithAuth(s.handleOpenAPISpec))
	mux.HandleFunc("/docs", s.docsWithAuth(s.handleDocsRedirect))
	mux.HandleFunc("/docs/", s.docsWithAuth(s.handleDocs))

	mux.Handle("/v1/status", s.serveWithAuth(s.handleStatus))
	mux.Handle("/metrics", s.serveWithAuth(s.handleMetrics))
	mux.Handle("/v1/search", s.featureRoute(cfgpkg.FeatureSearch, s.handleSearch))
	mux.Handle("/v1/hosts", s.serveWithAuth(s.handleHosts))
	mux.Handle("/v1/sessions", s.serveWithAuth(s.handleSessions))
	mux.HandleFunc("/ui", s.handleUIRedirect)
	mux.HandleFunc("/ui/session", s.handleUISession)
	mux.HandleFunc("/ui/", s.handleUI)
	mux.Handle("/v1/admin/tokens", s.featureRoute(cfgpkg.FeatureAuth, s.handleTokens))
	mux.Handle("/v1/admin/tokens/{id}", s.featureRoute(cfgpkg.FeatureAuth, s.handleTokenRevoke))
	mux.Handle("/v1/captures/{id}/replay", s.featureRoute(cfgpkg.FeatureActive, s.handleReplay))
	mux.Handle("/v1/captures/{id}/probe", s.featureRoute(cfgpkg.FeatureActive, s.handleProbe))
	mux.HandleFunc("/v1/", handleNotFound)
	mux.HandleFunc("/", handleNotFound)
	return mux
}

// mcpEndpoint requires POST in the stateless transport and delegates to the SDK.
func (s *Server) mcpEndpoint() http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(
		func(r *http.Request) *mcp.Server {
			if p, ok := principalFromContext(r.Context()); ok && p.Permits(cfgpkg.PermissionActive) &&
				s.cfg.Active != nil && s.mcpActive != nil && s.cfg.Features.Has(cfgpkg.FeatureActive) {
				return s.mcpActive
			}
			return s.mcpServer
		},
		&mcp.StreamableHTTPOptions{
			Stateless:           true,
			MaxRequestBodyBytes: s.limits.MaxRequestBodyBytes,
			Logger:              s.logger,
			// When network_guard is disabled, the always-on Host/Origin guard
			// remains responsible for DNS-rebinding protection while allowing
			// LAN IP/single-label access.
			DisableLocalhostProtection: !s.cfg.Features.Has(cfgpkg.FeatureNetworkGuard),
		},
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, "POST")
			return
		}
		streamable.ServeHTTP(w, r)
	})
}

func (s *Server) featureRoute(bit cfgpkg.Features, handler http.HandlerFunc) http.Handler {
	if !s.cfg.Features.Has(bit) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeError(w, r, CodeFeatureDisabled, "")
		})
	}
	return s.serveWithAuth(handler)
}

func handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, CodeNotFound, "")
}
