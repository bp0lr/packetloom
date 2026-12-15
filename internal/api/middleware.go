package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

// principalKey is the private key of the authenticated Principal in the
// request context. REST and MCP share exactly this context and authorization.
type principalKey struct{}

// requestIDKey is the key of the traceable request_id.
type requestIDKey struct{}

// principalFromContext returns the Principal placed by the authentication
// middleware. Without auth middleware there is no Principal: REST handlers and
// MCP tools never assume one.
func principalFromContext(ctx context.Context) (cfgpkg.Principal, bool) {
	principal, ok := ctx.Value(principalKey{}).(cfgpkg.Principal)
	return principal, ok
}

func requestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// withPrincipal and withRequestID are the only places that write those keys.
func withPrincipal(ctx context.Context, principal cfgpkg.Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, principal)
}

func withRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, requestID)
}

// hasPermission reports whether the authenticated Principal has the requested
// permission.
func hasPermission(principal cfgpkg.Principal, permission cfgpkg.PermissionSet) bool {
	return principal.Permits(permission)
}

// requirePermission writes 403 and returns false if the permission is missing.
func requirePermission(w http.ResponseWriter, r *http.Request, principal cfgpkg.Principal, permission cfgpkg.PermissionSet) bool {
	if hasPermission(principal, permission) {
		return true
	}
	writeError(w, r, CodeForbidden, "")
	return false
}

func (s *Server) authCheck(w http.ResponseWriter, r *http.Request) (netip.Addr, bool, bool) {
	ip, ok := cfgpkg.RemoteIP(r.RemoteAddr)
	if !ok || s.cfg.AuthLimiter == nil {
		return ip, ok, true
	}
	if retry, blocked := s.cfg.AuthLimiter.Blocked(ip); blocked {
		seconds := int(retry.Seconds() + 0.999)
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeError(w, r, CodeRateLimited, "")
		return ip, ok, false
	}
	return ip, ok, true
}

func (s *Server) authFailed(ip netip.Addr, ok bool) {
	if ok && s.cfg.AuthLimiter != nil {
		s.cfg.AuthLimiter.Failed(ip)
	}
}

func (s *Server) authSuccess(ip netip.Addr, ok bool, principal cfgpkg.Principal) {
	if !ok || s.cfg.AuthLimiter == nil {
		return
	}
	if !s.cfg.OwnerKeyConfigured || principal.Owner {
		s.cfg.AuthLimiter.Succeeded(ip)
	}
}

func (s *Server) clientAllowed(r *http.Request) bool {
	if len(s.cfg.AllowedClients) == 0 {
		return true
	}
	ip, ok := cfgpkg.RemoteIP(r.RemoteAddr)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	for _, prefix := range s.cfg.AllowedClients {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) clientAllowMiddleware(next http.Handler) http.Handler {
	if !s.cfg.Features.Has(cfgpkg.FeatureNetworkGuard) {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.clientAllowed(r) {
			writeError(w, r, CodeForbidden, "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// docsWithAuth protects OpenAPI/docs metadata in remote mode. Both Bearer and
// Basic (password = key/token) are accepted so native browser Basic prompts
// work for the embedded Swagger UI.
func (s *Server) docsWithAuth(next http.HandlerFunc) http.HandlerFunc {
	if !s.cfg.Features.Has(cfgpkg.FeatureAuth) {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		ip, okIP, proceed := s.authCheck(w, r)
		if !proceed {
			return
		}
		if s.auth == nil {
			s.authFailed(ip, okIP)
			writeError(w, r, CodeUnauthorized, "")
			return
		}
		values := r.Header.Values("Authorization")
		var principal cfgpkg.Principal
		var err error
		if len(values) == 1 && len(values[0]) <= 8192 {
			value := strings.TrimSpace(values[0])
			switch {
			case strings.HasPrefix(strings.ToLower(value), "bearer "):
				principal, err = s.auth.AuthenticateBearer(value)
			case strings.HasPrefix(strings.ToLower(value), "basic "):
				principal, err = s.auth.AuthenticateBasic(value)
			default:
				err = model.ErrUnauthenticated
			}
		} else {
			err = model.ErrUnauthenticated
		}
		if err != nil {
			s.authFailed(ip, okIP)
			w.Header().Set("WWW-Authenticate", `Basic realm="Packetloom docs"`)
			writeError(w, r, CodeUnauthorized, "")
			return
		}
		if !principal.Permits(cfgpkg.PermissionRead) {
			writeError(w, r, CodeForbidden, "")
			return
		}
		s.authSuccess(ip, okIP, principal)
		next(w, r)
	}
}

// authenticate requires exactly one valid Authorization: Bearer and places the
// Principal in the context. It is the same middleware for REST and MCP.
func (s *Server) anonymousPrincipal() cfgpkg.Principal {
	projectID := s.cfg.DefaultProjectID
	if projectID == "" {
		projectID = "default"
	}
	return cfgpkg.OpenAccessPrincipal(projectID, s.cfg.Features)
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	if !s.cfg.Features.Has(cfgpkg.FeatureAuth) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), s.anonymousPrincipal())))
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, okIP, proceed := s.authCheck(w, r)
		if !proceed {
			return
		}
		if s.auth == nil {
			s.authFailed(ip, okIP)
			writeError(w, r, CodeUnauthorized, "")
			return
		}
		values := r.Header.Values("Authorization")
		if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > 8192 {
			s.authFailed(ip, okIP)
			writeError(w, r, CodeUnauthorized, "")
			return
		}
		principal, err := s.auth.AuthenticateBearer(values[0])
		if err != nil {
			// Malformation, unknown token, and wrong class are indistinguishable
			// to the client.
			s.authFailed(ip, okIP)
			writeError(w, r, CodeUnauthorized, "")
			return
		}
		s.authSuccess(ip, okIP, principal)
		next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), principal)))
	})
}

// authenticateRead is authenticate + read permission requirement. It is used
// for /mcp: every MCP credential needs read; active tools additionally require
// active (separate MCP server, see mcpEndpoint).
func (s *Server) authenticateRead(next http.Handler) http.Handler {
	return s.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := principalFromContext(r.Context())
		if !ok {
			writeError(w, r, CodeUnauthorized, "")
			return
		}
		if !requirePermission(w, r, principal, cfgpkg.PermissionRead) {
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// serveWithAuth mounts an authenticated REST handler without requiring read at
// the transport level: the handler decides read/raw per endpoint.
func (s *Server) serveWithAuth(handler http.HandlerFunc) http.Handler {
	return s.authenticate(handler)
}

// statusRecorder captures status/bytes and preserves Flush and Unwrap so as not
// to break MCP transport SSE or http.ResponseController.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
	wrote  bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.wrote {
		return
	}
	r.status = status
	r.wrote = true
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(data []byte) (int, error) {
	if !r.wrote {
		r.WriteHeader(http.StatusOK)
	}
	written, err := r.ResponseWriter.Write(data)
	r.bytes += int64(written)
	return written, err
}

func (r *statusRecorder) Flush() {
	if !r.wrote {
		r.WriteHeader(http.StatusOK)
	}
	if flusher, ok := r.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// requestIDMiddleware sets X-Request-Id and propagates it in the context. An
// incoming value is only reused if it is a bounded, safe identifier.
func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := safeIncomingRequestID(r.Header.Get("X-Request-Id"))
		if requestID == "" {
			requestID = newRequestID()
		}
		w.Header().Set("X-Request-Id", requestID)
		next.ServeHTTP(w, r.WithContext(withRequestID(r.Context(), requestID)))
	})
}

func safeIncomingRequestID(value string) string {
	if len(value) == 0 || len(value) > 64 {
		return ""
	}
	for index := range len(value) {
		c := value[index]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return ""
		}
	}
	return value
}

func newRequestID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// Time-based deterministic fallback: traceability only, not security.
		return "req-" + time.Now().UTC().Format("20060102T150405.000000000")
	}
	return hex.EncodeToString(raw[:])
}

// secureHeadersMiddleware applies defensive headers to every response. The API
// never renders captured content. /docs/ serves a local static UI and replaces
// this CSP only in the HTML document (see handleDocs); the API, binaries, and
// spec keep the strict policy.
func secureHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Cache-Control", "no-store")
		header.Set("Pragma", "no-cache")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// hostMiddleware validates the Host header against the allowlist. With an empty
// list only loopback names are accepted, consistent with the default loopback
// bind.
func (s *Server) hostMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hostAllowed(r.Host) {
			writeError(w, r, CodeHostForbidden, "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hostAllowed(hostport string) bool {
	if hostport == "" {
		return false
	}
	if !s.cfg.Features.Has(cfgpkg.FeatureNetworkGuard) {
		host := hostOnly(hostport)
		if host == "" {
			return false
		}
		if host == "localhost" {
			return true
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return true
		}
		// Single-label hostnames (for example the Compose service name) are
		// accepted; dotted names require network_guard or an explicit allowlist.
		return !strings.Contains(host, ".")
	}
	allowed := s.cfg.AllowedHosts
	if len(allowed) == 0 {
		allowed = []string{"127.0.0.1", "::1", "localhost"}
	}
	hostname := hostOnly(hostport)
	full := strings.ToLower(hostport)
	for _, entry := range allowed {
		normalized := strings.ToLower(strings.TrimSpace(entry))
		if normalized == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(normalized); err == nil {
			if normalized == full {
				return true
			}
			continue
		}
		if hostOnly(normalized) == hostname {
			return true
		}
	}
	return false
}

// hostOnly extracts the hostname from a host or host:port, tolerating IPv6.
func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(strings.Trim(host, "[]"))
	}
	return strings.ToLower(strings.Trim(hostport, "[]"))
}

// originMiddleware rejects browser requests with a foreign Origin. There is no
// configurable origin allowlist: only the same origin as the validated Host is
// accepted. Non-browser clients (CLI/agents) do not send Origin and are not
// affected. CORS is not emitted.
func (s *Server) originMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origins := r.Header.Values("Origin")
		if len(origins) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		if len(origins) != 1 {
			writeError(w, r, CodeOriginForbidden, "")
			return
		}
		origin, err := normalizeOrigin(origins[0])
		if err != nil {
			writeError(w, r, CodeOriginForbidden, "")
			return
		}
		// Same origin as the Host already validated by hostMiddleware.
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if sameOrigin, err := normalizeOrigin(scheme + "://" + r.Host); err == nil && sameOrigin == origin {
			next.ServeHTTP(w, r)
			return
		}
		writeError(w, r, CodeOriginForbidden, "")
	})
}

func normalizeOrigin(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errInvalidOrigin
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errInvalidOrigin
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", errInvalidOrigin
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", errInvalidOrigin
	}
	port := parsed.Port()
	if port == "80" && parsed.Scheme == "http" || port == "443" && parsed.Scheme == "https" {
		port = ""
	}
	origin := parsed.Scheme + "://" + host
	if port != "" {
		origin += ":" + port
	}
	return origin, nil
}

var errInvalidOrigin = errors.New("api: invalid origin")

// bodyLimitMiddleware rejects bodies over the limit up front and bounds the
// remaining read. It applies to REST and MCP POST.
func bodyLimitMiddleware(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limit <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > limit {
			writeError(w, r, CodePayloadTooLarge, "")
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// loggingMiddleware logs method, path (without query), status, bytes, and
// request_id. It never logs headers, tokens, bodies, or URLs with secrets.
func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recorder, r)
		if s.logger == nil {
			return
		}
		attrs := []any{
			"request_id", requestIDFrom(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"status", recorder.status,
			"bytes", recorder.bytes,
			"duration_ms", time.Since(start).Milliseconds(),
		}
		if principal, ok := principalFromContext(r.Context()); ok {
			attrs = append(attrs, "agent_id", principal.AgentID, "project_id", principal.ProjectID)
		}
		if recorder.status >= http.StatusInternalServerError {
			s.logger.ErrorContext(r.Context(), "api: response", attrs...)
			return
		}
		s.logger.InfoContext(r.Context(), "api: response", attrs...)
	})
}

// recoverMiddleware turns a panic into 500 JSON without a stack in the client.
func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				if s.logger != nil {
					s.logger.ErrorContext(r.Context(), "api: panic",
						"request_id", requestIDFrom(r.Context()),
						"panic", recovered,
						"stack", string(debug.Stack()),
					)
				}
				if recorder, ok := w.(*statusRecorder); ok && recorder.wrote {
					return
				}
				writeError(w, r, CodeInternal, "")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// wrapHandler composes the global middleware in defensive order, outer to inner:
//
//	request_id → logging → secure headers → recover → host → origin → body limit
//
// Every early rejection (host/origin/limit) keeps request_id, defensive
// headers, and an access log without secrets.
func (s *Server) wrapHandler(mux http.Handler) http.Handler {
	handler := bodyLimitMiddleware(s.limits.MaxRequestBodyBytes, mux)
	handler = s.originMiddleware(handler)
	handler = s.hostMiddleware(handler)
	handler = s.recoverMiddleware(handler)
	handler = s.clientAllowMiddleware(handler)
	handler = secureHeadersMiddleware(handler)
	handler = s.loggingMiddleware(handler)
	handler = requestIDMiddleware(handler)
	return handler
}

// loggerOrDiscard guarantees a non-nil logger without writing to stderr by
// default when the integrator does not configure one.
func loggerOrDiscard(logger *slog.Logger) *slog.Logger {
	if logger != nil {
		return logger
	}
	return slog.New(slog.DiscardHandler)
}
