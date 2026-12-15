package api

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/ratelimit"
)

var securityTestKey = strings.Repeat("abcdef0123456789", 4)

func securityTestAuth(t *testing.T) *cfgpkg.Authenticator {
	t.Helper()
	dir := t.TempDir()
	lookup := func(name string) (string, bool) {
		switch name {
		case "PACKETLOOM_DATA_DIR":
			return dir, true
		case "PACKETLOOM_PROXY_ADDR":
			return "127.0.0.1:29080", true
		case "PACKETLOOM_API_ADDR":
			return "127.0.0.1:29081", true
		case "PACKETLOOM_FEATURES":
			return "auth,network_guard,search,context,active,redaction,scope,limits", true
		case "PACKETLOOM_KEY":
			return securityTestKey, true
		default:
			return "", false
		}
	}
	_, auth, err := cfgpkg.LoadServeWithEnv("", lookup)
	if err != nil {
		t.Fatalf("LoadServeWithEnv: %v", err)
	}
	return auth
}

func TestClientAllowMiddleware(t *testing.T) {
	prefixes, err := cfgpkg.ParseClientCIDRs([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: Config{AllowedClients: prefixes, Features: cfgpkg.FeatureCore | cfgpkg.FeatureNetworkGuard}}
	handler := server.clientAllowMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	run := func(remote string) int {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := run("198.51.100.4:1234"); code != http.StatusForbidden {
		t.Fatalf("disallowed IP status = %d", code)
	}
	if code := run("203.0.113.9:1234"); code != http.StatusOK {
		t.Fatalf("allowed IP status = %d", code)
	}
	if code := run("127.0.0.1:1234"); code != http.StatusOK {
		t.Fatalf("loopback status = %d", code)
	}
}

func TestDocsAuthRemoteMode(t *testing.T) {
	auth := securityTestAuth(t)
	server := &Server{cfg: Config{Features: cfgpkg.FeatureCore | cfgpkg.FeatureAuth | cfgpkg.FeatureNetworkGuard}, auth: auth, logger: slog.New(slog.DiscardHandler)}
	handler := server.docsWithAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	run := func(header string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/docs/", nil)
		req.RemoteAddr = "127.0.0.1:1234"
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := run(""); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("no auth status=%d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if rec := run("Bearer " + securityTestKey); rec.Code != http.StatusOK {
		t.Fatalf("bearer docs auth status = %d body=%s", rec.Code, rec.Body.String())
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("docs:"+securityTestKey))
	if rec := run(basic); rec.Code != http.StatusOK {
		t.Fatalf("basic docs auth status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := run("Bearer wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong docs auth status = %d", rec.Code)
	}
}

func TestAuthenticateRateLimitBackoff(t *testing.T) {
	auth := securityTestAuth(t)
	limiter := ratelimit.New(ratelimit.Options{})
	server := &Server{
		cfg:    Config{AuthLimiter: limiter, Features: cfgpkg.FeatureCore | cfgpkg.FeatureAuth | cfgpkg.FeatureNetworkGuard},
		auth:   auth,
		logger: slog.New(slog.DiscardHandler),
	}
	handler := server.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := func(header string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
		req.RemoteAddr = "198.51.100.20:4321"
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	for i := range 5 {
		if rec := request("Bearer wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	rec := request("Bearer " + securityTestKey)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("blocked auth status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 must include Retry-After")
	}
	if limiter == nil {
		t.Fatal("limiter missing")
	}
}

func TestOwnerSuccessResetsAuthBackoff(t *testing.T) {
	auth := securityTestAuth(t)
	limiter := ratelimit.New(ratelimit.Options{})
	server := &Server{
		cfg:    Config{AuthLimiter: limiter, Features: cfgpkg.FeatureCore | cfgpkg.FeatureAuth | cfgpkg.FeatureNetworkGuard, OwnerKeyConfigured: true},
		auth:   auth,
		logger: slog.New(slog.DiscardHandler),
	}
	handler := server.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := func(header string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
		req.RemoteAddr = "198.51.100.21:4321"
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	for range 4 {
		if rec := request("Bearer wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure status = %d, want 401", rec.Code)
		}
	}
	if rec := request("Bearer " + securityTestKey); rec.Code != http.StatusOK {
		t.Fatalf("owner status = %d, want 200", rec.Code)
	}
	for i := range 4 {
		if rec := request("Bearer wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("post-reset failure %d status = %d, want 401", i+1, rec.Code)
		}
	}
}
