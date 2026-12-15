package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
)

func newFeatureTestServer(features cfgpkg.Features) *Server {
	server := &Server{
		cfg: Config{
			AllowedHosts: []string{docsTestHost},
			Features:     features,
		},
		logger: slog.New(slog.DiscardHandler),
		limits: DefaultLimits(),
	}
	server.handler = server.wrapHandler(server.buildMux())
	return server
}

func TestCapabilitiesReflectFeatures(t *testing.T) {
	server := newFeatureTestServer(cfgpkg.FeatureCore | cfgpkg.FeatureSearch)
	rec := docsRequest(server, http.MethodGet, "/v1/capabilities", "localhost:18081", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("capabilities status = %d", rec.Code)
	}
	var bare capabilitiesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &bare); err != nil {
		t.Fatal(err)
	}
	if bare.Auth || !bare.Search || bare.Context || bare.Active || bare.ConnectAgent {
		t.Fatalf("bare capabilities = %+v", bare)
	}

	full := newFeatureTestServer(cfgpkg.FeatureCore | cfgpkg.FeatureSearch | cfgpkg.FeatureAuth |
		cfgpkg.FeatureContext | cfgpkg.FeatureActive | cfgpkg.FeatureConnectAgent | cfgpkg.FeatureNetworkGuard)
	rec = docsRequest(full, http.MethodGet, "/v1/capabilities", docsTestHost, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("full capabilities status = %d", rec.Code)
	}
	var caps capabilitiesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &caps); err != nil {
		t.Fatal(err)
	}
	if !caps.Auth || !caps.Search || !caps.Context || !caps.Active || !caps.ConnectAgent {
		t.Fatalf("full capabilities = %+v", caps)
	}
}

func TestBareHostGuardAllowsLANIPAndSingleLabel(t *testing.T) {
	server := &Server{
		cfg: Config{
			Features: cfgpkg.FeatureCore | cfgpkg.FeatureSearch,
		},
		logger: slog.New(slog.DiscardHandler),
		limits: DefaultLimits(),
	}
	server.handler = server.wrapHandler(server.buildMux())
	for _, host := range []string{"192.0.2.10:18081", "[::1]:18081", "packetloom:18081", "localhost:18081"} {
		rec := docsRequest(server, http.MethodGet, "/v1/capabilities", host, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("bare Host %q status = %d, want 200", host, rec.Code)
		}
	}
	for _, host := range []string{"evil.test", "evil.test:18081"} {
		rec := docsRequest(server, http.MethodGet, "/v1/capabilities", host, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bare dotted Host %q status = %d, want 403", host, rec.Code)
		}
	}
}

func TestFeatureDisabledRoutesReturnFeatureDisabled(t *testing.T) {
	server := newFeatureTestServer(cfgpkg.FeatureCore | cfgpkg.FeatureNetworkGuard)
	for _, target := range []string{"/v1/search", "/v1/context", "/v1/admin/tokens", "/v1/captures/cap_x/replay", "/v1/captures/cap_x/probe"} {
		rec := docsRequest(server, http.MethodGet, target, docsTestHost, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", target, rec.Code)
		}
		var body ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Error.Code != CodeFeatureDisabled {
			t.Fatalf("%s code = %q, want %q", target, body.Error.Code, CodeFeatureDisabled)
		}
	}
}

func TestAuthOffInjectsAnonymousFullRuntimePrincipal(t *testing.T) {
	server := &Server{
		cfg: Config{
			Features:         cfgpkg.FeatureCore | cfgpkg.FeatureSearch | cfgpkg.FeatureActive,
			DefaultProjectID: "default",
		},
		logger: slog.New(slog.DiscardHandler),
	}
	handler := server.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := principalFromContext(r.Context())
		if !ok {
			t.Fatal("missing principal")
		}
		if principal.AgentID != "anonymous" || principal.ProjectID != "default" {
			t.Fatalf("principal = %+v", principal)
		}
		if !principal.Permits(cfgpkg.PermissionCapture) || !principal.Permits(cfgpkg.PermissionRead) ||
			!principal.Permits(cfgpkg.PermissionRaw) || !principal.Permits(cfgpkg.PermissionActive) ||
			principal.Permits(cfgpkg.PermissionAdmin) {
			t.Fatalf("permissions = %v", principal.Permissions)
		}
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer invalid")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("open access status = %d, want 200", rec.Code)
	}
}
