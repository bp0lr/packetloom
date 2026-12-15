package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

const docsTestHost = "packetloom.test"

// newDocsTestServer assembles the real edge (mux + middleware) without read
// dependencies: documentation routes do not query the store and /v1 routes
// fail before reaching the handler for lack of credentials.
func newDocsTestServer() *Server {
	server := &Server{
		cfg: Config{
			AllowedHosts: []string{docsTestHost},
			Features:     bareTestFeatures,
		},
		logger: slog.New(slog.DiscardHandler),
		limits: DefaultLimits(),
	}
	server.handler = server.wrapHandler(server.buildMux())
	return server
}

func docsRequest(server *Server, method, target, host, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeDocsError(t *testing.T, rec *httptest.ResponseRecorder) ErrorResponse {
	t.Helper()
	var body ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not JSON: %v (body %q)", err, rec.Body.String())
	}
	return body
}

func TestDocsRedirectAndMethods(t *testing.T) {
	server := newDocsTestServer()

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rec := docsRequest(server, method, "/docs", docsTestHost, "")
		if rec.Code != http.StatusPermanentRedirect {
			t.Fatalf("%s /docs: status = %d, want 308", method, rec.Code)
		}
		if got := rec.Header().Get("Location"); got != "/docs/" {
			t.Fatalf("%s /docs: Location = %q, want /docs/", method, got)
		}
		if method == http.MethodHead && rec.Body.Len() != 0 {
			t.Fatalf("HEAD /docs: body = %q, want empty", rec.Body.String())
		}
	}

	rec := docsRequest(server, http.MethodPost, "/docs", docsTestHost, "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /docs: status = %d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("POST /docs: Allow = %q, want %q", got, "GET, HEAD")
	}
	if body := decodeDocsError(t, rec); body.Error.Code != CodeMethodNotAllowed {
		t.Fatalf("POST /docs: code = %q, want %q", body.Error.Code, CodeMethodNotAllowed)
	}
}

func TestDocsServesEmbeddedUIAssets(t *testing.T) {
	server := newDocsTestServer()

	index := docsRequest(server, http.MethodGet, "/docs/", docsTestHost, "")
	if index.Code != http.StatusOK {
		t.Fatalf("GET /docs/: status = %d, want 200", index.Code)
	}
	if got := index.Header().Get("Content-Type"); got != docsHTMLType {
		t.Fatalf("GET /docs/: Content-Type = %q, want %q", got, docsHTMLType)
	}
	if index.Body.Len() == 0 {
		t.Fatal("GET /docs/: empty body")
	}
	if got, want := index.Header().Get("Content-Length"), index.Body.Len(); got != strconv.Itoa(want) {
		t.Fatalf("GET /docs/: Content-Length = %q, want %d", got, want)
	}
	if got := index.Header().Get("Content-Security-Policy"); got != docsCSP {
		t.Fatalf("GET /docs/: CSP = %q, want the docs policy", got)
	}
	if csp := index.Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "sandbox") {
		t.Fatalf("GET /docs/: CSP must not allow eval or sandbox: %q", csp)
	}
	if got := index.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("GET /docs/: Cache-Control = %q, want no-store", got)
	}
	if got := index.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("GET /docs/: X-Content-Type-Options = %q, want nosniff", got)
	}
	if index.Header().Get("X-Request-Id") == "" {
		t.Fatal("GET /docs/: missing X-Request-Id")
	}

	head := docsRequest(server, http.MethodHead, "/docs/", docsTestHost, "")
	if head.Code != http.StatusOK {
		t.Fatalf("HEAD /docs/: status = %d, want 200", head.Code)
	}
	if head.Body.Len() != 0 {
		t.Fatalf("HEAD /docs/: body = %q, want empty", head.Body.String())
	}
	if got, want := head.Header().Get("Content-Length"), index.Body.Len(); got != strconv.Itoa(want) {
		t.Fatalf("HEAD /docs/: Content-Length = %q, want %d", got, want)
	}

	assets := []struct {
		path        string
		contentType string
	}{
		{"/docs/index.html", docsHTMLType},
		{"/docs/index.css", docsCSSType},
		{"/docs/swagger-ui.css", docsCSSType},
		{"/docs/swagger-ui-bundle.js", docsJSType},
		{"/docs/swagger-initializer.js", docsJSType},
		{"/docs/pl-testids.js", docsJSType},
		{"/docs/LICENSE", docsTextType},
		{"/docs/NOTICE", docsTextType},
		{"/docs/swagger-ui-bundle.js.LICENSE.txt", docsTextType},
		{"/docs/favicon-32x32.png", docsPNGType},
	}
	for _, asset := range assets {
		rec := docsRequest(server, http.MethodGet, asset.path, docsTestHost, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", asset.path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != asset.contentType {
			t.Fatalf("GET %s: Content-Type = %q, want %q", asset.path, got, asset.contentType)
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("GET %s: empty body", asset.path)
		}
		if got, want := rec.Header().Get("Content-Length"), rec.Body.Len(); got != strconv.Itoa(want) {
			t.Fatalf("GET %s: Content-Length = %q, want %d", asset.path, got, want)
		}
	}

	for _, path := range []string{"/docs/does-not-exist.js", "/docs/swaggerui/", "/docs/PROVENANCE.md", "/docs/swagger-ui-bundle.js.map"} {
		rec := docsRequest(server, http.MethodGet, path, docsTestHost, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: status = %d, want 404", path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Fatalf("GET %s: Content-Type = %q, want JSON", path, got)
		}
		if body := decodeDocsError(t, rec); body.Error.Code != CodeNotFound {
			t.Fatalf("GET %s: code = %q, want %q", path, body.Error.Code, CodeNotFound)
		}
	}
}

func TestBareDocsAndCapabilitiesArePublic(t *testing.T) {
	server := newDocsTestServer()

	if rec := docsRequest(server, http.MethodGet, "/docs/", docsTestHost, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /docs/ without credential: status = %d, want 200", rec.Code)
	}
	if rec := docsRequest(server, http.MethodGet, "/openapi.json", docsTestHost, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json without credential: status = %d, want 200", rec.Code)
	}
	if rec := docsRequest(server, http.MethodGet, "/v1/capabilities", docsTestHost, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/capabilities: status = %d, want 200", rec.Code)
	}
	for _, target := range []string{"/v1/context", "/v1/admin/tokens", "/v1/captures/cap_x/replay"} {
		rec := docsRequest(server, http.MethodGet, target, docsTestHost, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s disabled feature: status = %d, want 404", target, rec.Code)
		}
		if body := decodeDocsError(t, rec); body.Error.Code != CodeFeatureDisabled {
			t.Fatalf("GET %s disabled feature: code = %q, want %q", target, body.Error.Code, CodeFeatureDisabled)
		}
	}
}

func TestDocsHostAndOriginGuards(t *testing.T) {
	server := newDocsTestServer()

	if rec := docsRequest(server, http.MethodGet, "/docs/", docsTestHost, "http://"+docsTestHost); rec.Code != http.StatusOK {
		t.Fatalf("GET /docs/ with same origin: status = %d, want 200", rec.Code)
	}

	rec := docsRequest(server, http.MethodGet, "/docs/", "evil.test", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /docs/ with foreign Host: status = %d, want 403", rec.Code)
	}
	if body := decodeDocsError(t, rec); body.Error.Code != CodeHostForbidden {
		t.Fatalf("GET /docs/ with foreign Host: code = %q, want %q", body.Error.Code, CodeHostForbidden)
	}

	rec = docsRequest(server, http.MethodGet, "/docs/", docsTestHost, "http://evil.test")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /docs/ with foreign Origin: status = %d, want 403", rec.Code)
	}
	if body := decodeDocsError(t, rec); body.Error.Code != CodeOriginForbidden {
		t.Fatalf("GET /docs/ with foreign Origin: code = %q, want %q", body.Error.Code, CodeOriginForbidden)
	}

	rec = docsRequest(server, http.MethodGet, "/docs/", docsTestHost, "https://"+docsTestHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /docs/ with scheme mismatch: status = %d, want 403", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/docs/", nil)
	req.Host = docsTestHost
	req.Header.Add("Origin", "http://"+docsTestHost)
	req.Header.Add("Origin", "http://"+docsTestHost)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /docs/ with duplicate Origin: status = %d, want 403", rec.Code)
	}

	if rec := docsRequest(server, http.MethodGet, "/openapi.json", "evil.test", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("GET /openapi.json with foreign Host: status = %d, want 403", rec.Code)
	}
	if rec := docsRequest(server, http.MethodGet, "/openapi.json", docsTestHost, "http://evil.test"); rec.Code != http.StatusForbidden {
		t.Fatalf("GET /openapi.json with foreign Origin: status = %d, want 403", rec.Code)
	}
}

func TestDocsCSPDoesNotLeakIntoAPIOrRejections(t *testing.T) {
	server := newDocsTestServer()

	api := docsRequest(server, http.MethodGet, "/healthz", docsTestHost, "")
	if api.Code != http.StatusOK {
		t.Fatalf("GET /healthz: status = %d, want 200", api.Code)
	}
	strictCSP := api.Header().Get("Content-Security-Policy")
	if strictCSP == "" {
		t.Fatal("GET /healthz: missing CSP")
	}
	if strictCSP == docsCSP {
		t.Fatalf("API CSP must remain strict, got the docs policy: %q", strictCSP)
	}

	ui := docsRequest(server, http.MethodGet, "/docs/", docsTestHost, "")
	if got := ui.Header().Get("Content-Security-Policy"); got != docsCSP {
		t.Fatalf("GET /docs/: CSP = %q, want docs policy", got)
	}

	// Assets and error responses under /docs/ keep the global CSP: only the HTML
	// document needs the UI policy.
	for _, target := range []string{"/docs/swagger-ui-bundle.js", "/docs/pl-testids.js", "/docs/LICENSE"} {
		rec := docsRequest(server, http.MethodGet, target, docsTestHost, "")
		if got := rec.Header().Get("Content-Security-Policy"); got != strictCSP {
			t.Fatalf("GET %s: CSP = %q, want strict policy", target, got)
		}
	}

	rejected := docsRequest(server, http.MethodPost, "/docs/", docsTestHost, "")
	if rejected.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /docs/: status = %d, want 405", rejected.Code)
	}
	if got := rejected.Header().Get("Content-Security-Policy"); got != strictCSP {
		t.Fatalf("POST /docs/: CSP = %q, want strict policy", got)
	}

	spec := docsRequest(server, http.MethodGet, "/openapi.json", docsTestHost, "")
	if spec.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json: status = %d, want 200", spec.Code)
	}
	if got := spec.Header().Get("Content-Security-Policy"); got != strictCSP {
		t.Fatalf("GET /openapi.json: CSP = %q, want strict policy", got)
	}
}
