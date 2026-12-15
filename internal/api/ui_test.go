package api

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

func TestUIServesAssetsPubliclyWithCSP(t *testing.T) {
	server := newDocsTestServer()
	if rec := docsRequest(server, http.MethodGet, "/ui", docsTestHost, ""); rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "/ui/" {
		t.Fatalf("GET /ui = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for path, ctype := range map[string]string{"/ui/": "text/html", "/ui/app.js": "text/javascript", "/ui/app.css": "text/css"} {
		rec := docsRequest(server, http.MethodGet, path, docsTestHost, "")
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), ctype) || rec.Body.Len() == 0 {
			t.Fatalf("GET %s = %d %q (%d bytes)", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}
	csp := docsRequest(server, http.MethodGet, "/ui/", docsTestHost, "").Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("ui CSP = %q", csp)
	}
	if rec := docsRequest(server, http.MethodGet, "/ui/other.js", docsTestHost, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown ui asset = %d, want 404", rec.Code)
	}
	if rec := docsRequest(server, http.MethodGet, "/v1/sessions", docsTestHost, ""); rec.Code == http.StatusUnauthorized {
		t.Fatalf("bare mode must not require authentication, got 401")
	}
}

func TestSessionsRequiresRead(t *testing.T) {
	s := newAgentTestServer(&fakeAgent{})
	rec := httptest.NewRecorder()
	s.handleSessions(rec, requestAs(readOnly, http.MethodGet, "/v1/sessions", ""))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items"`) {
		t.Fatalf("sessions = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.handleSessions(rec, requestAs(readOnly, http.MethodGet, "/v1/sessions?x=1", ""))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown param = %d, want 400", rec.Code)
	}
}

func TestDecodedBodyInflatesGzip(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"hello":"world"}`))
	_ = zw.Close()
	s := newAgentTestServer(&fakeAgent{})
	ref := model.BodyRef{StoredBytes: int64(gz.Len()), ObservedBytes: int64(gz.Len()), ContentEncoding: "gzip"}

	rec := httptest.NewRecorder()
	s.writeDecodedBody(rec, httptest.NewRequest(http.MethodGet, "/x", nil), bytes.NewReader(gz.Bytes()), ref, "f.bin")
	if rec.Body.String() != `{"hello":"world"}` || rec.Header().Get("X-Packetloom-Decoded") != "true" {
		t.Fatalf("decoded = %q headers=%v", rec.Body.String(), rec.Header())
	}

	// Unsupported encoding: raw bytes and Decoded=false.
	ref.ContentEncoding = "snappy"
	rec = httptest.NewRecorder()
	s.writeDecodedBody(rec, httptest.NewRequest(http.MethodGet, "/x", nil), bytes.NewReader(gz.Bytes()), ref, "f.bin")
	if !bytes.Equal(rec.Body.Bytes(), gz.Bytes()) || rec.Header().Get("X-Packetloom-Decoded") != "false" {
		t.Fatalf("fallback body len=%d decoded=%q", rec.Body.Len(), rec.Header().Get("X-Packetloom-Decoded"))
	}
}

func TestUISessionOnlyWhenAutoLogin(t *testing.T) {
	server := newDocsTestServer()
	if rec := docsRequest(server, http.MethodGet, "/ui/session", docsTestHost, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("/ui/session without auto-login = %d, want 404", rec.Code)
	}
	server.cfg.Features |= cfgpkg.FeatureAuth
	if rec := docsRequest(server, http.MethodGet, "/ui/session", docsTestHost, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("/ui/session with auth = %d, want 404", rec.Code)
	}
}
