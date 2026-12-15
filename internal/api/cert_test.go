package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

type staticCAProvider struct {
	pem []byte
	err error
}

func (s staticCAProvider) CAPEM(context.Context) ([]byte, error) {
	return s.pem, s.err
}

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Packetloom Test CA"},
		NotBefore:             time.Now().Add(-time.Hour).UTC(),
		NotAfter:              time.Now().Add(24 * time.Hour).UTC(),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newCertTestHandler(ca model.CAProvider) http.Handler {
	server := &Server{
		cfg:     Config{},
		service: &service{ca: ca},
		logger:  slog.New(slog.DiscardHandler),
		limits:  DefaultLimits(),
	}
	return server.wrapHandler(server.buildMux())
}

func TestCertificatePageAndDownloadArePublic(t *testing.T) {
	pemBytes := testCAPEM(t)
	handler := newCertTestHandler(staticCAProvider{pem: pemBytes})

	pageReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18081/cert", nil)
	pageReq.Host = "127.0.0.1:18081"
	pageRec := httptest.NewRecorder()
	handler.ServeHTTP(pageRec, pageReq)
	if pageRec.Code != http.StatusOK {
		t.Fatalf("GET /cert status = %d, want 200; body=%s", pageRec.Code, pageRec.Body.String())
	}
	if got := pageRec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("GET /cert content-type = %q", got)
	}
	if csp := pageRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'unsafe-inline'") || strings.Contains(csp, "script-src") {
		t.Fatalf("GET /cert CSP = %q", csp)
	}
	page := pageRec.Body.String()
	for _, want := range []string{
		"Install the Packetloom CA certificate",
		"/cert/download",
		"SHA-256 fingerprint",
		"macOS",
		"Linux",
		"Windows",
		"security add-trusted-cert",
		"update-ca-certificates",
		"Import-Certificate",
		"Certificate PEM",
		"BEGIN CERTIFICATE",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("GET /cert body missing %q", want)
		}
	}
	if strings.Contains(page, "PRIVATE KEY") {
		t.Fatal("GET /cert page must never contain private key material")
	}

	downloadReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18081/cert/download", nil)
	downloadReq.Host = "127.0.0.1:18081"
	downloadRec := httptest.NewRecorder()
	handler.ServeHTTP(downloadRec, downloadReq)
	if downloadRec.Code != http.StatusOK {
		t.Fatalf("GET /cert/download status = %d, want 200", downloadRec.Code)
	}
	if got := downloadRec.Header().Get("Content-Type"); got != "application/x-pem-file" {
		t.Fatalf("download content-type = %q", got)
	}
	if got := downloadRec.Header().Get("Content-Disposition"); got != `attachment; filename="packetloom-ca.pem"` {
		t.Fatalf("download content-disposition = %q", got)
	}
	if !strings.Contains(downloadRec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("download body is not a PEM certificate")
	}
}

func TestCertificatePageRejectsUnknownQueryAndMissingCA(t *testing.T) {
	pemBytes := testCAPEM(t)
	handler := newCertTestHandler(staticCAProvider{pem: pemBytes})
	badReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18081/cert?x=1", nil)
	badReq.Host = "127.0.0.1:18081"
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("GET /cert?x=1 status = %d, want 400", badRec.Code)
	}

	unavailable := newCertTestHandler(staticCAProvider{err: errors.New("CA not ready")})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18081/cert", nil)
	req.Host = "127.0.0.1:18081"
	rec := httptest.NewRecorder()
	unavailable.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /cert without CA status = %d, want 503", rec.Code)
	}
}
