package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"html/template"
	"net/http"
	"strconv"
	"strings"
)

// certPageCSP replaces the strict API CSP only for the certificate help page,
// which is static HTML with inline styles and no scripts.
const certPageCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type certPageData struct {
	PEM         string
	Fingerprint string
	CommonName  string
	NotAfter    string
}

var certPageTemplate = template.Must(template.New("cert").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Packetloom · Install CA certificate</title>
<style>
:root { color-scheme: light; --bg: #f4f6fb; --panel: #ffffff; --panel-2: #f8fafc; --border: #dbe2ee; --text: #182235; --muted: #5e6b81; --accent: #2563eb; --accent-2: #eff6ff; --code-bg: #0f172a; --code-text: #e2e8f0; }
@media (prefers-color-scheme: dark) { :root { color-scheme: dark; --bg: #0b0f15; --panel: #0f151d; --panel-2: #121a24; --border: #223041; --text: #e6edf7; --muted: #8b98aa; --accent: #60a5fa; --accent-2: #10243f; --code-bg: #070b11; --code-text: #dbe7f5; } }
* { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; }
body { background: var(--bg); color: var(--text); font: 14px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; padding: 28px 18px 48px; }
.wrap { max-width: 920px; margin: 0 auto; }
header { display: flex; align-items: center; gap: 12px; margin-bottom: 22px; }
.mark { width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center; background: linear-gradient(145deg, #38bdf8, #2563eb); color: #fff; flex: 0 0 auto; }
.brand { font-size: 20px; font-weight: 700; letter-spacing: -.02em; }
.sub { color: var(--muted); font-size: 13px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 22px; box-shadow: 0 8px 30px rgba(15, 23, 42, .06); }
h1 { margin: 0 0 8px; font-size: 24px; letter-spacing: -.02em; }
p { margin: 0 0 12px; }
.lead { color: var(--muted); max-width: 720px; }
.actions { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin: 18px 0; }
.download { display: inline-flex; align-items: center; gap: 8px; padding: 10px 16px; border-radius: 10px; background: var(--accent); color: #fff; text-decoration: none; font-weight: 650; }
.download:hover { filter: brightness(1.08); }
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin: 16px 0 4px; }
.meta div { background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; min-width: 0; }
.meta span { display: block; color: var(--muted); font-size: 11px; font-weight: 700; letter-spacing: .07em; text-transform: uppercase; }
.meta code { display: block; overflow-wrap: anywhere; font-size: 12px; }
h2 { margin: 24px 0 10px; font-size: 16px; }
.os { border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin: 10px 0; background: var(--panel-2); }
.os h3 { margin: 0 0 8px; font-size: 15px; }
.os p { color: var(--muted); margin-bottom: 8px; }
pre { margin: 8px 0 0; padding: 12px 14px; border-radius: 10px; overflow: auto; background: var(--code-bg); color: var(--code-text); font: 12px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.note { color: var(--muted); font-size: 13px; margin-top: 14px; }
details { margin-top: 18px; border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; background: var(--panel-2); }
summary { cursor: pointer; font-weight: 650; }
.pem { margin-top: 10px; background: var(--panel); color: var(--text); border: 1px solid var(--border); }
a { color: var(--accent); }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="mark" aria-hidden="true">
      <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2.2-5 3.4 10 2.4-6 1.8 3H21"/></svg>
    </div>
    <div>
      <div class="brand">Packetloom</div>
      <div class="sub">Traffic capture &amp; inspection</div>
    </div>
  </header>

  <main class="card">
    <h1>Install the Packetloom CA certificate</h1>
    <p class="lead">Packetloom intercepts HTTPS traffic with its own certificate authority (CA). Install this public CA certificate in your browser or operating system trust store so captured HTTPS pages open without certificate warnings. The certificate is public and does not contain the CA private key.</p>

    <div class="actions">
      <a class="download" href="/cert/download">Download packetloom-ca.pem</a>
      <span class="sub">SHA-256 fingerprint: <code>{{.Fingerprint}}</code></span>
    </div>

    <div class="meta">
      <div><span>Common name</span><code>{{.CommonName}}</code></div>
      <div><span>Valid until</span><code>{{.NotAfter}}</code></div>
    </div>

    <h2>Trust instructions</h2>

    <section class="os">
      <h3>macOS</h3>
      <p>Install the certificate as a trusted root in the System keychain:</p>
      <pre>sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/Downloads/packetloom-ca.pem</pre>
      <p>Or double-click the downloaded file, add it to Keychain Access, open the certificate and set <strong>Trust</strong> to <strong>Always Trust</strong>.</p>
    </section>

    <section class="os">
      <h3>Linux</h3>
      <p>Debian / Ubuntu (system trust store):</p>
      <pre>sudo cp ~/Downloads/packetloom-ca.pem /usr/local/share/ca-certificates/packetloom-ca.crt
sudo update-ca-certificates</pre>
      <p>Fedora / RHEL:</p>
      <pre>sudo trust anchor --store ~/Downloads/packetloom-ca.pem</pre>
      <p>Chrome / Chromium NSS database (if needed):</p>
      <pre>certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "Packetloom CA" -i ~/Downloads/packetloom-ca.pem</pre>
    </section>

    <section class="os">
      <h3>Windows</h3>
      <p>PowerShell (current user, no administrator required):</p>
      <pre>Import-Certificate -FilePath .\packetloom-ca.pem -CertStoreLocation Cert:\CurrentUser\Root</pre>
      <p>Or Command Prompt:</p>
      <pre>certutil -user -addstore Root packetloom-ca.pem</pre>
      <p>You can also double-click the downloaded file, choose <strong>Install Certificate</strong>, select <strong>Current User</strong>, and place it in <strong>Trusted Root Certification Authorities</strong>.</p>
    </section>

    <p class="note">Restart your browser after installing the certificate. To verify the certificate before trusting it, compare its SHA-256 fingerprint with the value shown above.</p>

    <details>
      <summary>Certificate PEM</summary>
      <pre class="pem">{{.PEM}}</pre>
    </details>
  </main>
</div>
</body>
</html>
`))

// handleCert serves the public certificate help page. The CA certificate is
// public material; no credential is required, but Host/Origin guards and
// defensive headers still apply in the shared middleware.
func (s *Server) handleCert(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	if err := rejectUnknown(r.URL.Query(), map[string]bool{}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	pemBytes, ok := s.publicCAPEM(w, r)
	if !ok {
		return
	}
	info, ok := publicCertInfo(pemBytes)
	if !ok {
		if s.logger != nil {
			s.logger.ErrorContext(r.Context(), "api: CA provider returned unparsable certificate",
				"request_id", requestIDFrom(r.Context()))
		}
		writeError(w, r, CodeInternal, "")
		return
	}
	var body bytes.Buffer
	if err := certPageTemplate.Execute(&body, certPageData{
		PEM:         strings.TrimSpace(string(pemBytes)),
		Fingerprint: info.fingerprint,
		CommonName:  info.commonName,
		NotAfter:    info.notAfter,
	}); err != nil {
		if s.logger != nil {
			s.logger.ErrorContext(r.Context(), "api: render certificate page",
				"request_id", requestIDFrom(r.Context()), "err", err)
		}
		writeError(w, r, CodeInternal, "")
		return
	}
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", certPageCSP)
	header.Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body.Bytes())
}

// handleCertDownload serves the public CA certificate as a PEM attachment.
func (s *Server) handleCertDownload(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	if err := rejectUnknown(r.URL.Query(), map[string]bool{}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	pemBytes, ok := s.publicCAPEM(w, r)
	if !ok {
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/x-pem-file")
	header.Set("Content-Disposition", `attachment; filename="packetloom-ca.pem"`)
	header.Set("Content-Length", strconv.Itoa(len(pemBytes)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(pemBytes)
}

// publicCAPEM obtains and validates the public CA certificate PEM, writing the
// standard JSON error response when unavailable or invalid.
func (s *Server) publicCAPEM(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	pemBytes, err := s.service.caPEM(r.Context())
	if err != nil {
		if s.logger != nil {
			s.logger.WarnContext(r.Context(), "api: CA unavailable",
				"request_id", requestIDFrom(r.Context()), "err", err)
		}
		writeError(w, r, CodeUnavailable, "")
		return nil, false
	}
	if !isPublicCertificatePEM(pemBytes) {
		if s.logger != nil {
			s.logger.ErrorContext(r.Context(), "api: CA provider returned non-public PEM",
				"request_id", requestIDFrom(r.Context()))
		}
		writeError(w, r, CodeInternal, "")
		return nil, false
	}
	return pemBytes, true
}

type certInfo struct {
	fingerprint string
	commonName  string
	notAfter    string
}

func publicCertInfo(pemBytes []byte) (certInfo, bool) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return certInfo{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return certInfo{}, false
	}
	sum := sha256.Sum256(cert.Raw)
	fingerprint := hex.EncodeToString(sum[:])
	var pairs []string
	for i := 0; i < len(fingerprint); i += 2 {
		pairs = append(pairs, strings.ToUpper(fingerprint[i:i+2]))
	}
	return certInfo{
		fingerprint: strings.Join(pairs, ":"),
		commonName:  cert.Subject.CommonName,
		notAfter:    cert.NotAfter.UTC().Format("2006-01-02"),
	}, true
}
