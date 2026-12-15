package api

import (
	_ "embed"
	"net/http"
	"strconv"
)

// docsCSP replaces the global CSP only in the /docs/ HTML document. The local
// UI needs to execute its bundle and load its own assets; it includes no
// 'unsafe-eval', inline scripts, external origins, or sandbox. The API,
// binaries, and /openapi.json keep secureHeadersMiddleware's strict CSP.
const docsCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Each allowlisted asset is embedded directly into a []byte: the linker leaves
// the bytes in the binary and the handler references that slice, without
// embed.FS.ReadFile or an extra heap copy. There are no source maps, provenance
// manifest, or directories: a new file is not served just for existing.
//
//go:embed swaggerui/index.html
var docsIndexHTML []byte

//go:embed swaggerui/index.css
var docsIndexCSS []byte

//go:embed swaggerui/swagger-ui.css
var docsSwaggerUICSS []byte

//go:embed swaggerui/swagger-ui-bundle.js
var docsSwaggerUIBundle []byte

//go:embed swaggerui/swagger-initializer.js
var docsSwaggerInitializer []byte

//go:embed swaggerui/pl-testids.js
var docsPLTestIDs []byte

//go:embed swaggerui/LICENSE
var docsLicense []byte

//go:embed swaggerui/NOTICE
var docsNotice []byte

//go:embed swaggerui/swagger-ui-bundle.js.LICENSE.txt
var docsBundleLicense []byte

//go:embed swaggerui/favicon-32x32.png
var docsFavicon []byte

const (
	docsHTMLType = "text/html; charset=utf-8"
	docsCSSType  = "text/css; charset=utf-8"
	docsJSType   = "text/javascript; charset=utf-8"
	docsPNGType  = "image/png"
	docsTextType = "text/plain; charset=utf-8"
)

// docsAssetSpec fixes the public URL, the embedded file, and its type. Only
// these routes are served under /docs/; the rest respond 404 JSON.
type docsAssetSpec struct {
	path        string
	contentType string
	document    bool
	data        []byte
}

var docsAssetSpecs = []docsAssetSpec{
	{path: "/docs/", contentType: docsHTMLType, document: true, data: docsIndexHTML},
	{path: "/docs/index.html", contentType: docsHTMLType, document: true, data: docsIndexHTML},
	{path: "/docs/index.css", contentType: docsCSSType, data: docsIndexCSS},
	{path: "/docs/swagger-ui.css", contentType: docsCSSType, data: docsSwaggerUICSS},
	{path: "/docs/swagger-ui-bundle.js", contentType: docsJSType, data: docsSwaggerUIBundle},
	{path: "/docs/swagger-initializer.js", contentType: docsJSType, data: docsSwaggerInitializer},
	{path: "/docs/pl-testids.js", contentType: docsJSType, data: docsPLTestIDs},
	{path: "/docs/LICENSE", contentType: docsTextType, data: docsLicense},
	{path: "/docs/NOTICE", contentType: docsTextType, data: docsNotice},
	{path: "/docs/swagger-ui-bundle.js.LICENSE.txt", contentType: docsTextType, data: docsBundleLicense},
	{path: "/docs/favicon-32x32.png", contentType: docsPNGType, data: docsFavicon},
}

// docsAsset references the embedded slice and its precomputed length. It is
// shared across requests: no copying or filesystem traversal when serving.
type docsAsset struct {
	contentType string
	length      string
	document    bool
	data        []byte
}

var docsAssets = loadDocsAssets()

func loadDocsAssets() map[string]docsAsset {
	assets := make(map[string]docsAsset, len(docsAssetSpecs))
	for _, spec := range docsAssetSpecs {
		assets[spec.path] = docsAsset{
			contentType: spec.contentType,
			length:      strconv.Itoa(len(spec.data)),
			document:    spec.document,
			data:        spec.data,
		}
	}
	return assets
}

// handleDocsRedirect canonicalizes /docs to /docs/ with 308, without relying
// on ServeMux's implicit redirect (a catch-all "/" responds JSON).
func (s *Server) handleDocsRedirect(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	http.Redirect(w, r, "/docs/", http.StatusPermanentRedirect)
}

// handleDocs serves the UI and its assets from the embedded allowlist. Host,
// Origin, body limit, request id, and defensive headers were already applied in
// the global middleware; here only the HTML document's CSP is replaced.
func (s *Server) handleDocs(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	asset, ok := docsAssets[r.URL.Path]
	if !ok {
		handleNotFound(w, r)
		return
	}
	header := w.Header()
	header.Set("Content-Type", asset.contentType)
	if asset.document {
		header.Set("Content-Security-Policy", docsCSP)
	}
	header.Set("Content-Length", asset.length)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(asset.data); err != nil && s.logger != nil {
		s.logger.WarnContext(r.Context(), "api: docs asset response",
			"request_id", requestIDFrom(r.Context()),
			"path", r.URL.Path,
			"err", err,
		)
	}
}
