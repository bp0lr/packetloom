package api

import (
	_ "embed"
	"net/http"
	"strconv"
)

// Web panel (/ui/): live statistics and capture navigation by session.
// It is static HTML/CSS/JS with no dependencies or build step; it consumes the
// REST API with the token the user pastes (stored in the browser's
// localStorage). Assets are served publicly: they contain no data, everything
// goes through the authenticated API.

//go:embed ui/index.html
var uiIndexHTML []byte

//go:embed ui/app.css
var uiAppCSS []byte

//go:embed ui/app.js
var uiAppJS []byte

// uiCSP: only own scripts and styles, same-origin fetch; blob: for body
// downloads.
const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var uiAssets = map[string]docsAsset{
	"/ui/":        {contentType: docsHTMLType, document: true, data: uiIndexHTML, length: strconv.Itoa(len(uiIndexHTML))},
	"/ui/app.css": {contentType: docsCSSType, data: uiAppCSS, length: strconv.Itoa(len(uiAppCSS))},
	"/ui/app.js":  {contentType: docsJSType, data: uiAppJS, length: strconv.Itoa(len(uiAppJS))},
}

func (s *Server) handleUIRedirect(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	http.Redirect(w, r, "/ui/", http.StatusPermanentRedirect)
}

// handleUISession is intentionally always absent: panel_auto_login was removed,
// and the panel uses /v1/capabilities to decide whether login is required.
func (s *Server) handleUISession(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	handleNotFound(w, r)
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	asset, ok := uiAssets[r.URL.Path]
	if !ok {
		handleNotFound(w, r)
		return
	}
	header := w.Header()
	header.Set("Content-Type", asset.contentType)
	header.Set("Cache-Control", "no-cache")
	if asset.document {
		header.Set("Content-Security-Policy", uiCSP)
	}
	header.Set("Content-Length", asset.length)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(asset.data)
}
