package api

import (
	_ "embed"
	"net/http"
	"strconv"
)

// openAPISpec is the canonical document served by GET/HEAD /openapi.json.
// It is embedded in the binary: the handler does not read the filesystem,
// generate the spec, or copy bytes per request. The specification describes
// Packetloom's v1 API and is formally validated outside the runtime.
//
//go:embed openapi.json
var openAPISpec []byte

// openAPISpecLength is computed once at process start.
var openAPISpecLength = strconv.Itoa(len(openAPISpec))

// handleOpenAPISpec serves the OpenAPI 3.1.0 document as raw bytes.
//
// It is public (metadata without secrets) and sits behind the global
// middleware, which applies Host/Origin, limits, request id, and defensive
// headers with Cache-Control: no-store. It does not use writeJSON: serializing
// []byte would produce a JSON string instead of the document.
func (s *Server) handleOpenAPISpec(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Content-Length", openAPISpecLength)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(openAPISpec)
}
