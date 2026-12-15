package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/bodytext"
	cfgpkg "github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

// healthResponse is the minimal liveness response. It contains no build
// versions, paths, DSN, tokens, or dependency status.
type healthResponse struct {
	Status string `json:"status"`
}

// readinessResponse reports whether persistence and admission are operational.
// The passive worker is reported separately and does not condition this
// response.
type readinessResponse struct {
	Ready   bool     `json:"ready"`
	Reasons []string `json:"reasons,omitempty"`
}

// captureQueryParams are the common filters accepted by /v1/captures.
var captureQueryParams = map[string]bool{
	"capture_id": true,
	"host":       true, "method": true, "status": true, "agent_id": true,
	"since": true, "until": true,
	"session": true, "path_prefix": true, "url_contains": true, "host_suffix": true,
	"status_class": true, "content_type": true, "header": true,
	"replay_of": true,
}

func captureFilterParams() map[string]bool {
	params := make(map[string]bool, len(captureQueryParams)+3)
	for key := range captureQueryParams {
		params[key] = true
	}
	params["limit"] = true
	params["cursor"] = true
	params["snapshot_seq"] = true
	return params
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	s.writeJSON(w, r, healthResponse{Status: "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	if s.cfg.Ready == nil {
		writeError(w, r, CodeUnavailable, "")
		return
	}
	ctx := r.Context()
	timeout := s.limits.ReadyTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := s.cfg.Ready.Ready(ctx); err != nil {
		if s.logger != nil {
			s.logger.WarnContext(r.Context(), "api: readiness degraded",
				"request_id", requestIDFrom(r.Context()), "err", err)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(readinessResponse{Ready: false, Reasons: []string{"persistence_or_admission"}})
		return
	}
	s.writeJSON(w, r, readinessResponse{Ready: true})
}

// handleCapturesList pages captures from the credential's project. Lists are
// always returned redacted; they do not accept view=raw.
func (s *Server) handleCapturesList(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	values := r.URL.Query()
	allowed := captureFilterParams()
	allowed["view"] = true
	if err := rejectUnknown(values, allowed); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	compact := false
	if raw, ok := oneValue(values, "view"); ok {
		switch raw {
		case "compact":
			compact = true
		case "full":
		default:
			s.writeRequestError(w, r, invalidParam("view", "must be compact or full"))
			return
		}
		values.Del("view")
	}
	filter, err := parseCaptureFilter(values)
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	page, err := s.service.listCaptures(r.Context(), principal, filter)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	if compact {
		s.writeJSON(w, r, compactPage(page))
		return
	}
	s.writeJSON(w, r, page)
}

// handleCaptureGet returns metadata for a capture. By default it redacts URL
// and headers; ?view=raw returns the originals only with raw permission. Bodies
// remain BodyRef: raw evidence is served through the /body endpoint.
func (s *Server) handleCaptureGet(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	captureID, err := parseID("id", r.PathValue("id"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	values := r.URL.Query()
	if err := rejectUnknown(values, map[string]bool{"view": true}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	rawView, err := parseView(values)
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	capture, err := s.service.getCapture(r.Context(), principal, captureID, rawView)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, capture)
}

// handleCaptureBody serves the preserved binary request/response evidence.
// It requires raw permission and always responds as an octet-stream attachment.
func (s *Server) handleCaptureBody(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	captureID, err := parseID("id", r.PathValue("id"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	values := r.URL.Query()
	if err := rejectUnknown(values, map[string]bool{"side": true, "decode": true}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	decode := false
	if raw, ok := oneValue(values, "decode"); ok {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			s.writeRequestError(w, r, invalidParam("decode", "must be true or false"))
			return
		}
		decode = v
	}
	sideValue, present := oneValue(values, "side")
	if !present {
		s.writeRequestError(w, r, invalidParam("side", "is required"))
		return
	}
	side, err := parseSide(sideValue)
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	if !requirePermission(w, r, principal, cfgpkg.PermissionRaw) {
		return
	}
	body, ref, err := s.service.openBody(r.Context(), principal, captureID, side)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	defer body.Close()
	filename := "capture-" + captureID + "-" + string(side) + ".bin"
	if decode && !identityContentEncoding(ref.ContentEncoding) {
		s.writeDecodedBody(w, r, body, ref, filename)
		return
	}
	s.writeAttachment(w, r, body, ref, filename, nil)
}

// handleWebSocketList pages WS/WSS messages of a connection. Only metadata and
// BodyRef; the payload is fetched through the .../body endpoint with raw
// permission.
func (s *Server) handleWebSocketList(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	captureID, err := parseID("id", r.PathValue("id"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	values := r.URL.Query()
	if err := rejectUnknown(values, map[string]bool{"limit": true, "cursor": true, "after_sequence": true, "snapshot_seq": true}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	filter, err := parseWebSocketFilter(values)
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	page, err := s.service.listWebSocket(r.Context(), principal, captureID, filter)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, page)
}

// handleWebSocketBody serves the raw payload of a WS/WSS message. It requires
// raw permission and responds as an octet-stream attachment.
func (s *Server) handleWebSocketBody(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	captureID, err := parseID("id", r.PathValue("id"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	sequence, err := parseSequence(r.PathValue("sequence"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	if err := rejectUnknown(r.URL.Query(), map[string]bool{}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	if !requirePermission(w, r, principal, cfgpkg.PermissionRaw) {
		return
	}
	body, ref, err := s.service.openWebSocketBody(r.Context(), principal, captureID, sequence)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	defer body.Close()
	filename := "capture-" + captureID + "-ws-" + strconv.FormatInt(sequence, 10) + ".bin"
	extra := map[string]string{"X-Packetloom-Ws-Sequence": strconv.FormatInt(sequence, 10)}
	s.writeAttachment(w, r, body, ref, filename, extra)
}

func allowContextMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPost {
		return true
	}
	methodNotAllowed(w, r, "GET, HEAD, POST")
	return false
}

// handleCaptureContext builds a Context Pack for a capture in the project.
func (s *Server) handleCaptureContext(w http.ResponseWriter, r *http.Request) {
	if !allowContextMethod(w, r) {
		return
	}
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	captureID, err := parseID("id", r.PathValue("id"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	var request model.ContextRequest
	if r.Method == http.MethodPost {
		if !s.decodeBody(w, r, &request) {
			return
		}
		if request.CaptureID != "" && request.CaptureID != captureID {
			s.writeRequestError(w, r, invalidParam("capture_id", "must match path capture id"))
			return
		}
		request.CaptureID = captureID
		request.Filter = model.CaptureQuery{}
	} else {
		values := r.URL.Query()
		if err := rejectUnknown(values, map[string]bool{"budget_bytes": true, "max_captures": true, "snapshot_seq": true}); err != nil {
			s.writeRequestError(w, r, err)
			return
		}
		maxBytes, maxCaptures, err := parseContextBudget(values)
		if err != nil {
			s.writeRequestError(w, r, err)
			return
		}
		snapshotSeq, err := parseSnapshotSeq(values)
		if err != nil {
			s.writeRequestError(w, r, err)
			return
		}
		request = model.ContextRequest{
			CaptureID:   captureID,
			MaxBytes:    maxBytes,
			MaxCaptures: maxCaptures,
			SnapshotSeq: snapshotSeq,
		}
	}
	pack, err := s.service.buildContext(r.Context(), principal, request)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, pack)
}

// handleContext builds an aggregated Context Pack over the filtered snapshot.
func (s *Server) handleContext(w http.ResponseWriter, r *http.Request) {
	if !allowContextMethod(w, r) {
		return
	}
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	var request model.ContextRequest
	if r.Method == http.MethodPost {
		if !s.decodeBody(w, r, &request) {
			return
		}
	} else {
		values := r.URL.Query()
		allowed := captureFilterParams()
		delete(allowed, "limit")
		delete(allowed, "cursor")
		allowed["budget_bytes"] = true
		allowed["max_captures"] = true
		if err := rejectUnknown(values, allowed); err != nil {
			s.writeRequestError(w, r, err)
			return
		}
		query, err := parseCaptureQuery(values)
		if err != nil {
			s.writeRequestError(w, r, err)
			return
		}
		maxBytes, maxCaptures, err := parseContextBudget(values)
		if err != nil {
			s.writeRequestError(w, r, err)
			return
		}
		snapshotSeq, err := parseSnapshotSeq(values)
		if err != nil {
			s.writeRequestError(w, r, err)
			return
		}
		request = model.ContextRequest{
			Filter:      query,
			MaxBytes:    maxBytes,
			MaxCaptures: maxCaptures,
			SnapshotSeq: snapshotSeq,
		}
	}
	pack, err := s.service.buildContext(r.Context(), principal, request)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, pack)
}

// handleCA serves the CA's public certificate. It requires authentication but
// not read permission: a capturing client needs the CA to trust the proxy. It
// never returns the private key.
func (s *Server) handleCA(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	if _, ok := principalFromContext(r.Context()); !ok {
		writeError(w, r, CodeUnauthorized, "")
		return
	}
	if err := rejectUnknown(r.URL.Query(), map[string]bool{}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	pemBytes, err := s.service.caPEM(r.Context())
	if err != nil {
		if s.logger != nil {
			s.logger.WarnContext(r.Context(), "api: CA unavailable",
				"request_id", requestIDFrom(r.Context()), "err", err)
		}
		writeError(w, r, CodeUnavailable, "")
		return
	}
	if !isPublicCertificatePEM(pemBytes) {
		if s.logger != nil {
			s.logger.ErrorContext(r.Context(), "api: CA provider returned non-public PEM",
				"request_id", requestIDFrom(r.Context()))
		}
		writeError(w, r, CodeInternal, "")
		return
	}
	header := w.Header()
	header.Set("Content-Type", "application/x-pem-file")
	header.Set("Content-Disposition", `inline; filename="packetloom-ca.pem"`)
	header.Set("Content-Length", strconv.Itoa(len(pemBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pemBytes)
}

// writeJSON writes a 200 JSON response without internal data. The body is
// serialized bounded: if it exceeds the configured limit it responds
// payload_too_large instead of delivering truncated JSON.
func (s *Server) writeJSON(w http.ResponseWriter, r *http.Request, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		if s.logger != nil {
			s.logger.ErrorContext(r.Context(), "api: encode response",
				"request_id", requestIDFrom(r.Context()), "err", err)
		}
		writeError(w, r, CodeInternal, "")
		return
	}
	if limit := s.limits.MaxRESTResponseBytes; limit > 0 && int64(len(data)) > limit {
		writeError(w, r, CodePayloadTooLarge, "")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if w.Header().Get("Content-Length") == "" {
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(data); err != nil && s.logger != nil {
		s.logger.WarnContext(r.Context(), "api: write response",
			"request_id", requestIDFrom(r.Context()), "err", err)
	}
}

// writeRequestError responds 400. An invalidParamError exposes parameter and
// reason (fixed text); any other error is only logged.
func (s *Server) writeRequestError(w http.ResponseWriter, r *http.Request, err error) {
	if s.logger != nil {
		s.logger.DebugContext(r.Context(), "api: invalid request",
			"request_id", requestIDFrom(r.Context()), "err", err)
	}
	// The parameter and reason help the agent fix the request; they contain no
	// internal data (they are fixed parser text).
	var pe *invalidParamError
	if errors.As(err, &pe) {
		writeError(w, r, CodeInvalidArgument, pe.Error())
		return
	}
	writeError(w, r, CodeInvalidArgument, "")
}

// writeAttachment streams evidence bytes as an octet-stream attachment, with
// bounded, sanitized metadata in headers.
func (s *Server) writeAttachment(w http.ResponseWriter, r *http.Request, body io.Reader, ref model.BodyRef, filename string, extra map[string]string) {
	header := w.Header()
	header.Set("Content-Type", "application/octet-stream")
	header.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if ref.StoredBytes >= 0 {
		header.Set("Content-Length", strconv.FormatInt(ref.StoredBytes, 10))
	}
	header.Set("X-Packetloom-Stored-Bytes", strconv.FormatInt(ref.StoredBytes, 10))
	header.Set("X-Packetloom-Observed-Bytes", strconv.FormatInt(ref.ObservedBytes, 10))
	header.Set("X-Packetloom-Truncated", strconv.FormatBool(ref.Truncated))
	if isHexDigest(ref.StoredSHA256) {
		header.Set("X-Packetloom-Stored-Sha256", ref.StoredSHA256)
	}
	if isSafeToken(ref.Reason) && len(ref.Reason) <= 64 {
		header.Set("X-Packetloom-Truncation-Reason", ref.Reason)
	}
	if mediaType, ok := safeMediaType(ref.ContentType); ok {
		header.Set("X-Packetloom-Source-Content-Type", mediaType)
	}
	if isHTTPToken(ref.ContentEncoding) && len(ref.ContentEncoding) <= 64 {
		header.Set("X-Packetloom-Source-Content-Encoding", ref.ContentEncoding)
	}
	for key, value := range extra {
		if _, ok := header[key]; ok {
			continue
		}
		header.Set(key, value)
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, body); err != nil && s.logger != nil {
		s.logger.WarnContext(r.Context(), "api: body stream ended early",
			"request_id", requestIDFrom(r.Context()), "err", err)
	}
}

// maxDecodedBodyBytes bounds the decompressed body served by decode=true.
const maxDecodedBodyBytes = int64(8 << 20)

func identityContentEncoding(enc string) bool {
	enc = strings.ToLower(strings.TrimSpace(enc))
	return enc == "" || enc == "identity"
}

// writeDecodedBody serves the body decompressed according to its
// Content-Encoding (to read it in the panel or by an agent). If the encoding is
// unsupported or the stream is invalid, it responds with the raw bytes and
// X-Packetloom-Decoded: false.
const maxEncodedDecodeBytes = int64(16 << 20)

func (s *Server) writeDecodedBody(w http.ResponseWriter, r *http.Request, body io.Reader, ref model.BodyRef, filename string) {
	raw, err := io.ReadAll(io.LimitReader(body, maxEncodedDecodeBytes+1))
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	if int64(len(raw)) > maxEncodedDecodeBytes {
		writeError(w, r, CodePayloadTooLarge, "")
		return
	}
	decoded, ok := bodytext.Decode(bytes.NewReader(raw), ref.ContentEncoding, maxDecodedBodyBytes+1)
	if !ok {
		s.writeAttachment(w, r, bytes.NewReader(raw), ref, filename, map[string]string{"X-Packetloom-Decoded": "false"})
		return
	}
	truncated := int64(len(decoded)) > maxDecodedBodyBytes
	if truncated {
		decoded = decoded[:maxDecodedBodyBytes]
	}
	out := ref
	out.StoredBytes = int64(len(decoded))
	out.StoredSHA256 = ""
	out.ContentEncoding = ""
	s.writeAttachment(w, r, bytes.NewReader(decoded), out, filename, map[string]string{
		"X-Packetloom-Decoded":                 "true",
		"X-Packetloom-Decoded-Truncated":       strconv.FormatBool(truncated),
		"X-Packetloom-Source-Content-Encoding": ref.ContentEncoding,
	})
}

// allowMethod implements GET/HEAD and responds 405 JSON with Allow.
func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method || method == http.MethodGet && r.Method == http.MethodHead {
		return true
	}
	allow := method
	if method == http.MethodGet {
		allow = "GET, HEAD"
	}
	methodNotAllowed(w, r, allow)
	return false
}

// isPublicCertificatePEM accepts only PEM with certificates and rejects any
// private key material.
func isPublicCertificatePEM(pemBytes []byte) bool {
	text := string(pemBytes)
	if !strings.Contains(text, "-----BEGIN CERTIFICATE-----") {
		return false
	}
	return !strings.Contains(text, "PRIVATE KEY")
}

func isHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for index := range len(value) {
		c := value[index]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

// safeMediaType accepts type/subtype with simple, bounded parameters so it
// does not build headers from upstream-controlled values.
func safeMediaType(value string) (string, bool) {
	if value == "" || len(value) > 256 {
		return "", false
	}
	for index := range len(value) {
		c := value[index]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$&^_.+-/=; ", rune(c)):
		default:
			return "", false
		}
	}
	return value, true
}
