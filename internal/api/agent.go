package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
	pctx "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
)

// Agent surface: status, metrics, search, site map, dynamic tokens, and active
// capability (replay/probe). Dependencies are optional: when absent, the
// routes respond 503.

// AgentBackend provides the aggregated and search views.
type AgentBackend interface {
	Search(ctx context.Context, projectID string, q model.SearchQuery) ([]model.SearchHit, int64, error)
	SearchSnippet(ctx context.Context, c model.Capture, needle string) (field, snippet string)
	IndexLag(ctx context.Context) int64
	Hosts(ctx context.Context, projectID string, f model.HostFilter) ([]model.HostSummary, error)
	Sessions(ctx context.Context, projectID string) ([]model.SessionSummary, error)
	Status(ctx context.Context) (model.ServiceStatus, error)
	Metrics(ctx context.Context) (string, error)
}

// TokenAdmin issues and revokes dynamic tokens.
type TokenAdmin interface {
	Issue(ctx context.Context, admin cfgpkg.Principal, req model.TokenRequest) (model.IssuedToken, error)
	List(ctx context.Context, admin cfgpkg.Principal) ([]model.TokenInfo, error)
	Revoke(ctx context.Context, admin cfgpkg.Principal, id string) error
}

// ActiveEngine runs replay and probes.
type ActiveEngine interface {
	Replay(ctx context.Context, p cfgpkg.Principal, captureID string, req model.ReplayRequest) (model.ReplayResult, error)
	Probe(ctx context.Context, p cfgpkg.Principal, captureID string, req model.ProbeRequest) (model.ProbeResult, error)
}

// ErrRateLimited is returned by an ActiveEngine when the agent exceeds its
// quota. It is model.ErrRateLimited: engines wrap it and the API detects it
// with errors.Is (429), without comparing text.
var ErrRateLimited = model.ErrRateLimited

const (
	// MCPReplayBodyBytes is the default response body size for a replay via
	// MCP: small so it does not burn agent context.
	MCPReplayBodyBytes = int64(8 << 10)
	// RESTReplayBodyBytes is the REST default.
	RESTReplayBodyBytes = int64(64 << 10)
)

func (s *Server) requireAgent(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Agent == nil {
		writeError(w, r, CodeUnavailable, "")
		return false
	}
	return true
}

func (s *Server) principalWith(w http.ResponseWriter, r *http.Request, perm cfgpkg.PermissionSet) (cfgpkg.Principal, bool) {
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, CodeUnauthorized, "")
		return principal, false
	}
	if !requirePermission(w, r, principal, perm) {
		return principal, false
	}
	return principal, true
}

// handleStatus: GET /v1/status (read).
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) || !s.requireAgent(w, r) {
		return
	}
	if _, ok := s.principalWith(w, r, cfgpkg.PermissionRead); !ok {
		return
	}
	st, err := s.cfg.Agent.Status(r.Context())
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, st)
}

// handleMetrics: GET /metrics (read), Prometheus exposition format.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) || !s.requireAgent(w, r) {
		return
	}
	if _, ok := s.principalWith(w, r, cfgpkg.PermissionRead); !ok {
		return
	}
	text, err := s.cfg.Agent.Metrics(r.Context())
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, text)
}

// handleSearch: GET /v1/search?q=...
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) || !s.requireAgent(w, r) {
		return
	}
	principal, ok := s.principalWith(w, r, cfgpkg.PermissionRead)
	if !ok {
		return
	}
	values := r.URL.Query()
	if err := rejectUnknown(values, map[string]bool{
		"q": true, "raw": true, "field": true, "session": true, "host": true, "limit": true, "cursor": true,
	}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	q := model.SearchQuery{}
	q.Q, _ = oneValue(values, "q")
	if raw, ok := oneValue(values, "raw"); ok {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			s.writeRequestError(w, r, invalidParam("raw", "must be true or false"))
			return
		}
		q.Raw = b
	}
	if raw, ok := oneValue(values, "field"); ok {
		for _, f := range strings.Split(raw, ",") {
			if f = strings.TrimSpace(f); f != "" {
				q.Fields = append(q.Fields, f)
			}
		}
	}
	if raw, ok := oneValue(values, "session"); ok {
		if q.Session = cfgpkg.NormalizeSession(raw); q.Session == "" {
			s.writeRequestError(w, r, invalidParam("session", "must match [a-z0-9._-]{1,64}"))
			return
		}
	}
	q.Host, _ = oneValue(values, "host")
	if raw, ok := oneValue(values, "limit"); ok {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			s.writeRequestError(w, r, invalidParam("limit", "must be 1-100"))
			return
		}
		q.Limit = n
	}
	if raw, ok := oneValue(values, "cursor"); ok {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			s.writeRequestError(w, r, invalidParam("cursor", "invalid"))
			return
		}
		q.Before = n
	}
	res, err := s.search(r.Context(), principal, q)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, res)
}

func (s *Server) search(ctx context.Context, principal cfgpkg.Principal, q model.SearchQuery) (model.SearchResult, error) {
	if err := requireRead(principal); err != nil {
		return model.SearchResult{}, err
	}
	if !principal.Permits(cfgpkg.PermissionRaw) {
		return model.SearchResult{}, model.ErrPermissionDenied
	}
	raw := true
	// FTS5 syntax supports prefixes (abc*): without raw it would be an oracle
	// for reconstructing, character by character, values the view redacts
	// (Authorization, cookies, sensitive query parameters).
	if q.Raw && !raw {
		return model.SearchResult{}, invalidParam("raw", "FTS5 query syntax requires the raw permission")
	}
	hits, next, err := s.cfg.Agent.Search(ctx, principal.ProjectID, q)
	if err != nil {
		return model.SearchResult{}, err
	}
	out := model.SearchResult{Items: make([]model.SearchResultItem, 0, len(hits)), IndexLag: s.cfg.Agent.IndexLag(ctx)}
	for _, h := range hits {
		c := h.Capture
		item := model.SearchResultItem{
			CaptureID: c.ID, StartedAt: c.StartedAt, Method: c.Request.Method, URL: c.Request.URL, Session: c.Session,
		}
		if c.Response != nil {
			item.Status = c.Response.Status
		}
		if raw {
			item.Field, item.Snippet = s.cfg.Agent.SearchSnippet(ctx, c, q.Q)
		} else {
			// URL and headers are trimmed on the view already redacted by the
			// canonical policy; bodies also go through redactSnippet.
			item.Field, item.Snippet = s.cfg.Agent.SearchSnippet(ctx, pctx.RedactCapture(c), q.Q)
			item.URL = pctx.RedactURL(item.URL)
			item.Snippet = redactSnippet(item.Snippet)
		}
		out.Items = append(out.Items, item)
	}
	if next > 0 {
		out.NextCursor = strconv.FormatInt(next, 10)
	}
	return out, nil
}

// redactSnippet masks credential-shaped values in free text (non-raw view).
// It is conservative: bearer/basic tokens, URLs with a sensitive query, and
// key=value pairs with a sensitive key.
func redactSnippet(text string) string {
	if pctx.RedactionDisabled() {
		return text
	}
	fields := strings.Fields(text)
	maskNext := false
	for i, f := range fields {
		lower := strings.ToLower(strings.Trim(f, `"',{}:`))
		scheme := lower == "bearer" || lower == "basic" || lower == "digest" || lower == "token"
		if maskNext {
			fields[i] = pctx.RedactionMarker
			// "Authorization: Bearer <token>": the scheme does not consume the
			// mask; the credential that follows is also hidden.
			maskNext = scheme
			continue
		}
		if lower == "bearer" || lower == "basic" {
			maskNext = true
			continue
		}
		if red, changed := pctx.RedactValueString(f); changed {
			fields[i] = red
			continue
		}
		for _, sep := range []string{"=", ":"} {
			if k, _, ok := strings.Cut(strings.Trim(f, `"',{`), sep); ok && pctx.IsSensitiveName(strings.Trim(k, `"'`)) {
				fields[i] = strings.Trim(k, `"'`) + sep + pctx.RedactionMarker
				break
			}
		}
		if strings.HasSuffix(f, ":") && pctx.IsSensitiveName(strings.Trim(f, `"':`)) {
			maskNext = true
		}
	}
	return strings.Join(fields, " ")
}

// handleSessions: GET /v1/sessions (sessions with counts, newest first).
func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) || !s.requireAgent(w, r) {
		return
	}
	principal, ok := s.principalWith(w, r, cfgpkg.PermissionRead)
	if !ok {
		return
	}
	if err := rejectUnknown(r.URL.Query(), map[string]bool{}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	sessions, err := s.cfg.Agent.Sessions(r.Context(), principal.ProjectID)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, map[string]any{"items": sessions})
}

// handleHosts: GET /v1/hosts (site map).
func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) || !s.requireAgent(w, r) {
		return
	}
	principal, ok := s.principalWith(w, r, cfgpkg.PermissionRead)
	if !ok {
		return
	}
	values := r.URL.Query()
	if err := rejectUnknown(values, map[string]bool{"session": true, "host_suffix": true}); err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	f := model.HostFilter{}
	if raw, ok := oneValue(values, "session"); ok {
		if f.Session = cfgpkg.NormalizeSession(raw); f.Session == "" {
			s.writeRequestError(w, r, invalidParam("session", "must match [a-z0-9._-]{1,64}"))
			return
		}
	}
	f.HostSuffix, _ = oneValue(values, "host_suffix")
	hosts, err := s.cfg.Agent.Hosts(r.Context(), principal.ProjectID, f)
	if err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, map[string]any{"items": hosts})
}

// handleTokens: GET (list) / POST (issue) /v1/admin/tokens.
func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Tokens == nil {
		writeError(w, r, CodeUnavailable, "")
		return
	}
	principal, ok := s.principalWith(w, r, cfgpkg.PermissionAdmin)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, err := s.cfg.Tokens.List(r.Context(), principal)
		if err != nil {
			writeModelError(w, r, s.logger, err)
			return
		}
		s.writeJSON(w, r, map[string]any{"items": list})
	case http.MethodPost:
		var req model.TokenRequest
		if !s.decodeBody(w, r, &req) {
			return
		}
		issued, err := s.cfg.Tokens.Issue(r.Context(), principal, req)
		if err != nil {
			writeModelError(w, r, s.logger, err)
			return
		}
		s.writeJSON(w, r, issued)
	default:
		methodNotAllowed(w, r, "GET, POST")
	}
}

// handleTokenRevoke: DELETE /v1/admin/tokens/{id}.
func (s *Server) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Tokens == nil {
		writeError(w, r, CodeUnavailable, "")
		return
	}
	if !allowMethod(w, r, http.MethodDelete) {
		return
	}
	principal, ok := s.principalWith(w, r, cfgpkg.PermissionAdmin)
	if !ok {
		return
	}
	if err := s.cfg.Tokens.Revoke(r.Context(), principal, r.PathValue("id")); err != nil {
		writeModelError(w, r, s.logger, err)
		return
	}
	s.writeJSON(w, r, map[string]any{"revoked": true})
}

// handleReplay: POST /v1/captures/{id}/replay (active+read).
func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Active == nil {
		writeError(w, r, CodeUnavailable, "")
		return
	}
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	principal, ok := s.principalWith(w, r, cfgpkg.PermissionRead|cfgpkg.PermissionActive)
	if !ok {
		return
	}
	captureID, err := parseID("id", r.PathValue("id"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	var req model.ReplayRequest
	if !s.decodeBody(w, r, &req) {
		return
	}
	if req.MaxBodyBytes <= 0 {
		req.MaxBodyBytes = RESTReplayBodyBytes
	}
	res, err := s.cfg.Active.Replay(r.Context(), principal, captureID, req)
	if err != nil {
		s.writeActiveError(w, r, err)
		return
	}
	s.writeJSON(w, r, res)
}

// handleProbe: POST /v1/captures/{id}/probe (active+read).
func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Active == nil {
		writeError(w, r, CodeUnavailable, "")
		return
	}
	if !allowMethod(w, r, http.MethodPost) {
		return
	}
	principal, ok := s.principalWith(w, r, cfgpkg.PermissionRead|cfgpkg.PermissionActive)
	if !ok {
		return
	}
	captureID, err := parseID("id", r.PathValue("id"))
	if err != nil {
		s.writeRequestError(w, r, err)
		return
	}
	var req model.ProbeRequest
	if !s.decodeBody(w, r, &req) {
		return
	}
	res, err := s.cfg.Active.Probe(r.Context(), principal, captureID, req)
	if err != nil {
		s.writeActiveError(w, r, err)
		return
	}
	s.writeJSON(w, r, res)
}

func (s *Server) writeActiveError(w http.ResponseWriter, r *http.Request, err error) {
	// Invalid replay/probe arguments explain the reason (truncated body,
	// unknown template, invalid JSON...): the agent needs it to fix the
	// request. The rate limit (model.ErrRateLimited) is mapped by
	// writeModelError to 429 + Retry-After.
	if errors.Is(err, model.ErrInvalidArgument) {
		var pe *invalidParamError
		if errors.As(err, &pe) {
			writeError(w, r, CodeInvalidArgument, pe.Error())
			return
		}
		writeError(w, r, CodeInvalidArgument, err.Error())
		return
	}
	writeModelError(w, r, s.logger, err)
}

// decodeBody decodes a single JSON object with known fields. An empty body
// equals {}; extra data after the object is rejected, and a body exceeding
// the bodyLimitMiddleware limit responds 413.
func (s *Server) decodeBody(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(into)
	if err == nil {
		// A second value (or garbage) after the object is not ignored.
		var extra json.RawMessage
		if extraErr := dec.Decode(&extra); !errors.Is(extraErr, io.EOF) {
			err = errors.New("unexpected data after JSON object")
			if extraErr != nil && isMaxBytesError(extraErr) {
				err = extraErr
			}
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		if isMaxBytesError(err) {
			writeError(w, r, CodePayloadTooLarge, "")
			return false
		}
		s.writeRequestError(w, r, invalidParam("body", "invalid JSON: "+err.Error()))
		return false
	}
	return true
}

func isMaxBytesError(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// compactPage converts a capture page into the one-line view.
func compactPage(page model.CapturePage) map[string]any {
	items := make([]model.CompactCapture, 0, len(page.Items))
	for _, c := range page.Items {
		items = append(items, compactCapture(c))
	}
	return map[string]any{
		"items": items, "snapshot_seq": page.SnapshotSeq,
		"next_cursor": page.NextCursor, "completeness": page.Completeness,
	}
}

func compactCapture(c model.Capture) model.CompactCapture {
	out := model.CompactCapture{
		ID: c.ID, Sequence: c.Sequence, StartedAt: c.StartedAt, State: string(c.State),
		Method: c.Request.Method, URL: c.Request.URL, Session: c.Session, ReplayOf: c.ReplayOf,
	}
	if c.Response != nil {
		out.Status = c.Response.Status
		if c.Response.Body != nil {
			out.RespBytes = c.Response.Body.ObservedBytes
			out.MIME = c.Response.Body.ContentType
		}
		if out.MIME == "" {
			for _, h := range c.Response.Headers {
				if strings.EqualFold(h.Name, "Content-Type") {
					out.MIME = h.Value
				}
			}
		}
		if i := strings.IndexByte(out.MIME, ';'); i >= 0 {
			out.MIME = strings.TrimSpace(out.MIME[:i])
		}
	}
	return out
}
