package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	cfgpkg "github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

type fakeAgent struct {
	searchCalls  int
	lastQuery    model.SearchQuery
	snippetInput model.Capture
	hits         []model.SearchHit
}

func (f *fakeAgent) Search(_ context.Context, _ string, q model.SearchQuery) ([]model.SearchHit, int64, error) {
	f.searchCalls++
	f.lastQuery = q
	return f.hits, 0, nil
}

func (f *fakeAgent) SearchSnippet(_ context.Context, c model.Capture, _ string) (string, string) {
	f.snippetInput = c
	for _, h := range c.Request.Headers {
		if h.Name == "Authorization" {
			return "req_headers", "Authorization: " + h.Value
		}
	}
	return "", ""
}

func (f *fakeAgent) IndexLag(context.Context) int64 { return 0 }
func (f *fakeAgent) Sessions(context.Context, string) ([]model.SessionSummary, error) {
	return []model.SessionSummary{}, nil
}

func (f *fakeAgent) Hosts(context.Context, string, model.HostFilter) ([]model.HostSummary, error) {
	return nil, nil
}
func (f *fakeAgent) Status(context.Context) (model.ServiceStatus, error) {
	return model.ServiceStatus{}, nil
}
func (f *fakeAgent) Metrics(context.Context) (string, error) { return "", nil }

func newAgentTestServer(agent AgentBackend) *Server {
	return &Server{
		cfg: Config{
			Agent: agent,
			Features: cfgpkg.FeatureCore | cfgpkg.FeatureSearch | cfgpkg.FeatureRedaction |
				cfgpkg.FeatureLimits | cfgpkg.FeatureContext | cfgpkg.FeatureActive |
				cfgpkg.FeatureNetworkGuard,
		},
		logger:  slog.New(slog.DiscardHandler),
		limits:  DefaultLimits(),
		service: &service{},
	}
}

var (
	readOnly = cfgpkg.Principal{ProjectID: "p", AgentID: "a", Permissions: cfgpkg.PermissionRead}
	readRaw  = cfgpkg.Principal{ProjectID: "p", AgentID: "a", Permissions: cfgpkg.PermissionRead | cfgpkg.PermissionRaw}
)

func requestAs(p cfgpkg.Principal, method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	return r.WithContext(withPrincipal(r.Context(), p))
}

// Regression: FTS5 syntax (prefixes) without raw is an oracle for redacted
// values; it is rejected before querying the index.
func TestSearchRawSyntaxRequiresRaw(t *testing.T) {
	agent := &fakeAgent{}
	s := newAgentTestServer(agent)
	_, err := s.search(context.Background(), readOnly, model.SearchQuery{Q: "eyJ*"})
	if !errors.Is(err, model.ErrPermissionDenied) || agent.searchCalls != 0 {
		t.Fatalf("err = %v calls = %d, want permission denial before Search", err, agent.searchCalls)
	}
	if _, err := s.search(context.Background(), readRaw, model.SearchQuery{Q: "eyJ*", Raw: true}); err != nil {
		t.Fatalf("raw principal: %v", err)
	}
}

// Regression: FTS search over the raw index requires raw permission.
func TestSearchRequiresRawAndSnippetUsesRawIndex(t *testing.T) {
	agent := &fakeAgent{hits: []model.SearchHit{{Capture: model.Capture{
		ID: "cap_1",
		Request: model.Request{
			URL:     "https://h.test/x?access_token=topsecret",
			Message: model.Message{Headers: []model.Header{{Name: "Authorization", Value: "Bearer topsecret"}}},
		},
	}}}}
	s := newAgentTestServer(agent)
	if _, err := s.search(context.Background(), readOnly, model.SearchQuery{Q: "topsecret"}); !errors.Is(err, model.ErrPermissionDenied) {
		t.Fatalf("read-only search err = %v, want permission denied", err)
	}
	res, err := s.search(context.Background(), readRaw, model.SearchQuery{Q: "topsecret"})
	if err != nil || !strings.Contains(res.Items[0].Snippet, "topsecret") {
		t.Fatalf("raw view must keep the original: %+v %v", res, err)
	}
}

func TestHandleSearchValidatesSession(t *testing.T) {
	s := newAgentTestServer(&fakeAgent{})
	rec := httptest.NewRecorder()
	s.handleSearch(rec, requestAs(readOnly, http.MethodGet, "/v1/search?q=x&session=Bad%20Session", ""))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	agent := &fakeAgent{}
	s = newAgentTestServer(agent)
	rec = httptest.NewRecorder()
	s.handleSearch(rec, requestAs(readRaw, http.MethodGet, "/v1/search?q=x&session=Run-1", ""))
	if rec.Code != http.StatusOK || agent.lastQuery.Session != "run-1" {
		t.Fatalf("status = %d session = %q, want normalized run-1", rec.Code, agent.lastQuery.Session)
	}
}

// Regression: "Authorization: Bearer <token>" only hid the scheme.
func TestRedactSnippet(t *testing.T) {
	cases := map[string]string{
		"Authorization: Bearer abc.def":     "abc.def",
		`{"password": "hunter2", "x": 1}`:   "hunter2",
		"token=s3cr3t&page=2":               "s3cr3t",
		"see bearer eyJhbGciOi rest":        "eyJhbGciOi",
		"curl -H 'Authorization: Basic dX'": "dX",
	}
	for in, secret := range cases {
		if out := redactSnippet(in); strings.Contains(out, secret) {
			t.Fatalf("redactSnippet(%q) = %q leaks %q", in, out, secret)
		}
	}
	if out := redactSnippet("plain words stay"); out != "plain words stay" {
		t.Fatalf("plain text changed: %q", out)
	}
}

// Regression: url_contains and header=name:value on redacted headers are
// substring oracles for credentials without raw.
func TestRequireFilterAccess(t *testing.T) {
	cases := []struct {
		q       model.CaptureQuery
		blocked bool
	}{
		{model.CaptureQuery{URLContains: "token=a"}, true},
		{model.CaptureQuery{Header: "Authorization:Bearer a"}, true},
		{model.CaptureQuery{Header: "cookie:sid=1"}, true},
		{model.CaptureQuery{Header: "Location:https://x"}, true},
		{model.CaptureQuery{Header: "Authorization"}, false},
		{model.CaptureQuery{Header: "Content-Type:json"}, true},
		{model.CaptureQuery{ContentType: "application/json"}, false},
		{model.CaptureQuery{ContentType: "Bearer secret"}, true},
		{model.CaptureQuery{PathPrefix: "/api"}, false},
	}
	for _, tc := range cases {
		err := requireFilterAccess(readOnly, tc.q)
		if got := err != nil; got != tc.blocked {
			t.Fatalf("%+v: err = %v, blocked want %v", tc.q, err, tc.blocked)
		}
		if err != nil && !errors.Is(err, model.ErrInvalidArgument) {
			t.Fatalf("%+v: err = %v, want invalid argument", tc.q, err)
		}
		if err := requireFilterAccess(readRaw, tc.q); err != nil {
			t.Fatalf("raw principal must be allowed: %v", err)
		}
	}
	// The service applies the check before touching the store (reader nil).
	svc := &service{}
	if _, err := svc.listCaptures(context.Background(), readOnly, model.CaptureFilter{CaptureQuery: model.CaptureQuery{URLContains: "x"}}); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("listCaptures: %v", err)
	}
	if _, err := svc.buildContext(context.Background(), readOnly, model.ContextRequest{Filter: model.CaptureQuery{URLContains: "x"}}); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("buildContext: %v", err)
	}
}

func TestDecodeBody(t *testing.T) {
	s := newAgentTestServer(nil)
	type target struct {
		A int `json:"a"`
	}
	cases := []struct {
		body string
		want int
	}{
		{"", http.StatusOK},
		{`{"a":1}`, http.StatusOK},
		{`{"a":1}` + "\n", http.StatusOK},
		{`{"b":1}`, http.StatusBadRequest},
		{`{"a":1}{"a":2}`, http.StatusBadRequest}, // regression: extra data
		{`{"a":1} garbage`, http.StatusBadRequest},
		{`{"a":`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		var v target
		ok := s.decodeBody(rec, requestAs(readOnly, http.MethodPost, "/", tc.body), &v)
		if code := map[bool]int{true: http.StatusOK, false: rec.Code}[ok]; code != tc.want {
			t.Fatalf("body %q: code = %d, want %d", tc.body, code, tc.want)
		}
	}
	// Regression: a body exceeding the limit responds 413, not 400.
	rec := httptest.NewRecorder()
	r := requestAs(readOnly, http.MethodPost, "/", `{"a":`+strings.Repeat("1", 100)+`}`)
	r.Body = http.MaxBytesReader(rec, r.Body, 10)
	var v target
	if s.decodeBody(rec, r, &v) || rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: code = %d, want 413", rec.Code)
	}
}

type rateLimitedEngine struct{}

func (rateLimitedEngine) Replay(context.Context, cfgpkg.Principal, string, model.ReplayRequest) (model.ReplayResult, error) {
	return model.ReplayResult{}, fmt.Errorf("%w: quota", model.ErrRateLimited)
}
func (rateLimitedEngine) Probe(context.Context, cfgpkg.Principal, string, model.ProbeRequest) (model.ProbeResult, error) {
	return model.ProbeResult{}, fmt.Errorf("%w: template must be x", model.ErrInvalidArgument)
}

// Regression: the 429 is decided by errors.Is, not by the error text.
func TestActiveErrorsMapping(t *testing.T) {
	s := newAgentTestServer(nil)
	s.cfg.Active = rateLimitedEngine{}
	active := cfgpkg.Principal{ProjectID: "p", Permissions: cfgpkg.PermissionRead | cfgpkg.PermissionActive}

	rec := httptest.NewRecorder()
	r := requestAs(active, http.MethodPost, "/v1/captures/cap_1/replay", `{}`)
	r.SetPathValue("id", "cap_1")
	s.handleReplay(rec, r)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("replay: status = %d Retry-After = %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if body := decodeDocsError(t, rec); body.Error.Code != CodeRateLimited {
		t.Fatalf("code = %q", body.Error.Code)
	}

	rec = httptest.NewRecorder()
	r = requestAs(active, http.MethodPost, "/v1/captures/cap_1/probe", `{"template":"x"}`)
	r.SetPathValue("id", "cap_1")
	s.handleProbe(rec, r)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "template must be x") {
		t.Fatalf("probe: status = %d body = %s", rec.Code, rec.Body.String())
	}

	// Any error mentioning "rate limit" is not a 429.
	if codeForError(errors.New("upstream said rate limit")) == CodeRateLimited {
		t.Fatal("rate limit must not be detected by message text")
	}

	res := s.toolError(context.Background(), fmt.Errorf("%w: quota", model.ErrRateLimited))
	if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"rate_limited"`) {
		t.Fatalf("MCP tool error = %+v", res.Content[0])
	}

	// Without read, active alone is not enough.
	rec = httptest.NewRecorder()
	r = requestAs(cfgpkg.Principal{ProjectID: "p", Permissions: cfgpkg.PermissionActive}, http.MethodPost, "/v1/captures/cap_1/replay", `{}`)
	r.SetPathValue("id", "cap_1")
	s.handleReplay(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("active without read: status = %d", rec.Code)
	}
}

// Journal idempotency errors map to 409 and purged evidence maps to 410 with a
// stable code, without exposing internal text.
func TestOperationErrorsMapping(t *testing.T) {
	conflict := []error{
		fmt.Errorf("%w: digest", model.ErrOperationConflict),
		fmt.Errorf("%w: dispatched", model.ErrOperationInProgress),
		fmt.Errorf("%w: no capture", model.ErrOperationUnresolved),
		fmt.Errorf("%w: operator", model.ErrOperationAbandoned),
	}
	for _, err := range conflict {
		if code := codeForError(err); code != CodeConflict {
			t.Fatalf("%v: code = %q, want conflict", err, code)
		}
		if status := statusForCode(CodeConflict); status != http.StatusConflict {
			t.Fatalf("conflict status = %d", status)
		}
	}
	if code := codeForError(fmt.Errorf("%w: purged", model.ErrOperationExpired)); code != CodeOperationExpired {
		t.Fatalf("expired code = %q", code)
	}
	if status := statusForCode(CodeOperationExpired); status != http.StatusGone {
		t.Fatalf("expired status = %d, want 410", status)
	}
	// The MCP envelope uses the same mapping.
	s := newAgentTestServer(nil)
	res := s.toolError(context.Background(), fmt.Errorf("%w: x", model.ErrOperationExpired))
	if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"operation_expired"`) {
		t.Fatalf("MCP tool error = %+v", res.Content[0])
	}
}
