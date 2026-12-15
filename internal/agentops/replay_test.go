package agentops

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/capture"
	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

func testCapture(rawURL string, headers ...model.Header) model.Capture {
	return model.Capture{
		ID:        "cap_orig",
		ProjectID: "proj",
		Protocol:  model.ProtocolHTTPS,
		Request: model.Request{
			Method:  http.MethodPost,
			URL:     rawURL,
			Message: model.Message{Headers: headers},
		},
		Response: &model.Response{Status: 200},
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readBody(t *testing.T, r *http.Request) string {
	t.Helper()
	if r.Body == nil {
		return ""
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func strPtr(s string) *string { return &s }

func TestBuildRequestDropsHopAndInternalHeaders(t *testing.T) {
	orig := testCapture("https://api.example.test/v1/items?id=7",
		model.Header{Name: "Host", Value: "evil.test"},
		model.Header{Name: "Connection", Value: "keep-alive"},
		model.Header{Name: "Content-Length", Value: "999"},
		model.Header{Name: "Proxy-Authorization", Value: "Basic Zm9vOmJhcg=="},
		model.Header{Name: "X-Packetloom-Agent", Value: "spoofed"},
		model.Header{Name: "Authorization", Value: "Bearer abc"},
	)
	req, err := buildRequest(context.Background(), orig, []byte(`{"a":1}`), model.ReplayMutations{
		HeadersSet: map[string]string{"X-Packetloom-Replay-Of": "cap_other", "Proxy-Authorization": "x", "X-Test": "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.Host != "api.example.test" || req.Host != "" && req.Host != "api.example.test" {
		t.Fatalf("host = %q / %q, want the capture host", req.URL.Host, req.Host)
	}
	for _, h := range []string{"Connection", "Content-Length", "Proxy-Authorization", "X-Packetloom-Agent", "X-Packetloom-Replay-Of", "Host"} {
		if v := req.Header.Get(h); v != "" {
			t.Fatalf("header %s = %q, must not be forwarded", h, v)
		}
	}
	if req.Header.Get("Authorization") != "Bearer abc" || req.Header.Get("X-Test") != "1" {
		t.Fatalf("headers = %v", req.Header)
	}
	if req.ContentLength != 7 || readBody(t, req) != `{"a":1}` {
		t.Fatalf("body/content-length mismatch: %d", req.ContentLength)
	}
}

func TestBuildRequestPathCannotChangeHost(t *testing.T) {
	orig := testCapture("https://api.example.test/a?keep=1")
	req, err := buildRequest(context.Background(), orig, nil, model.ReplayMutations{Path: "//evil.test/x"})
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.Host != "api.example.test" || req.URL.Path != "/x" || req.URL.RawQuery != "keep=1" {
		t.Fatalf("url = %s", req.URL)
	}
	if _, err := buildRequest(context.Background(), orig, nil, model.ReplayMutations{Path: "x"}); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("relative path: err = %v, want invalid argument", err)
	}
}

func TestBuildRequestInvalidMutationsAreInvalidArgument(t *testing.T) {
	orig := testCapture("https://api.example.test/a")
	cases := []model.ReplayMutations{
		{BodyBase64: strPtr("%%%")},
		{Method: "BAD METHOD"},
		{JSONSet: map[string]any{"a": 1}, Body: strPtr("not json")},
	}
	for i, m := range cases {
		if _, err := buildRequest(context.Background(), orig, nil, m); !errors.Is(err, model.ErrInvalidArgument) {
			t.Fatalf("case %d: err = %v, want ErrInvalidArgument", i, err)
		}
	}
}

func TestBuildRequestContentEncoding(t *testing.T) {
	gz := gzipBytes(t, []byte(`{"user":{"id":1}}`))
	orig := testCapture("https://api.example.test/a",
		model.Header{Name: "Content-Encoding", Value: "gzip"},
		model.Header{Name: "Content-Type", Value: "application/json"})

	// Original body: forwarded compressed with its Content-Encoding.
	req, err := buildRequest(context.Background(), orig, gz, model.ReplayMutations{})
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Content-Encoding") != "gzip" || readBody(t, req) != string(gz) {
		t.Fatal("original compressed body must be forwarded as is")
	}

	// Replaced body: the original Content-Encoding no longer applies.
	req, err = buildRequest(context.Background(), orig, gz, model.ReplayMutations{Body: strPtr(`{"x":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Content-Encoding") != "" {
		t.Fatal("replaced body must drop Content-Encoding")
	}

	// Regression: an explicit agent Content-Encoding is honored.
	req, err = buildRequest(context.Background(), orig, gz, model.ReplayMutations{
		BodyBase64: strPtr("H4sIAAAAAAAA/6tWyilWslIqSy0qzszPUzJUqgUAOEExfxEAAAA="),
		HeadersSet: map[string]string{"Content-Encoding": "gzip"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Content-Encoding") != "gzip" {
		t.Fatal("explicit headers_set Content-Encoding must survive a body replacement")
	}

	// Regression: json_set over a gzipped original body operates on the JSON.
	req, err = buildRequest(context.Background(), orig, gz, model.ReplayMutations{JSONSet: map[string]any{"user.id": 2}})
	if err != nil {
		t.Fatalf("json_set over gzip body: %v", err)
	}
	if got := readBody(t, req); got != `{"user":{"id":2}}` {
		t.Fatalf("patched body = %q", got)
	}
	if req.Header.Get("Content-Encoding") != "" || req.ContentLength != int64(len(`{"user":{"id":2}}`)) {
		t.Fatal("patched body must be sent uncompressed with a matching length")
	}

	// Unsupported encoding: clear error, not a silent invalid JSON.
	orig.Request.Headers[0].Value = "compress"
	if _, err := buildRequest(context.Background(), orig, gz, model.ReplayMutations{JSONSet: map[string]any{"a": 1}}); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("unsupported encoding: err = %v", err)
	}
}

func TestJSONSet(t *testing.T) {
	// Regression: integers > 2^53 and HTML characters in untouched fields are
	// preserved exactly.
	out, err := jsonSet([]byte(`{"big":12345678901234567890,"html":"<a&b>","n":{"id":1}}`), map[string]any{"n.id": 2})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"big":12345678901234567890,"html":"<a&b>","n":{"id":2}}` {
		t.Fatalf("jsonSet = %s", out)
	}
	out, err = jsonSet(nil, map[string]any{"a.b": "x"})
	if err != nil || string(out) != `{"a":{"b":"x"}}` {
		t.Fatalf("empty body: %s, %v", out, err)
	}
	out, err = jsonSet([]byte(`[{"id":1},{"id":2}]`), map[string]any{"1.id": 9})
	if err != nil || string(out) != `[{"id":1},{"id":9}]` {
		t.Fatalf("array: %s, %v", out, err)
	}
	for _, tc := range []struct {
		body string
		set  map[string]any
	}{
		{`[1]`, map[string]any{"5": 1}},
		{`{"a":"str"}`, map[string]any{"a.b": 1}},
		{`{"a":1} {"b":2}`, map[string]any{"a": 2}},
		{`nope`, map[string]any{"a": 1}},
	} {
		if _, err := jsonSet([]byte(tc.body), tc.set); err == nil {
			t.Fatalf("jsonSet(%s, %v) must fail", tc.body, tc.set)
		}
	}
}

func TestSimilarity(t *testing.T) {
	if similarity("", "") != 1 || similarity("a b", "a b") != 1 {
		t.Fatal("identical inputs must be 1")
	}
	if got := similarity("alpha beta", "gamma delta"); got != 0 {
		t.Fatalf("disjoint = %v", got)
	}
	if got := similarity("a b c d", "a b c e"); got != 0.6 {
		t.Fatalf("3/5 = %v", got)
	}
	if got := similarity("{}", "[]"); got != 1 {
		t.Fatalf("no tokens on both sides = %v", got)
	}
}

func TestReplayRequestSizeLimit(t *testing.T) {
	err := validateReplayRequestRef(&model.BodyRef{StoredBytes: maxReplayRequestBytes + 1})
	if !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("oversized original body err = %v, want invalid argument", err)
	}
	if err := validateReplayRequestRef(&model.BodyRef{StoredBytes: 1024}); err != nil {
		t.Fatalf("small body rejected: %v", err)
	}
	if err := validateReplayRequestRef(&model.BodyRef{StoredBytes: 10, Truncated: true}); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("truncated body err = %v, want invalid argument", err)
	}
}

func TestLimiterBurstConcurrencyAndErrors(t *testing.T) {
	a := &Active{RPS: 1, Burst: 2, Concurrency: 1}
	p := config.Principal{ProjectID: "proj", AgentID: "agent"}
	rel1, err := a.acquire(p, "s1")
	if err != nil {
		t.Fatal(err)
	}
	// Concurrency 1: the second fails even with a token left.
	if _, err := a.acquire(p, "s1"); !errors.Is(err, model.ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited (wrapping model.ErrRateLimited)", err)
	}
	rel1()
	rel2, err := a.acquire(p, "s1")
	if err != nil {
		t.Fatal(err)
	}
	rel2()
	if _, err := a.acquire(p, "s1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("burst exhausted: err = %v", err)
	}
	// Rotating the self-declared session does not bypass the credential quota.
	if _, err := a.acquire(p, "s2"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("session rotation bypassed limiter: err = %v", err)
	}
}

func TestAcquireWaitHonorsContext(t *testing.T) {
	a := &Active{RPS: 1, Burst: 1, Concurrency: 1}
	p := config.Principal{ProjectID: "proj", AgentID: "agent"}
	rel, err := a.acquire(p, "")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := a.acquireWait(ctx, p, ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 900*time.Millisecond {
		t.Fatal("acquireWait must return as soon as the context ends")
	}
}

// Regression: the limiter map does not grow without bound with ephemeral sessions.
func TestLimiterMapIsPruned(t *testing.T) {
	a := &Active{RPS: 1000, Burst: 1, Concurrency: 1}
	p := config.Principal{ProjectID: "proj", AgentID: "agent"}
	held, err := a.acquire(p, "held")
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	for i := 0; i < 3*limiterPruneAt; i++ {
		q := config.Principal{ProjectID: "proj", AgentID: fmt.Sprintf("a%d", i)}
		rel, err := a.acquire(q, "s")
		if err != nil {
			t.Fatal(err)
		}
		rel()
		if i%limiterPruneAt == 0 {
			time.Sleep(5 * time.Millisecond) // let the buckets refill
		}
	}
	a.mu.Lock()
	n := len(a.limiters)
	_, heldKept := a.limiters["proj|agent"]
	a.mu.Unlock()
	if n > limiterPruneAt+1 {
		t.Fatalf("limiters = %d, want <= %d", n, limiterPruneAt+1)
	}
	if !heldKept {
		t.Fatal("an entry with a request in flight must never be pruned")
	}
}

func TestDiffResponse(t *testing.T) {
	orig := testCapture("https://h.test/")
	orig.Response.Headers = []model.Header{{Name: "Content-Type", Value: "text/plain"}, {Name: "X-Old", Value: "1"}, {Name: "Date", Value: "a"}}
	orig.Response.Body = &model.BodyRef{ObservedBytes: 10}
	resp := &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": {"application/json"}, "X-New": {"1"}, "Date": {"b"}}}
	d := diffResponse(orig, resp, []byte("hello world"), "hello world", 15)
	if !d.StatusChanged || d.OriginalStatus != 200 || d.LengthDelta != 5 || !d.BodyEqual || d.Similarity != 1 {
		t.Fatalf("diff = %+v", d)
	}
	if strings.Join(d.HeadersAdded, ",") != "x-new" || strings.Join(d.HeadersRemoved, ",") != "x-old" || strings.Join(d.HeadersChanged, ",") != "content-type" {
		t.Fatalf("header diff = %+v", d)
	}
}

// newDirectActive builds an Active whose transport goes directly to the test
// upstream (no proxy), to exercise send without store or CA.
func newDirectActive(projectID string) *Active {
	return &Active{transports: map[string]*http.Transport{projectID: {DisableCompression: true}}}
}

// Regression: the diff compares the same window as originalBodyText, even
// when max_body_bytes is larger; and internal headers are sent.
func TestSendDiffUsesSameWindow(t *testing.T) {
	body := strings.Repeat("token ", int(diffWindowBytes)/3) // > 64 KiB
	var gotReplayOf, gotAgent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReplayOf, gotAgent = r.Header.Get(capture.HeaderReplayOf), r.Header.Get(capture.HeaderReplayAgent)
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzipBytes(t, []byte(body)))
	}))
	defer srv.Close()

	a := newDirectActive("proj")
	orig := testCapture(srv.URL + "/x")
	req, err := buildRequest(context.Background(), orig, nil, model.ReplayMutations{})
	if err != nil {
		t.Fatal(err)
	}
	p := config.Principal{ProjectID: "proj", AgentID: "agent-1"}
	res := a.send(context.Background(), p, orig, req, body[:diffWindowBytes], model.ReplayRequest{MaxBodyBytes: maxReplayBodyBytes})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	if gotReplayOf != "cap_orig" || gotAgent != "agent-1" {
		t.Fatalf("internal headers = %q/%q", gotReplayOf, gotAgent)
	}
	if res.Diff == nil || !res.Diff.BodyEqual {
		t.Fatalf("diff = %+v, want body_equal within the shared window", res.Diff)
	}
	if int64(len(res.Body)) != int64(len(body)) || res.BodyTruncated {
		t.Fatalf("returned body = %d bytes (truncated=%v), want the full decoded body", len(res.Body), res.BodyTruncated)
	}
}

// Regression: a transport error does not repeat the URL (with secret query).
func TestSendTransportErrorOmitsURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := srv.URL
	srv.Close()
	a := newDirectActive("proj")
	orig := testCapture(addr + "/x?access_token=supersecret")
	req, err := buildRequest(context.Background(), orig, nil, model.ReplayMutations{})
	if err != nil {
		t.Fatal(err)
	}
	res := a.send(context.Background(), config.Principal{ProjectID: "proj"}, orig, req, "", model.ReplayRequest{TimeoutMS: 2000})
	if res.Error == "" {
		t.Fatal("expected a transport error")
	}
	if strings.Contains(res.Error, "supersecret") {
		t.Fatalf("error leaks the URL: %q", res.Error)
	}
}

func TestReplayPermission(t *testing.T) {
	a := &Active{}
	_, err := a.Replay(context.Background(), config.Principal{ProjectID: "p", Permissions: config.PermissionActive}, "cap_x", model.ReplayRequest{})
	if !errors.Is(err, model.ErrPermissionDenied) {
		t.Fatalf("active without read: err = %v", err)
	}
	_, err = a.Probe(context.Background(), config.Principal{ProjectID: "p", Permissions: config.PermissionRead}, "cap_x", model.ProbeRequest{})
	if !errors.Is(err, model.ErrPermissionDenied) {
		t.Fatalf("read without active: err = %v", err)
	}
}
