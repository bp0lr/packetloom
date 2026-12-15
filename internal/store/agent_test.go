package store

import (
	"context"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

func beginAndFinish(t *testing.T, s *Store, c model.Capture, status int, respHeaders []model.Header) model.Capture {
	t.Helper()
	got, err := s.BeginCapture(context.Background(), c)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	got.State = model.CaptureStateComplete
	now := time.Now()
	got.CompletedAt = &now
	got.Response = &model.Response{
		Message: model.Message{Protocol: "HTTP/1.1", HeadersComplete: true, Headers: respHeaders},
		Status:  status,
	}
	if err := s.FinalizeCapture(context.Background(), got); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	return got
}

func TestAgentFiltersOnListCaptures(t *testing.T) {
	s := openTestStore(t, 1<<30, nil)
	base := time.Now()
	a := newHTTPCapture("p", "https://api.example.test/api/users/7?x=1", base)
	a.Session = "run-a"
	beginAndFinish(t, s, a, 200, []model.Header{{Name: "Content-Type", Value: "application/json"}})
	b := newHTTPCapture("p", "https://www.other.test/static/app.css", base)
	b.Session = "run-b"
	beginAndFinish(t, s, b, 404, []model.Header{{Name: "Content-Type", Value: "text/css"}})

	cases := []struct {
		name string
		q    model.CaptureQuery
		want int
	}{
		{"session", model.CaptureQuery{Session: "run-a"}, 1},
		{"path_prefix", model.CaptureQuery{PathPrefix: "/api/"}, 1},
		{"url_contains", model.CaptureQuery{URLContains: "users/7"}, 1},
		{"host_suffix", model.CaptureQuery{HostSuffix: "example.test"}, 1},
		{"status_class", model.CaptureQuery{StatusClass: 4}, 1},
		{"content_type", model.CaptureQuery{ContentType: "application/json"}, 1},
		{"header_name", model.CaptureQuery{Header: "accept"}, 2},
		{"header_value", model.CaptureQuery{Header: "content-type:css"}, 1},
		{"none", model.CaptureQuery{PathPrefix: "/nope"}, 0},
	}
	for _, tc := range cases {
		page, err := s.ListCaptures(context.Background(), "p", model.CaptureFilter{CaptureQuery: tc.q})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(page.Items) != tc.want {
			t.Fatalf("%s: got %d items, want %d", tc.name, len(page.Items), tc.want)
		}
	}
	page, _ := s.ListCaptures(context.Background(), "p", model.CaptureFilter{CaptureQuery: model.CaptureQuery{Session: "run-a"}})
	if page.Items[0].Session != "run-a" || len(page.Items[0].Request.Headers) == 0 {
		t.Fatalf("session/headers not loaded: %+v", page.Items[0])
	}
}

// A terminal capture leaves no versions: only superseded states are
// versioned, and the frozen listing still sees the previous state.
func TestOnlySupersededVersionsAndSnapshotView(t *testing.T) {
	s := openTestStore(t, 1<<30, nil)
	c := newHTTPCapture("p", "https://h.test/x", time.Now())
	got, err := s.BeginCapture(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.ListCaptures(context.Background(), "p", model.CaptureFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	_ = s.rdb.QueryRow("SELECT COUNT(*) FROM capture_versions").Scan(&n)
	if n != 0 {
		t.Fatalf("versions after Begin = %d, want 0", n)
	}
	got.State = model.CaptureStateComplete
	now := time.Now()
	got.CompletedAt = &now
	got.Response = &model.Response{Status: 201}
	if err := s.FinalizeCapture(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	_ = s.rdb.QueryRow("SELECT COUNT(*) FROM capture_versions").Scan(&n)
	if n != 1 {
		t.Fatalf("versions after Finalize = %d, want 1 (superseded state)", n)
	}
	again, err := s.ListCaptures(context.Background(), "p", model.CaptureFilter{Limit: 10, SnapshotSeq: first.SnapshotSeq})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Items) != 1 || again.Items[0].State != model.CaptureStateCapturing {
		t.Fatalf("snapshot view = %+v, want the capturing state", again.Items)
	}
	now2, _ := s.ListCaptures(context.Background(), "p", model.CaptureFilter{Limit: 10})
	if now2.Items[0].State != model.CaptureStateComplete {
		t.Fatalf("current view state = %s", now2.Items[0].State)
	}
}

func TestFullTextSearch(t *testing.T) {
	s := openTestStore(t, 1<<30, nil)
	c := newHTTPCapture("p", "https://api.example.test/v1/orders?id=42", time.Now())
	c.Session = "s1"
	c.Request.Headers = append(c.Request.Headers, model.Header{Name: "X-Trace", Value: "zebra-trace-token"})
	beginAndFinish(t, s, c, 200, []model.Header{{Name: "Server", Value: "unicorn-server"}})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		n, err := s.indexBatch(ctx, 16<<10)
		if err != nil {
			t.Fatalf("indexBatch: %v", err)
		}
		if n == 0 {
			break
		}
	}
	for _, q := range []string{"orders", "zebra-trace-token", "unicorn"} {
		hits, _, err := s.Search(ctx, "p", model.SearchQuery{Q: q})
		if err != nil {
			t.Fatalf("search %q: %v", q, err)
		}
		if len(hits) != 1 {
			t.Fatalf("search %q: %d hits", q, len(hits))
		}
	}
	hits, _, err := s.Search(ctx, "other", model.SearchQuery{Q: "orders"})
	if err != nil || len(hits) != 0 {
		t.Fatalf("cross-project search leaked: %v %d", err, len(hits))
	}
	if hits, _, _ := s.Search(ctx, "p", model.SearchQuery{Q: "orders", Fields: []string{"resp_headers"}}); len(hits) != 0 {
		t.Fatal("field restriction ignored")
	}
	if lag := s.indexerLag(ctx); lag != 0 {
		t.Fatalf("indexer lag = %d", lag)
	}
}

func TestHostsAndTokens(t *testing.T) {
	s := openTestStore(t, 1<<30, nil)
	c := newHTTPCapture("p", "https://a.example.test/one", time.Now())
	c.Session = "x"
	beginAndFinish(t, s, c, 200, nil)
	hosts, err := s.Hosts(context.Background(), "p", model.HostFilter{})
	if err != nil || len(hosts) != 1 || hosts[0].Host != "a.example.test" || hosts[0].Captures != 1 {
		t.Fatalf("hosts = %+v err=%v", hosts, err)
	}
	if len(hosts[0].Sessions) != 1 || hosts[0].TopPaths[0].Path != "/one" {
		t.Fatalf("host detail = %+v", hosts[0])
	}

	exp := time.Now().Add(time.Hour)
	if err := s.InsertToken(context.Background(), TokenRecord{
		ID: "tok_1", TokenHash: "ab", AgentID: "bot", ProjectID: "p", Permissions: []string{"read"},
		CreatedBy: "admin", CreatedAt: time.Now(), ExpiresAt: &exp,
	}); err != nil {
		t.Fatal(err)
	}
	active, _ := s.ActiveTokens(context.Background())
	if len(active) != 1 {
		t.Fatalf("active tokens = %d", len(active))
	}
	if err := s.RevokeToken(context.Background(), "other", "tok_1"); err == nil {
		t.Fatal("revoke from another project must fail")
	}
	if err := s.RevokeToken(context.Background(), "p", "tok_1"); err != nil {
		t.Fatal(err)
	}
	active, _ = s.ActiveTokens(context.Background())
	if len(active) != 0 {
		t.Fatal("revoked token still active")
	}
}

func TestSessionsSummary(t *testing.T) {
	s := openTestStore(t, 1<<30, nil)
	now := time.Now()
	for i, spec := range []struct {
		session, url string
		status       int
	}{
		{"run-a", "https://a.test/1", 200},
		{"run-a", "https://b.test/2", 500},
		{"run-b", "https://a.test/3", 200},
		{"", "https://a.test/4", 200},
	} {
		c := newHTTPCapture("p", spec.url, now.Add(time.Duration(i)*time.Second))
		c.Session = spec.session
		beginAndFinish(t, s, c, spec.status, nil)
	}
	got, err := s.Sessions(context.Background(), "p")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Session != "" || got[1].Session != "run-b" || got[2].Session != "run-a" {
		t.Fatalf("sessions order = %+v", got)
	}
	a := got[2]
	if a.Captures != 2 || a.Hosts != 2 || a.Errors != 1 || a.Replays != 0 {
		t.Fatalf("run-a summary = %+v", a)
	}
	if other, _ := s.Sessions(context.Background(), "q"); len(other) != 0 {
		t.Fatalf("other project sessions = %+v", other)
	}
}
