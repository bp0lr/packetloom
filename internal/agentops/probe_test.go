package agentops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

func variantNames(vs []variant) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.name)
	}
	return out
}

func TestBuildVariantsUnknownTemplate(t *testing.T) {
	if _, err := buildVariants("fuzz", testCapture("https://h.test/"), nil, nil); !errors.Is(err, model.ErrInvalidArgument) {
		t.Fatalf("err = %v, want invalid argument", err)
	}
}

func TestAuthStripVariants(t *testing.T) {
	one := testCapture("https://h.test/", model.Header{Name: "authorization", Value: "Bearer x"})
	if got := variantNames(authStripVariants(one)); !slices.Equal(got, []string{"no_auth"}) {
		t.Fatalf("single credential: %v", got)
	}
	two := testCapture("https://h.test/",
		model.Header{Name: "Cookie", Value: "a=b"},
		model.Header{Name: "Authorization", Value: "Bearer x"})
	got := variantNames(authStripVariants(two))
	if !slices.Equal(got, []string{"no_auth", "without_authorization", "without_cookie"}) {
		t.Fatalf("two credentials: %v", got)
	}
	// The no_auth variant actually removes all credentials.
	req, err := buildRequest(context.Background(), two, nil, authStripVariants(two)[0].mut)
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
		t.Fatalf("no_auth headers = %v", req.Header)
	}
}

func TestMethodSwapVariants(t *testing.T) {
	got := variantNames(methodSwapVariants(testCapture("https://h.test/"))) // POST
	if len(got) != 6 || slices.Contains(got, "method_post") || !slices.Contains(got, "method_delete") {
		t.Fatalf("method_swap = %v", got)
	}
}

func TestIDSwapVariants(t *testing.T) {
	orig := testCapture("https://h.test/api//users/42/x?page=3&q=abc&u=0b7d2a9e-2c2c-4c1e-9d0e-6a3b1f0c9e11")
	body := []byte(`{"user_id":7,"name":"x","big_id":12345678901234567890,"a.id":5,"nested":{"orderId":"100"}}`)
	vs := idSwapVariants(orig, body, nil)
	names := variantNames(vs)
	for _, want := range []string{"path[4]#0", "path[4]#1", "path[4]#2", "query.page#0", "query.page#1", "query.page#2", "json.user_id#0", "json.nested.orderId#0"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing %q in %v", want, names)
		}
	}
	for _, n := range names {
		if strings.Contains(n, "a.id") || strings.Contains(n, "big_id") || strings.HasPrefix(n, "query.q#") {
			t.Fatalf("unexpected variant %q", n)
		}
	}
	// Paths with empty segments are reconstructed exactly.
	for _, v := range vs {
		if v.name == "path[4]#0" && v.mut.Path != "/api//users/43/x" {
			t.Fatalf("path variant = %q", v.mut.Path)
		}
		if v.name == "json.user_id#0" {
			if n, ok := v.mut.JSONSet["user_id"].(int64); !ok || n != 8 {
				t.Fatalf("numeric JSON id must stay numeric: %#v", v.mut.JSONSet)
			}
		}
		if strings.HasPrefix(v.name, "query.u#") && (v.value == "0b7d2a9e-2c2c-4c1e-9d0e-6a3b1f0c9e11" || !uuidRe.MatchString(v.value)) {
			t.Fatalf("uuid variant = %q", v.value)
		}
	}
	// params restringe query y JSON.
	only := variantNames(idSwapVariants(orig, body, []string{"page"}))
	for _, n := range only {
		if strings.HasPrefix(n, "json.") || strings.HasPrefix(n, "query.u#") {
			t.Fatalf("params filter ignored: %v", only)
		}
	}
}

// Regression: a JSON body whose root is an array generates paths that json_set
// accepts ("0.id", not ".0.id").
func TestIDSwapRootArrayPaths(t *testing.T) {
	orig := testCapture("https://h.test/bulk")
	vs := idSwapVariants(orig, []byte(`[{"id":5}]`), nil)
	if len(vs) == 0 || vs[0].name != "json.0.id#0" {
		t.Fatalf("variants = %v", variantNames(vs))
	}
	if _, err := jsonSet([]byte(`[{"id":5}]`), vs[0].mut.JSONSet); err != nil {
		t.Fatalf("generated path must be accepted by json_set: %v", err)
	}
}

// Regression: id_swap sees the JSON fields of a compressed request.
func TestIDSwapCompressedBody(t *testing.T) {
	orig := testCapture("https://h.test/x", model.Header{Name: "Content-Encoding", Value: "gzip"})
	vs := idSwapVariants(orig, gzipBytes(t, []byte(`{"account_id":10}`)), nil)
	if !slices.Contains(variantNames(vs), "json.account_id#0") {
		t.Fatalf("variants = %v", variantNames(vs))
	}
}

func TestIDAlternatives(t *testing.T) {
	if got := idAlternatives("1"); !slices.Equal(got, []string{"2", "0"}) {
		t.Fatalf("1 -> %v", got)
	}
	if got := idAlternatives(""); got != nil {
		t.Fatalf("empty -> %v", got)
	}
	if got := idAlternatives("abc"); got != nil {
		t.Fatalf("abc -> %v", got)
	}
}

func TestFlagsFor(t *testing.T) {
	orig := testCapture("https://h.test/")
	ok := model.ReplayResult{Status: 200, BodyBytes: 10, Diff: &model.ResponseDiff{Similarity: 0.95}}
	if f := flagsFor("auth_strip", variant{}, ok, orig); !slices.Equal(f, []string{"auth_not_enforced_candidate"}) {
		t.Fatalf("auth_strip = %v", f)
	}
	denied := model.ReplayResult{Status: 401, Diff: &model.ResponseDiff{Similarity: 0.1}}
	if f := flagsFor("auth_strip", variant{}, denied, orig); !slices.Equal(f, []string{"status_changed"}) {
		t.Fatalf("auth_strip denied = %v", f)
	}
	diff := model.ReplayResult{Status: 200, BodyBytes: 10, Diff: &model.ResponseDiff{Similarity: 0.5}}
	if f := flagsFor("id_swap", variant{}, diff, orig); !slices.Equal(f, []string{"object_access_candidate"}) {
		t.Fatalf("id_swap = %v", f)
	}
	if f := flagsFor("method_swap", variant{mut: model.ReplayMutations{Method: "DELETE"}}, ok, orig); !slices.Equal(f, []string{"method_accepted"}) {
		t.Fatalf("method_swap = %v", f)
	}
	if f := flagsFor("method_swap", variant{mut: model.ReplayMutations{Method: "OPTIONS"}}, ok, orig); len(f) != 0 {
		t.Fatalf("OPTIONS must not be flagged: %v", f)
	}
	if f := flagsFor("auth_strip", variant{}, model.ReplayResult{Error: "x"}, orig); f != nil {
		t.Fatalf("errors carry no flags: %v", f)
	}
}

func TestSummarize(t *testing.T) {
	s := summarize(model.ProbeResult{Variants: []model.ProbeVariant{
		{Flags: []string{"status_changed"}}, {Error: "x"}, {},
	}})
	if !strings.HasPrefix(s, "3 variants, 1 flagged, 1 errors (status_changed=1)") {
		t.Fatalf("summary = %q", s)
	}
}

// Regression: an admin cannot delegate permissions it does not have.
func TestIssueTokenNoEscalation(t *testing.T) {
	ta := &TokenAdmin{} // validation fails before touching Store/Auth
	admin := config.Principal{ProjectID: "p", AgentID: "root", Permissions: config.PermissionAdmin | config.PermissionRead}
	for _, perms := range [][]string{{"read", "raw"}, {"read", "active"}, {"admin"}, {"active"}} {
		if _, err := ta.Issue(context.Background(), admin, model.TokenRequest{AgentID: "a", Permissions: perms}); !errors.Is(err, model.ErrInvalidArgument) {
			t.Fatalf("perms %v: err = %v, want invalid argument", perms, err)
		}
	}
	if _, err := ta.Issue(context.Background(), config.Principal{Permissions: config.PermissionRead}, model.TokenRequest{}); !errors.Is(err, model.ErrPermissionDenied) {
		t.Fatalf("non-admin: err = %v", err)
	}
}

func TestIDSwapVariantGenerationIsBounded(t *testing.T) {
	orig := model.Capture{Request: model.Request{URL: "https://h.test/" + strings.Repeat("1/", 200)}}
	variants := idSwapVariantsFor(orig, nil, nil, "op-cap")
	if len(variants) > maxProbeVariants {
		t.Fatalf("generated %d variants, want <= %d", len(variants), maxProbeVariants)
	}
}
