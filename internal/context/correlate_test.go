package context

import (
	stdcontext "context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func addJSONBody(t *testing.T, reader *fakeReader, capture *model.Capture, side model.BodySide, contentType string, data []byte) {
	t.Helper()
	sum := sha256.Sum256(data)
	ref := &model.BodyRef{
		StoredSHA256:  hex.EncodeToString(sum[:]),
		StoredBytes:   int64(len(data)),
		ObservedBytes: int64(len(data)),
		ContentType:   contentType,
	}
	if side == model.BodySideRequest {
		capture.Request.Body = ref
	} else {
		capture.Response.Body = ref
	}
	reader.bodies[capture.ID+"\x00"+string(side)] = append([]byte(nil), data...)
}

func correlationTestReader(t *testing.T) *fakeReader {
	t.Helper()
	reader := newFakeReader()
	mk := func(id string, seq int64, rawURL, tenant, role string, userID int, owner string) model.Capture {
		c := completeCapture(id, seq, "GET", rawURL)
		c.Request.Headers = []model.Header{{Name: "X-Tenant", Value: tenant}}
		c.Response.Headers = []model.Header{{Name: "X-Role", Value: role}}
		reqBody := []byte(`{"user":{"id":` + jsonNumber(userID) + `}}`)
		respBody := []byte(`{"owner":"` + owner + `"}`)
		addJSONBody(t, reader, &c, model.BodySideRequest, "application/json", reqBody)
		addJSONBody(t, reader, &c, model.BodySideResponse, "application/json", respBody)
		reader.captures = append(reader.captures, c)
		return c
	}
	mk("cap1", 1, "https://example.test/items/1?account=alpha", "tenant-a", "admin", 42, "bob")
	mk("cap2", 2, "https://example.test/items/2?account=alpha", "tenant-b", "user", 43, "bob")
	mk("cap3", 3, "https://example.test/items/3?account=beta", "tenant-a", "admin", 42, "carol")
	reader.captures[0].Request.Headers = append(reader.captures[0].Request.Headers, model.Header{Name: "Authorization", Value: "Bearer top-secret"})
	reader.captures[1].Request.Headers = append(reader.captures[1].Request.Headers, model.Header{Name: "Authorization", Value: "Bearer top-secret"})
	return reader
}

func jsonNumber(n int) string {
	if n == 0 {
		return "0"
	}
	digits := make([]byte, 0, 8)
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func TestCorrelationScopesDeterministicAndOpaque(t *testing.T) {
	reader := correlationTestReader(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	request := model.ContextRequest{
		MaxBytes: 1 << 20,
		Correlations: []model.ContextCorrelationPolicy{
			{Name: "account", Selectors: []model.ContextSelector{{Source: "request", Location: "query", Name: "account"}}},
			{Name: "tenant-role", Selectors: []model.ContextSelector{
				{Source: "request", Location: "header", Name: "X-Tenant"},
				{Source: "response", Location: "header", Name: "X-Role"},
			}},
			{Name: "owner", Selectors: []model.ContextSelector{{Source: "response", Location: "json", Path: "owner"}}},
			{Name: "auth", Selectors: []model.ContextSelector{{Source: "request", Location: "header", Name: "Authorization"}}},
		},
	}
	builder := NewBuilder(reader, WithDefaultMaxBytes(1<<20), WithCorrelationKey(key))
	pack, err := builder.BuildContext(stdcontext.Background(), "proj", request)
	if err != nil {
		t.Fatalf("BuildContext: %v", err)
	}
	if len(pack.Correlations) != 4 {
		t.Fatalf("correlations = %d, want 4", len(pack.Correlations))
	}
	byName := map[string]model.ContextCorrelationSummary{}
	for _, summary := range pack.Correlations {
		byName[summary.Name] = summary
	}
	account := byName["account"]
	if account.TotalGroups != 2 || len(account.Groups) != 2 || account.Truncated {
		t.Fatalf("account summary = %+v", account)
	}
	counts := map[int]int{}
	for _, group := range account.Groups {
		if len(group.Scope) != 64 {
			t.Fatalf("scope = %q, want 64 hex", group.Scope)
		}
		counts[group.Captures]++
		if len(group.Refs) != group.Captures {
			t.Fatalf("refs = %d captures = %d", len(group.Refs), group.Captures)
		}
	}
	if counts[2] != 1 || counts[1] != 1 {
		t.Fatalf("account counts = %+v", counts)
	}
	tenantRole := byName["tenant-role"]
	if len(tenantRole.Groups) != 2 {
		t.Fatalf("tenant-role groups = %d, want 2", len(tenantRole.Groups))
	}
	owner := byName["owner"]
	if len(owner.Groups) != 2 {
		t.Fatalf("owner groups = %d, want 2", len(owner.Groups))
	}
	if auth, ok := byName["auth"]; !ok || len(auth.Groups) != 1 || auth.Groups[0].Captures != 2 {
		t.Fatalf("auth summary = %+v", auth)
	}

	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "top-secret") {
		t.Fatal("pack leaked sensitive selector value")
	}
	correlationJSON, err := json.Marshal(pack.Correlations)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"alpha", "beta", "tenant-a", "tenant-b", "bob", "carol", "top-secret"} {
		if strings.Contains(string(correlationJSON), secret) {
			t.Fatalf("correlations leaked selector value %q", secret)
		}
	}

	again, err := builder.BuildContext(stdcontext.Background(), "proj", request)
	if err != nil {
		t.Fatal(err)
	}
	rawAgain, _ := json.Marshal(again)
	if string(rawAgain) != text {
		t.Fatal("pack is not deterministic for the same key and snapshot")
	}

	otherKey := []byte("fedcba9876543210fedcba9876543210")
	other, err := NewBuilder(reader, WithDefaultMaxBytes(1<<20), WithCorrelationKey(otherKey)).
		BuildContext(stdcontext.Background(), "proj", request)
	if err != nil {
		t.Fatal(err)
	}
	for _, summary := range other.Correlations {
		if summary.Name != "account" {
			continue
		}
		for _, group := range summary.Groups {
			for _, original := range account.Groups {
				if group.Scope == original.Scope {
					t.Fatal("different HMAC keys produced the same scope")
				}
			}
		}
	}
}

func TestCorrelationsRequireKeyAndValidation(t *testing.T) {
	reader := correlationTestReader(t)
	request := model.ContextRequest{
		Correlations: []model.ContextCorrelationPolicy{
			{Name: "account", Selectors: []model.ContextSelector{{Source: "request", Location: "query", Name: "account"}}},
		},
	}
	if _, err := NewBuilder(reader).BuildContext(stdcontext.Background(), "proj", request); !errors.Is(err, ErrCorrelationKeyMissing) {
		t.Fatalf("err = %v, want ErrCorrelationKeyMissing", err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, policy := range []model.ContextCorrelationPolicy{
		{Name: "bad name", Selectors: []model.ContextSelector{{Source: "request", Location: "query", Name: "account"}}},
		{Name: "missing-selectors"},
		{Name: "bad-source", Selectors: []model.ContextSelector{{Source: "other", Location: "query", Name: "account"}}},
		{Name: "bad-location", Selectors: []model.ContextSelector{{Source: "request", Location: "cookie", Name: "x"}}},
		{Name: "query-response", Selectors: []model.ContextSelector{{Source: "response", Location: "query", Name: "x"}}},
		{Name: "bad-path", Selectors: []model.ContextSelector{{Source: "request", Location: "json", Path: "..x"}}},
		{Name: "empty-name", Selectors: []model.ContextSelector{{Source: "request", Location: "header"}}},
	} {
		req := model.ContextRequest{Correlations: []model.ContextCorrelationPolicy{policy}}
		if _, err := NewBuilder(reader, WithCorrelationKey(key)).BuildContext(stdcontext.Background(), "proj", req); !errors.Is(err, model.ErrInvalidArgument) {
			t.Fatalf("policy %q: err = %v, want invalid argument", policy.Name, err)
		}
	}
}

func TestCorrelationOmissionsAndBudget(t *testing.T) {
	reader := newFakeReader()
	c := completeCapture("cap1", 1, "GET", "https://example.test/one")
	reader.captures = append(reader.captures, c)
	c2 := completeCapture("cap2", 2, "GET", "https://example.test/two?account=alpha")
	reader.captures = append(reader.captures, c2)
	key := []byte("0123456789abcdef0123456789abcdef")
	builder := NewBuilder(reader, WithDefaultMaxBytes(1<<20), WithCorrelationKey(key))
	pack, err := builder.BuildContext(stdcontext.Background(), "proj", model.ContextRequest{
		Correlations: []model.ContextCorrelationPolicy{
			{Name: "account", Selectors: []model.ContextSelector{{Source: "request", Location: "query", Name: "account"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Correlations) != 1 || len(pack.Correlations[0].Groups) != 1 {
		t.Fatalf("correlations = %+v", pack.Correlations)
	}
	foundMissing := false
	for _, omission := range pack.Omissions {
		if omission.Kind == model.OmissionKindCorrelations && omission.Reason == model.OmissionReasonMissing {
			foundMissing = true
		}
	}
	if !foundMissing {
		t.Fatalf("expected correlations missing omission, got %+v", pack.Omissions)
	}
	// A very small budget must fail closed or reduce without exceeding it.
	small, err := builder.BuildContext(stdcontext.Background(), "proj", model.ContextRequest{
		MaxBytes: 300,
		Correlations: []model.ContextCorrelationPolicy{
			{Name: "account", Selectors: []model.ContextSelector{{Source: "request", Location: "query", Name: "account"}}},
		},
	})
	if err == nil && small.Budget.Bytes > small.Budget.MaxBytes {
		t.Fatalf("pack exceeded budget: %+v", small.Budget)
	}
}
