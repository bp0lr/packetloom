package context

import (
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func TestRedactionOffReturnsEverythingVerbatim(t *testing.T) {
	SetRedactionDisabled(true)
	t.Cleanup(func() { SetRedactionDisabled(false) })

	cookie := "sid=abc123; csrftoken=zzz"
	if got := RedactHeaderValue("Cookie", cookie); got != cookie {
		t.Fatalf("cookie redacted with redaction off: %q", got)
	}
	if got := RedactHeaderValue("Authorization", "Bearer x.y.z"); got != "Bearer x.y.z" {
		t.Fatalf("authorization redacted: %q", got)
	}
	u := "https://u:p@api.test/cb?token=t1&x=1#frag"
	if got := RedactURL(u); got != u {
		t.Fatalf("url redacted: %q", got)
	}
	if IsSensitiveName("password") {
		t.Fatal("IsSensitiveName must be false with redaction off")
	}
	if got := RedactJSONValue(map[string]any{"password": "hunter2"}).(map[string]any)["password"]; got != "hunter2" {
		t.Fatalf("json value redacted: %v", got)
	}
	if RedactionPolicy() != model.RedactionPolicyNone {
		t.Fatalf("policy = %q", RedactionPolicy())
	}
}
