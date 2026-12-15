package context

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

// Tests in this package are semantic and consumer-visible: they verify that an
// exposed pack/header/URL does not leak secrets and that derivation is
// deterministic. Do not run them during editing batches.

func TestRedactHeadersKeepsOrderAndMasksSecrets(t *testing.T) {
	headers := []model.Header{
		{Name: "Host", Value: "api.example.test"},
		{Name: "Authorization", Value: "Bearer abc.def.ghi"},
		{Name: "X-Api-Key", Value: "k-123"},
		{Name: "Cookie", Value: "session=deadbeef; theme=dark"},
		{Name: "Set-Cookie", Value: "sid=abc; Path=/; HttpOnly; SameSite=Lax"},
		{Name: "Referer", Value: "https://user:pass@example.test/a?token=1&page=2#frag"},
		{Name: "Accept", Value: "application/json"},
		{Name: "X-Custom", Value: "visible"},
		{Name: "Authentication", Value: "Bearer authn-secret"},
		{Name: "X-Auth", Value: "Bearer xauth-secret"},
		{Name: "X-Custom-Basic", Value: "Basic dXNlcjpwYXNz"},
	}
	got := RedactHeaders(headers)
	if len(got) != len(headers) {
		t.Fatalf("header count changed: %d", len(got))
	}
	for index := range headers {
		if got[index].Name != headers[index].Name {
			t.Fatalf("header %d name changed: %q", index, got[index].Name)
		}
	}
	if got[1].Value != RedactionMarker || got[2].Value != RedactionMarker {
		t.Fatalf("authorization/api key not redacted: %#v", got)
	}
	if strings.Contains(got[3].Value, "deadbeef") || strings.Contains(got[3].Value, "dark") {
		t.Fatalf("cookie value leaked: %q", got[3].Value)
	}
	if !strings.Contains(got[3].Value, "session=") {
		t.Fatalf("cookie name lost: %q", got[3].Value)
	}
	if !strings.Contains(got[4].Value, "Path=/") || !strings.Contains(got[4].Value, "HttpOnly") {
		t.Fatalf("Set-Cookie attributes lost: %q", got[4].Value)
	}
	if strings.Contains(got[4].Value, "abc") {
		t.Fatalf("Set-Cookie value leaked: %q", got[4].Value)
	}
	referer, err := url.Parse(got[5].Value)
	if err != nil {
		t.Fatalf("redacted referer is not a URL: %v", err)
	}
	if referer.Query().Get("page") != "2" {
		t.Fatalf("non-secret query parameter lost: %q", got[5].Value)
	}
	if referer.Query().Get("token") == "1" || referer.Fragment == "frag" {
		t.Fatalf("secret query/fragment leaked: %q", got[5].Value)
	}
	if got[6].Value != "application/json" || got[7].Value != "visible" {
		t.Fatalf("non-sensitive headers changed: %#v", got)
	}
	for index, secret := range map[int]string{
		8:  "authn-secret",
		9:  "xauth-secret",
		10: "dXNlcjpwYXNz",
	} {
		if strings.Contains(got[index].Value, secret) {
			t.Fatalf("credential-valued header %q leaked: %q", got[index].Name, got[index].Value)
		}
	}
	if headers[1].Value != "Bearer abc.def.ghi" {
		t.Fatal("input headers were mutated")
	}
}

func TestRedactCookieHeaderMasksAttributeNamedCookies(t *testing.T) {
	cookie := RedactHeaderValue("Cookie", "sid=1; path=SECRET; domain=SECRET2; session=SECRET3")
	for _, secret := range []string{"SECRET", "SECRET2", "SECRET3"} {
		if strings.Contains(cookie, secret) {
			t.Fatalf("Cookie attribute-named value leaked: %q", cookie)
		}
	}
	if !strings.Contains(cookie, "sid=") || !strings.Contains(cookie, "path=") {
		t.Fatalf("cookie names lost: %q", cookie)
	}
	setCookie := RedactHeaderValue("Set-Cookie", "sid=1; Path=/; Domain=example.test; HttpOnly; SameSite=Lax")
	if strings.Contains(setCookie, "sid=1") {
		t.Fatalf("Set-Cookie value leaked: %q", setCookie)
	}
	for _, attribute := range []string{"Path=/", "Domain=example.test", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(setCookie, attribute) {
			t.Fatalf("Set-Cookie attribute %q lost: %q", attribute, setCookie)
		}
	}
}

func TestSensitiveNamesCoverIndexedAndMarkerForms(t *testing.T) {
	for _, name := range []string{
		"user[password]", "token[]", "password[0]", "SecretAccessKey",
		"password_confirmation", "passphrase", "userSession", "authentication",
		"user%5Bpassword%5D", "token%5B%5D",
	} {
		if !IsSensitiveName(name) {
			t.Fatalf("%q should be classified sensitive", name)
		}
	}
	for _, name := range []string{"monkey", "author", "code", "id"} {
		if IsSensitiveName(name) {
			t.Fatalf("%q should not be classified sensitive", name)
		}
	}
}

func TestRedactURLPreservesStructureAndMasksSecrets(t *testing.T) {
	raw := "https://user:secret@api.example.test:8443/items/42?token=abc&access_token=def&page=3&q=ok#section"
	redacted := RedactURL(raw)
	if strings.Contains(redacted, "secret") || strings.Contains(redacted, "abc") || strings.Contains(redacted, "def") {
		t.Fatalf("credential material leaked: %q", redacted)
	}
	parsed, err := url.Parse(redacted)
	if err != nil {
		t.Fatalf("parse redacted URL: %v", err)
	}
	if parsed.Scheme != "https" || parsed.Host != "api.example.test:8443" || parsed.Path != "/items/42" {
		t.Fatalf("URL structure changed: %q", redacted)
	}
	if parsed.Query().Get("page") != "3" || parsed.Query().Get("q") != "ok" {
		t.Fatalf("non-secret query changed: %q", redacted)
	}
	if parsed.Query().Get("token") != RedactionMarker || parsed.Query().Get("access_token") != RedactionMarker {
		t.Fatalf("sensitive query not redacted: %q", redacted)
	}
	if parsed.Fragment != RedactionMarker {
		t.Fatalf("fragment not redacted: %q", redacted)
	}
	if RedactURL(redacted) != redacted {
		t.Fatal("redaction is not idempotent for URLs")
	}
}

func TestRedactURLFailsClosedOnAmbiguousQuery(t *testing.T) {
	for _, raw := range []string{
		"https://api.test/cb?a=1;token=secret",
		"https://api.test/cb?bad%zz=secret",
	} {
		got := RedactURL(raw)
		if strings.Contains(got, "secret") {
			t.Fatalf("ambiguous query leaked: %q", got)
		}
		parsed, err := url.Parse(got)
		if err != nil || parsed.Host != "api.test" {
			t.Fatalf("redacted URL structure lost: %q (%v)", got, err)
		}
	}
}

func TestRedactQueryKeepsOrderAndDuplicates(t *testing.T) {
	input := "b=2&token=secret&b=3&api_key=abc&empty=&flag"
	got := RedactQuery(input)
	if strings.Contains(got, "secret") || strings.Contains(got, "abc") {
		t.Fatalf("secret leaked: %q", got)
	}
	if !strings.Contains(got, "b=2&") || !strings.Contains(got, "&b=3") || !strings.Contains(got, "flag") {
		t.Fatalf("order/duplicates changed: %q", got)
	}
}

func TestRedactQueryMasksIndexedAndMarkerNames(t *testing.T) {
	input := "user%5Bpassword%5D=hunter2&token%5B%5D=tokvalue&SecretAccessKey=accessvalue" +
		"&password_confirmation=confirmvalue&passphrase=phrasevalue&userSession=sessionvalue&safe=ok"
	got := RedactQuery(input)
	for _, secret := range []string{"hunter2", "tokvalue", "accessvalue", "confirmvalue", "phrasevalue", "sessionvalue"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked: %q", secret, got)
		}
	}
	if !strings.Contains(got, "safe=ok") {
		t.Fatalf("non-sensitive parameter lost: %q", got)
	}
}

func TestRedactQueryFailsClosedOnAmbiguousParts(t *testing.T) {
	semicolon := RedactQuery("a=1;token=secret&safe=ok")
	if strings.Contains(semicolon, "secret") {
		t.Fatalf("semicolon-separated secret leaked: %q", semicolon)
	}
	if !strings.Contains(semicolon, RedactionMarker) || !strings.Contains(semicolon, "safe=ok") {
		t.Fatalf("ambiguous part not redacted closed: %q", semicolon)
	}
	invalidEscape := RedactQuery("bad%zz=secret&safe=ok")
	if strings.Contains(invalidEscape, "secret") {
		t.Fatalf("invalid-escape secret leaked: %q", invalidEscape)
	}
	if !strings.Contains(invalidEscape, RedactionMarker) || !strings.Contains(invalidEscape, "safe=ok") {
		t.Fatalf("invalid escape not redacted closed: %q", invalidEscape)
	}
}

func TestRedactJSONBodyMasksNestedKeysDeterministically(t *testing.T) {
	input := []byte(`{"password":"p","nested":{"api_key":"k","ok":"v"},"list":[{"refresh_token":"r"}],"monkey":"kept","n":1,"user[password]":"bracket","SecretAccessKey":"secretaccess","password_confirmation":"confirm","passphrase":"phrase","userSession":"sess"}`)
	first, err := RedactJSONBody(input)
	if err != nil {
		t.Fatalf("redact json: %v", err)
	}
	second, err := RedactJSONBody(input)
	if err != nil {
		t.Fatalf("redact json (second): %v", err)
	}
	if string(first) != string(second) {
		t.Fatal("json redaction is not deterministic")
	}
	text := string(first)
	for _, secret := range []string{`"p"`, `"k"`, `"r"`, `"bracket"`, `"secretaccess"`, `"confirm"`, `"phrase"`, `"sess"`} {
		if strings.Contains(text, secret) {
			t.Fatalf("secret %s leaked: %s", secret, text)
		}
	}
	if !strings.Contains(text, `"monkey":"kept"`) || !strings.Contains(text, `"n":1`) {
		t.Fatalf("non-sensitive data lost: %s", text)
	}
	var decoded map[string]any
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatalf("redacted body is not JSON: %v", err)
	}
	if decoded["password"] != RedactionMarker {
		t.Fatalf("password marker missing: %v", decoded["password"])
	}
}

func TestRedactJSONBodyRejectsNonJSON(t *testing.T) {
	for _, input := range [][]byte{[]byte("not json"), []byte(`{"a":1} trailing`), nil} {
		if _, err := RedactJSONBody(input); err == nil {
			t.Fatalf("input %q should not be treated as redacted JSON", input)
		}
	}
}

func TestRedactCaptureKeepsBodyRefsAndMasksMetadata(t *testing.T) {
	body := &model.BodyRef{StoredSHA256: "abc", StoredBytes: 3, ObservedBytes: 3, ContentType: "application/json"}
	capture := model.Capture{
		ID: "c1", ProjectID: "p", Request: model.Request{
			Message: model.Message{
				Headers: []model.Header{{Name: "Authorization", Value: "Bearer secret"}},
				Body:    body,
			},
			Method: "GET",
			URL:    "https://user:pass@api.test/a?token=secret&x=1",
		},
		Response: &model.Response{
			Message: model.Message{Headers: []model.Header{{Name: "Set-Cookie", Value: "sid=secret; Path=/"}}},
			Status:  200,
		},
	}
	redacted := RedactCapture(capture)
	if strings.Contains(redacted.Request.URL, "secret") || strings.Contains(redacted.Request.URL, "pass@") {
		t.Fatalf("URL secrets leaked: %q", redacted.Request.URL)
	}
	if redacted.Request.Headers[0].Value != RedactionMarker {
		t.Fatalf("authorization leaked: %#v", redacted.Request.Headers)
	}
	if strings.Contains(redacted.Response.Headers[0].Value, "secret") {
		t.Fatalf("set-cookie leaked: %#v", redacted.Response.Headers)
	}
	if capture.Request.URL == redacted.Request.URL || capture.Response.Headers[0].Value == redacted.Response.Headers[0].Value {
		t.Fatal("RedactCapture mutated the input capture")
	}
	if redacted.Request.Body == nil || redacted.Request.Body.ContentType != body.ContentType ||
		redacted.Request.Body.StoredSHA256 != body.StoredSHA256 {
		t.Fatalf("BodyRef metadata changed for safe value: %+v", redacted.Request.Body)
	}
	if capture.Request.Body != body || body.ContentType != "application/json" {
		t.Fatal("RedactCapture mutated the input BodyRef")
	}
}

func TestRedactValueStringMasksURLCredentials(t *testing.T) {
	value, changed := RedactValueString("https://api.test/cb?token=secret&state=1")
	if !changed || strings.Contains(value, "secret") || !strings.Contains(value, "state=1") {
		t.Fatalf("URL value not sanitized: %q (changed=%v)", value, changed)
	}
	if value, changed := RedactValueString("plain"); changed || value != "plain" {
		t.Fatalf("plain value changed: %q", value)
	}
	if value, changed := RedactValueString("Bearer abc"); !changed || value != RedactionMarker {
		t.Fatalf("bearer value not redacted: %q", value)
	}
}

func TestRedactJSONValueMasksPrivateKeyAndAuthSchemes(t *testing.T) {
	value := map[string]any{
		"note":   "Bearer abc",
		"pem":    "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
		"normal": "safe",
	}
	redacted := RedactJSONValue(value).(map[string]any)
	if redacted["note"] != RedactionMarker || redacted["pem"] != RedactionMarker {
		t.Fatalf("credential-like strings leaked: %#v", redacted)
	}
	if redacted["normal"] != "safe" {
		t.Fatalf("non-secret string changed: %#v", redacted)
	}
	if value["note"] == RedactionMarker {
		t.Fatal("input map was mutated")
	}
}
