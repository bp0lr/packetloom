package context

import (
	"strings"
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func TestRedactCaptureSanitizesErrorURL(t *testing.T) {
	capture := model.Capture{
		Error: &model.CaptureError{
			Kind:    model.CaptureErrorKindProtocol,
			Message: `Get "https://example.test/reset?token=topsecret": malformed HTTP response`,
		},
	}
	redacted := RedactCapture(capture)
	if redacted.Error == nil {
		t.Fatal("error lost")
	}
	if strings.Contains(redacted.Error.Message, "topsecret") || strings.Contains(redacted.Error.Message, "/reset") {
		t.Fatalf("redacted capture leaked error URL: %q", redacted.Error.Message)
	}
}

func TestRedactCaptureRedactsBodyMetadata(t *testing.T) {
	capture := model.Capture{
		Request: model.Request{Message: model.Message{
			Body: &model.BodyRef{ContentType: "Bearer topsecret-body-type"},
		}},
		Response: &model.Response{Message: model.Message{
			Body: &model.BodyRef{ContentType: "https://user:pass@example.test/cb?token=secret"},
		}},
	}
	redacted := RedactCapture(capture)
	if redacted.Request.Body == nil || strings.Contains(redacted.Request.Body.ContentType, "topsecret") ||
		!strings.Contains(redacted.Request.Body.ContentType, RedactionMarker) {
		t.Fatalf("request body content type not redacted: %+v", redacted.Request.Body)
	}
	if redacted.Response == nil || redacted.Response.Body == nil {
		t.Fatal("response body metadata lost")
	}
	ct := redacted.Response.Body.ContentType
	if strings.Contains(ct, "pass") || strings.Contains(ct, "secret") || !strings.Contains(ct, "%5BREDACTED%5D") {
		t.Fatalf("response body content type leaked: %q", ct)
	}
	if capture.Request.Body.ContentType != "Bearer topsecret-body-type" {
		t.Fatal("RedactCapture mutated the input capture")
	}
}
