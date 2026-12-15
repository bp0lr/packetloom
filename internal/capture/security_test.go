package capture

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestSafeErrorStripsURLSecrets(t *testing.T) {
	err := &url.Error{
		Op:  "Get",
		URL: "https://example.test/reset?token=topsecret",
		Err: errors.New("malformed HTTP response"),
	}
	msg := safeError(err)
	if strings.Contains(msg, "topsecret") || strings.Contains(msg, "/reset") {
		t.Fatalf("safeError leaked URL detail: %q", msg)
	}
	if !strings.Contains(msg, "https://example.test") {
		t.Fatalf("safeError dropped safe origin: %q", msg)
	}
}

func TestSafeErrorSanitizesURLsInMessage(t *testing.T) {
	msg := safeError(errors.New(`upstream https://example.test/path?token=topsecret closed`))
	if strings.Contains(msg, "topsecret") || strings.Contains(msg, "/path") {
		t.Fatalf("safeError leaked URL in message: %q", msg)
	}
}
