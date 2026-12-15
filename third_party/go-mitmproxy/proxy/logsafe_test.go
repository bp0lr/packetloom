package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	logrus "github.com/sirupsen/logrus"
)

func TestSafeLogURLDropsSecretsWithoutMutation(t *testing.T) {
	u, err := url.Parse("http://user:pass@example.test:8080/secret/reset/path?token=abcdef#frag")
	handleError(t, err)
	before := u.String()

	got := safeLogURL(u)
	if got != "http://example.test:8080" {
		t.Fatalf("safeLogURL=%q, want scheme://host", got)
	}
	if u.String() != before {
		t.Fatalf("safeLogURL mutated the URL: %q", u.String())
	}

	if got := safeLogURL(nil); got != "" {
		t.Fatalf("safeLogURL(nil)=%q, want empty", got)
	}
	if got := safeLogDestination("ws", "fixture.test:8080"); got != "ws://fixture.test:8080" {
		t.Fatalf("safeLogDestination=%q", got)
	}
	if got := safeLogDestination("", "fixture.test:8080"); got != "fixture.test:8080" {
		t.Fatalf("safeLogDestination without scheme=%q", got)
	}
}

func TestSafeLogErrorDropsURLSecretsAndCloseText(t *testing.T) {
	urlErr := &url.Error{
		Op:  "Get",
		URL: "http://user:pass@example.test:8080/secret/reset?token=abcdef#frag",
		Err: errors.New("connection refused"),
	}
	got := safeLogError(fmt.Errorf("forward failed: %w", urlErr))
	for _, secret := range []string{"user", "pass", "secret", "reset", "token", "abcdef", "frag", "?", "#", "@"} {
		if strings.Contains(got, secret) {
			t.Fatalf("sanitized error leaked %q: %q", secret, got)
		}
	}
	for _, want := range []string{"Get", "http://example.test:8080", "connection refused"} {
		if !strings.Contains(got, want) {
			t.Fatalf("sanitized error lost %q: %q", want, got)
		}
	}

	inner := &url.Error{
		Op:  "dial",
		URL: "http://inner.test:993/private?q=hidden",
		Err: errors.New("connect: connection refused"),
	}
	nested := safeLogError(&url.Error{
		Op:  "Get",
		URL: "http://outer.test:8080/path?secret=1",
		Err: inner,
	})
	for _, want := range []string{"Get", "http://outer.test:8080", "dial", "http://inner.test:993", "connect: connection refused"} {
		if !strings.Contains(nested, want) {
			t.Fatalf("nested sanitized error lost %q: %q", want, nested)
		}
	}
	if strings.Contains(nested, "secret") || strings.Contains(nested, "/path") || strings.Contains(nested, "hidden") {
		t.Fatalf("nested sanitized error leaked URL components: %q", nested)
	}

	closeErr := &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "secret-close-text"}
	closeLog := safeLogError(fmt.Errorf("read: %w", closeErr))
	if !strings.Contains(closeLog, "websocket close 1000") {
		t.Fatalf("close code lost: %q", closeLog)
	}
	if strings.Contains(closeLog, "secret-close-text") {
		t.Fatalf("Close text leaked: %q", closeLog)
	}

	plain := errors.New("unexpected io.EOF while reading body")
	if got := safeLogError(plain); got != plain.Error() {
		t.Fatalf("non-URL error changed: %q", got)
	}
	if got := safeLogError(nil); got != "" {
		t.Fatalf("nil error=%q", got)
	}
}

// TestLogErrConsumerRedaction exercises the real logrus consumer path: a
// wrapped URL error must reach the log at its original level without any
// URL secrets, while keeping the operation, destination and IO cause.
func TestLogErrConsumerRedaction(t *testing.T) {
	logger := logrus.New()
	var buf bytes.Buffer
	logger.SetOutput(&buf)
	logger.SetLevel(logrus.DebugLevel)
	logger.SetFormatter(&logrus.TextFormatter{
		DisableTimestamp: true,
		DisableColors:    true,
	})
	entry := logger.WithField("in", "Proxy.attacker.attack")

	urlErr := &url.Error{
		Op:  "Get",
		URL: "http://user:pass@fixture.test:8080/secret/reset?token=canary#frag",
		Err: errors.New("connect: connection refused"),
	}
	logErr(entry, fmt.Errorf("forward failed: %w", urlErr))

	out := buf.String()
	if out == "" {
		t.Fatal("logErr produced no log output")
	}
	for _, secret := range []string{"user", "pass", "secret", "reset", "token", "canary", "frag", "?", "#", "@"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log leaked %q: %q", secret, out)
		}
	}
	for _, want := range []string{"Get", "http://fixture.test:8080", "connection refused"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lost %q: %q", want, out)
		}
	}
}
