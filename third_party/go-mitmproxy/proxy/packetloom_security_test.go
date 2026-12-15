package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCloneHeaderStripsInternalAndProxyHeaders(t *testing.T) {
	in := http.Header{
		"X-Packetloom-Action-Id":  {"internal"},
		"X-Packetloom-Capture-Id": {"spoofed"},
		"Proxy-Authorization":     {"Basic secret"},
		"Proxy-Connection":        {"keep-alive"},
		"Host":                    {"evil.example"},
		"Authorization":           {"Bearer app-token"},
	}
	out := cloneHeaderWithoutWSHandshake(in)
	for _, forbidden := range []string{"X-Packetloom-Action-Id", "X-Packetloom-Capture-Id", "Proxy-Authorization", "Proxy-Connection", "Host"} {
		if got := out.Get(forbidden); got != "" {
			t.Fatalf("%s leaked upstream: %q", forbidden, got)
		}
	}
	if got := out.Get("Authorization"); got != "Bearer app-token" {
		t.Fatalf("application header lost: %q", got)
	}
}

func TestWriteHandshakeRejectionFiltersInternalHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	upstream := &http.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"X-Packetloom-Capture-Id": {"spoofed"},
			"X-Upstream":              {"value"},
		},
		Body: io.NopCloser(strings.NewReader("rejected")),
	}
	writeHandshakeRejection(rec, upstream)
	if got := rec.Header().Get("X-Packetloom-Capture-Id"); got != "" {
		t.Fatalf("internal header leaked in rejection: %q", got)
	}
	if got := rec.Header().Get("X-Upstream"); got != "value" {
		t.Fatalf("upstream header lost: %q", got)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestSameWSHostPort(t *testing.T) {
	cases := []struct {
		client string
		tunnel string
		want   bool
	}{
		{"example.test:80", "example.test:80", true},
		{"EXAMPLE.test", "example.test:80", true},
		{"example.test:81", "example.test:80", false},
		{"other.test:80", "example.test:80", false},
		{"[::1]:80", "[::1]:80", true},
	}
	for _, tc := range cases {
		if got := sameWSHostPort(tc.client, tc.tunnel, "80"); got != tc.want {
			t.Fatalf("sameWSHostPort(%q,%q) = %v, want %v", tc.client, tc.tunnel, got, tc.want)
		}
	}
}
