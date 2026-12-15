package capture

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/config"
)

func TestUnlimitedAdmissionLimiterIsNoOp(t *testing.T) {
	l := newLimiter(0, 0, time.Second)
	for i := 0; i < 100; i++ {
		if err := l.acquire(context.Background()); err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
		l.release()
	}
}

func TestNetworkGuardAllowedClientsWithAuthOff(t *testing.T) {
	prefixes, err := config.ParseClientCIDRs([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{opts: Options{
		Features:       config.FeatureCore | config.FeatureNetworkGuard,
		AllowedClients: prefixes,
	}}
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	req.RemoteAddr = "198.51.100.4:1234"
	ok, err := m.authenticate(nil, req)
	if ok || err == nil {
		t.Fatalf("authenticate disallowed client with auth OFF = %v, %v; want rejection", ok, err)
	}
}

func TestSanitizeTunnelHeadersStripsProxyAndInternalHeaders(t *testing.T) {
	h := http.Header{
		"Proxy-Authorization": {"Basic c2Vzc2lvbjpzZWNyZXQ="},
		"Proxy-Connection":    {"keep-alive"},
		"X-Packetloom-Agent":  {"spoof"},
		"X-Test":              {"ok"},
	}
	raw := sanitizeTunnelHeaders(h)
	if h.Get("Proxy-Authorization") != "" || h.Get("Proxy-Connection") != "" || h.Get("X-Packetloom-Agent") != "" {
		t.Fatalf("sensitive headers remain: %v", h)
	}
	if h.Get("X-Test") != "ok" {
		t.Fatalf("ordinary header removed: %v", h)
	}
	if raw.agent != "spoof" {
		t.Fatalf("internal extraction lost value: %+v", raw)
	}
}
