package proxy

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const (
	testWSSubprotocol = "chat.v2"
	testWSAuthHeader  = "Bearer ws-secret"
	testWSCookie      = "sid=abc123"
	testWSRequestID   = "rid-ws-headers"
	testWSOrigin      = "http://origin.test"
)

type wsHandshakeCapture struct {
	mu       sync.Mutex
	headers  http.Header
	protocol string
	failure  string
}

func (c *wsHandshakeCapture) record(h http.Header, protocol, failure string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.headers = h.Clone()
	c.protocol = protocol
	c.failure = failure
}

func (c *wsHandshakeCapture) snapshot() (http.Header, string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.headers.Clone(), c.protocol, c.failure
}

// newWSHandshakeUpstream requires the application headers and negotiates
// exclusively testWSSubprotocol (if the client offered it).
func newWSHandshakeUpstream(capture *wsHandshakeCapture) http.Handler {
	upgrader := websocket.Upgrader{
		CheckOrigin: func(*http.Request) bool { return true },
		// The server supports chat.v2; the proxy must offer what the client
		// requested and return only the selection.
		Subprotocols: []string{testWSSubprotocol},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != testWSAuthHeader ||
			r.Header.Get("Cookie") != testWSCookie ||
			r.Header.Get("X-Lab-Request-Id") != testWSRequestID ||
			r.Header.Get("Origin") != testWSOrigin {
			capture.record(r.Header, "", "missing application headers")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("Proxy-Authorization"); got != "" {
			capture.record(r.Header, "", "proxy credentials leaked upstream: "+got)
			http.Error(w, "proxy credentials leaked", http.StatusBadRequest)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			capture.record(r.Header, "", err.Error())
			return
		}
		defer conn.Close()
		capture.record(r.Header, conn.Subprotocol(), "")

		for {
			messageType, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(messageType, data); err != nil {
				return
			}
		}
	})
}

// TestWebSocketHandshakeForwardsHeadersAndNegotiatesSubprotocol covers the
// real ws:// via CONNECT and wss:// path: the client's application headers
// reach the upstream, Proxy-Authorization does not, and the subprotocol the
// client sees is exactly the one chosen by the upstream.
func TestWebSocketHandshakeForwardsHeadersAndNegotiatesSubprotocol(t *testing.T) {
	tests := []struct {
		name         string
		proxyAddr    string
		tlsUpstream  bool
		targetScheme string
	}{
		{name: "ws plain via CONNECT", proxyAddr: ":29077", targetScheme: "ws"},
		{name: "wss via CONNECT", proxyAddr: ":29078", tlsUpstream: true, targetScheme: "wss"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture := &wsHandshakeCapture{}
			handler := newWSHandshakeUpstream(capture)
			var upstream *httptest.Server
			if tt.tlsUpstream {
				upstream = httptest.NewTLSServer(handler)
			} else {
				upstream = httptest.NewServer(handler)
			}
			defer upstream.Close()

			opts := &Options{Addr: tt.proxyAddr}
			if tt.tlsUpstream {
				opts.SslInsecure = true // test upstream certificate
			}
			p, err := NewProxy(opts)
			handleError(t, err)
			go p.Start()
			defer p.Close()
			time.Sleep(100 * time.Millisecond)

			proxyURL, err := url.Parse("http://127.0.0.1" + tt.proxyAddr)
			handleError(t, err)
			dialer := &websocket.Dialer{
				Proxy:            http.ProxyURL(proxyURL),
				HandshakeTimeout: 5 * time.Second,
				Subprotocols:     []string{"chat.v1", testWSSubprotocol},
			}
			if tt.tlsUpstream {
				// The client trusts Packetloom's CA (MITM), not the test
				// upstream's.
				dialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			}

			host := strings.TrimPrefix(strings.TrimPrefix(upstream.URL, "https://"), "http://")
			target := tt.targetScheme + "://" + host + "/ws"
			headers := http.Header{
				"Authorization":       {testWSAuthHeader},
				"Cookie":              {testWSCookie},
				"X-Lab-Request-Id":    {testWSRequestID},
				"Origin":              {testWSOrigin},
				"Proxy-Authorization": {"Basic must-not-leak"},
			}
			conn, resp, err := dialer.Dial(target, headers)
			if err != nil {
				t.Fatalf("dial %s via proxy: %v (response %v)", tt.targetScheme, err, resp)
			}
			defer conn.Close()

			if got := conn.Subprotocol(); got != testWSSubprotocol {
				t.Fatalf("client subprotocol=%q, want %q", got, testWSSubprotocol)
			}

			if err := conn.WriteMessage(websocket.TextMessage, []byte("headers-ok")); err != nil {
				t.Fatalf("write: %v", err)
			}
			if _, msg, err := conn.ReadMessage(); err != nil || string(msg) != "headers-ok" {
				t.Fatalf("echo msg=%q err=%v", msg, err)
			}

			gotHeaders, protocol, failure := capture.snapshot()
			if failure != "" {
				t.Fatalf("upstream handshake failed: %s", failure)
			}
			if protocol != testWSSubprotocol {
				t.Fatalf("upstream selected subprotocol=%q, want %q", protocol, testWSSubprotocol)
			}
			for name, want := range map[string]string{
				"Authorization":    testWSAuthHeader,
				"Cookie":           testWSCookie,
				"X-Lab-Request-Id": testWSRequestID,
				"Origin":           testWSOrigin,
			} {
				if got := gotHeaders.Get(name); got != want {
					t.Fatalf("upstream header %s=%q, want %q", name, got, want)
				}
			}
			if got := gotHeaders.Get("Proxy-Authorization"); got != "" {
				t.Fatalf("Proxy-Authorization leaked upstream: %q", got)
			}
		})
	}
}
