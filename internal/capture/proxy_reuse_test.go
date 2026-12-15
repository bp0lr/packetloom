package capture

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/config"
)

type reuseTestAuthenticator struct{}

func (reuseTestAuthenticator) AuthenticateProxy(string) (config.Principal, error) {
	return config.Principal{
		AgentID:     "agent-a",
		ProjectID:   "proj",
		Permissions: config.PermissionCapture,
	}, nil
}

// TestHTTPProxyReusedConnectionTargetsEachAuthority reproduces a keep-alive
// client connection to the proxy that requests two different upstreams. Both
// requests must be authorized and pinned to their own destination; the second
// one must not reuse the previous upstream connection or be closed early.
func TestHTTPProxyReusedConnectionTargetsEachAuthority(t *testing.T) {
	var firstHits, secondHits atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHits.Add(1)
		fmt.Fprint(w, "upstream-one:"+r.Host)
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHits.Add(1)
		fmt.Fprint(w, "upstream-two:"+r.Host)
	}))
	defer second.Close()

	proxyAddr := reserveTestAddr(t)
	m, err := New(Options{
		ProxyAddr: proxyAddr,
		DataDir:   t.TempDir(),
		Limits: config.Limits{
			MaxConcurrentCaptures: 8,
			AdmissionQueue:        8,
			MaxBodyBytes:          1 << 20,
			MaxWSMessageBytes:     1 << 20,
		},
		Projects:      []config.Project{{ID: "proj", AllowPrivate: true}},
		Authenticator: reuseTestAuthenticator{},
		Store:         &fakeStore{},
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DialTimeout:   2 * time.Second,
		StoreTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := m.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	defer func() { _ = m.Shutdown(shutdownCtx) }()
	waitTestProxyReady(t, proxyAddr)

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)

	firstAddr := first.Listener.Addr().String()
	secondAddr := second.Listener.Addr().String()
	if body := proxyRequestOnConn(t, conn, reader, firstAddr, "/one"); !strings.HasPrefix(body, "upstream-one:") {
		t.Fatalf("first request reached the wrong upstream: %q", body)
	}
	// The same TCP connection to the proxy is still open: the second request
	// must authorize, resolve and pin the new destination without closing the
	// client.
	if body := proxyRequestOnConn(t, conn, reader, secondAddr, "/two"); !strings.HasPrefix(body, "upstream-two:") {
		t.Fatalf("reused proxy connection was not re-pinned to the new authority: %q", body)
	}
	// A third request proves the authority change did not close the client
	// side: if Close() had been called on the previous ServerConn, CloseRead
	// would only break on this read.
	if body := proxyRequestOnConn(t, conn, reader, firstAddr, "/three"); !strings.HasPrefix(body, "upstream-one:") {
		t.Fatalf("client connection did not survive the authority change: %q", body)
	}

	if got := firstHits.Load(); got != 2 {
		t.Fatalf("first upstream hits = %d, want 2", got)
	}
	if got := secondHits.Load(); got != 1 {
		t.Fatalf("second upstream hits = %d, want 1 (previous upstream must not receive it)", got)
	}
}

func reserveTestAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve proxy address: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release proxy address: %v", err)
	}
	return addr
}

func waitTestProxyReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy %s not ready: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func proxyRequestOnConn(t *testing.T, conn net.Conn, reader *bufio.Reader, authority, path string) string {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	request := "GET http://" + authority + path + " HTTP/1.1\r\n" +
		"Host: " + authority + "\r\n" +
		"Proxy-Authorization: Basic cmV1c2UtdGVzdA==\r\n" +
		"Connection: keep-alive\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write request to %s: %v", authority, err)
	}
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read response from %s: %v", authority, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read body from %s: %v", authority, err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status from %s = %d, body=%q", authority, response.StatusCode, body)
	}
	return string(body)
}
