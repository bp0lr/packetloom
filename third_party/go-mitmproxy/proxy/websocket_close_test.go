package proxy

import (
	"bytes"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestClassifyWebSocketReadErrorCloseSemantics pins close semantics:
// an empty Close (1005, synthesized by gorilla) and normal closes are
// clean terminations; 1006 and the read limit remain errors.
func TestClassifyWebSocketReadErrorCloseSemantics(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantCode   int
		wantReason string
		wantErr    bool
	}{
		{"normal close", &websocket.CloseError{Code: websocket.CloseNormalClosure}, websocket.CloseNormalClosure, "closed", false},
		{"going away", &websocket.CloseError{Code: websocket.CloseGoingAway}, websocket.CloseGoingAway, "closed", false},
		{"empty close", &websocket.CloseError{Code: websocket.CloseNoStatusReceived}, websocket.CloseNoStatusReceived, "closed", false},
		{"abnormal close", &websocket.CloseError{Code: websocket.CloseAbnormalClosure, Text: "unexpected EOF"}, websocket.CloseAbnormalClosure, "peer_error", true},
		{"read limit", websocket.ErrReadLimit, websocket.CloseMessageTooBig, "message_too_big", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, reason, err := classifyWebSocketReadError(tt.err)
			if code != tt.wantCode || reason != tt.wantReason || (err != nil) != tt.wantErr {
				t.Fatalf("got code=%d reason=%q err=%v; want code=%d reason=%q wantErr=%v",
					code, reason, err, tt.wantCode, tt.wantReason, tt.wantErr)
			}
		})
	}
}

type wsEvent struct {
	messageType int
	fromClient  bool
	content     []byte
	sequence    uint64
	at          time.Time
}

type wsTerminalAddon struct {
	BaseAddon

	mu       sync.Mutex
	ended    chan struct{}
	started  int
	messages int
	events   []wsEvent
	code     int
	reason   string
	err      error
}

func newWSTerminalAddon() *wsTerminalAddon {
	return &wsTerminalAddon{ended: make(chan struct{})}
}

func (a *wsTerminalAddon) WebSocketStart(*Flow) {
	a.mu.Lock()
	a.started++
	a.mu.Unlock()
}

func (a *wsTerminalAddon) WebSocketMessageEvent(_ *Flow, msg *WebSocketMessage) {
	if msg == nil {
		return
	}
	a.mu.Lock()
	a.messages++
	a.events = append(a.events, wsEvent{
		messageType: msg.Type,
		fromClient:  msg.FromClient,
		content:     append([]byte(nil), msg.Content...),
		sequence:    msg.Sequence,
		at:          msg.Timestamp,
	})
	a.mu.Unlock()
}

func (a *wsTerminalAddon) WebSocketEnd(f *Flow) {
	a.mu.Lock()
	if f.WebSocket != nil {
		a.code = f.WebSocket.CloseCode
		a.reason = f.WebSocket.CloseReason
		a.err = f.WebSocket.Err
	}
	a.mu.Unlock()
	select {
	case <-a.ended:
	default:
		close(a.ended)
	}
}

func (a *wsTerminalAddon) snapshotEvents() []wsEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]wsEvent, len(a.events))
	copy(out, a.events)
	return out
}

func findCloseEvent(events []wsEvent) (wsEvent, bool) {
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].messageType == websocket.CloseMessage {
			return events[i], true
		}
	}
	return wsEvent{}, false
}

func waitWSEnd(t *testing.T, addon *wsTerminalAddon) {
	t.Helper()
	select {
	case <-addon.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("WebSocketEnd not observed")
	}
}

func startWSProxyWithAddon(t *testing.T, addr string) (*Proxy, *wsTerminalAddon) {
	t.Helper()
	p, err := NewProxy(&Options{Addr: addr})
	handleError(t, err)
	addon := newWSTerminalAddon()
	p.AddAddon(addon)
	go p.Start()
	t.Cleanup(func() { _ = p.Close() })
	time.Sleep(100 * time.Millisecond)
	return p, addon
}

func dialWSViaProxy(t *testing.T, addr, target string, header http.Header) *websocket.Conn {
	t.Helper()
	proxyURL, err := url.Parse("http://127.0.0.1" + addr)
	handleError(t, err)
	dialer := &websocket.Dialer{
		Proxy:            http.ProxyURL(proxyURL),
		HandshakeTimeout: 5 * time.Second,
	}
	conn, resp, err := dialer.Dial(target, header)
	if err != nil {
		t.Fatalf("dial %s via proxy: %v (response %v)", target, err, resp)
	}
	return conn
}

// TestWebSocketEmptyCloseTerminalState exercises a real WS through the proxy
// and verifies that an empty Close frame (1005) is a clean terminal state, not
// a dial failure. An abrupt close (1006) is covered in the classification table.
func TestWebSocketEmptyCloseTerminalState(t *testing.T) {
	wsServer := testWebSocketServer(t, testEchoWebSocketHandler(t))
	defer wsServer.Close()

	wsURL, err := url.Parse(wsServer.URL)
	handleError(t, err)

	p, err := NewProxy(&Options{Addr: ":29079"})
	handleError(t, err)

	addon := newWSTerminalAddon()
	p.AddAddon(addon)

	go p.Start()
	defer p.Close()
	time.Sleep(100 * time.Millisecond)

	proxyURL, err := url.Parse("http://127.0.0.1:29079")
	handleError(t, err)
	dialer := &websocket.Dialer{
		Proxy:            http.ProxyURL(proxyURL),
		HandshakeTimeout: 5 * time.Second,
	}

	conn, resp, err := dialer.Dial("ws://"+wsURL.Host+"/ws", nil)
	if err != nil {
		t.Fatalf("dial WS via proxy: %v (response %v)", err, resp)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatalf("write message: %v", err)
	}
	if _, msg, err := conn.ReadMessage(); err != nil || string(msg) != "hello" {
		t.Fatalf("echo: msg=%q err=%v", msg, err)
	}

	// Close without a status payload: the pair synthesizes 1005.
	if err := conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNoStatusReceived, "")); err != nil {
		t.Fatalf("write empty close: %v", err)
	}

	waitWSEnd(t, addon)

	addon.mu.Lock()
	started := addon.started
	messages := addon.messages
	code := addon.code
	reason := addon.reason
	closeErr := addon.err
	addon.mu.Unlock()

	if started != 1 {
		t.Fatalf("WebSocketStart count=%d, want 1", started)
	}
	if messages < 2 {
		t.Fatalf("messages=%d, want at least data + close", messages)
	}
	if code != websocket.CloseNoStatusReceived {
		t.Fatalf("close code=%d, want %d", code, websocket.CloseNoStatusReceived)
	}
	if reason != "closed" {
		t.Fatalf("close reason=%q, want %q", reason, "closed")
	}
	if closeErr != nil {
		t.Fatalf("empty close must not report an error, got %v", closeErr)
	}

	events := addon.snapshotEvents()
	closeEvent, ok := findCloseEvent(events)
	if !ok {
		t.Fatal("empty Close frame was not observed as a close event")
	}
	if !closeEvent.fromClient {
		t.Fatal("client Close must be client_to_server")
	}
	if len(closeEvent.content) != 0 {
		t.Fatalf("empty Close payload length=%d, want 0", len(closeEvent.content))
	}
	lastData := -1
	for i, event := range events {
		if event.messageType != websocket.CloseMessage {
			lastData = i
		}
	}
	if lastData < 0 || closeEvent.sequence <= events[lastData].sequence {
		t.Fatalf("close event sequence=%d must follow data sequence=%d", closeEvent.sequence, events[lastData].sequence)
	}
}

// TestWebSocketObservedCloseEvents covers observed real Close frames: empty
// payload (1005), payload with code+text, both directions, and that an abrupt
// disconnect without a Close frame does not invent an event.
func TestWebSocketObservedCloseEvents(t *testing.T) {
	t.Run("client normal close carries code and text", func(t *testing.T) {
		wsServer := testWebSocketServer(t, testEchoWebSocketHandler(t))
		defer wsServer.Close()
		wsURL, err := url.Parse(wsServer.URL)
		handleError(t, err)

		_, addon := startWSProxyWithAddon(t, ":29076")
		conn := dialWSViaProxy(t, ":29076", "ws://"+wsURL.Host+"/ws", nil)
		defer conn.Close()

		if err := conn.WriteMessage(websocket.TextMessage, []byte("x")); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Fatalf("echo: %v", err)
		}
		if err := conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye")); err != nil {
			t.Fatalf("write close: %v", err)
		}
		waitWSEnd(t, addon)

		events := addon.snapshotEvents()
		closeEvent, ok := findCloseEvent(events)
		if !ok {
			t.Fatal("client Close not observed")
		}
		if !closeEvent.fromClient {
			t.Fatal("client Close must be client_to_server")
		}
		want := append([]byte{0x03, 0xE8}, []byte("bye")...)
		if !bytes.Equal(closeEvent.content, want) {
			t.Fatalf("close payload=%x, want %x", closeEvent.content, want)
		}
		var dataSequence uint64
		for _, event := range events {
			if event.messageType != websocket.CloseMessage {
				dataSequence = event.sequence
			}
		}
		if closeEvent.sequence <= dataSequence {
			t.Fatalf("close sequence=%d must follow data sequence=%d", closeEvent.sequence, dataSequence)
		}
	})

	t.Run("server close is server_to_client", func(t *testing.T) {
		wsServer := testWebSocketServer(t, func(conn *websocket.Conn) {
			defer conn.Close()
			_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "srv"))
			_, _, _ = conn.ReadMessage()
		})
		defer wsServer.Close()
		wsURL, err := url.Parse(wsServer.URL)
		handleError(t, err)

		_, addon := startWSProxyWithAddon(t, ":29075")
		conn := dialWSViaProxy(t, ":29075", "ws://"+wsURL.Host+"/ws", nil)
		defer conn.Close()

		if _, _, err := conn.ReadMessage(); err == nil {
			t.Fatal("expected a Close error from the server")
		}
		waitWSEnd(t, addon)

		closeEvent, ok := findCloseEvent(addon.snapshotEvents())
		if !ok {
			t.Fatal("server Close not observed")
		}
		if closeEvent.fromClient {
			t.Fatal("server Close must be server_to_client")
		}
		want := append([]byte{0x03, 0xE8}, []byte("srv")...)
		if !bytes.Equal(closeEvent.content, want) {
			t.Fatalf("close payload=%x, want %x", closeEvent.content, want)
		}
	})

	t.Run("abrupt upstream does not invent close", func(t *testing.T) {
		wsServer := testWebSocketServer(t, func(conn *websocket.Conn) {
			// Let the client↔proxy handshake complete before the disconnect
			// without a Close frame.
			time.Sleep(50 * time.Millisecond)
			_ = conn.UnderlyingConn().Close()
		})
		defer wsServer.Close()
		wsURL, err := url.Parse(wsServer.URL)
		handleError(t, err)

		_, addon := startWSProxyWithAddon(t, ":29074")
		conn := dialWSViaProxy(t, ":29074", "ws://"+wsURL.Host+"/ws", nil)
		defer conn.Close()

		_, _, _ = conn.ReadMessage() // abrupt disconnect: expected error
		waitWSEnd(t, addon)

		if _, ok := findCloseEvent(addon.snapshotEvents()); ok {
			t.Fatal("abrupt close must not synthesize a Close event")
		}
		addon.mu.Lock()
		code, closeErr := addon.code, addon.err
		addon.mu.Unlock()
		if code != websocket.CloseAbnormalClosure {
			t.Fatalf("abrupt close code=%d, want %d", code, websocket.CloseAbnormalClosure)
		}
		if closeErr == nil {
			t.Fatal("abrupt close must report an error terminal")
		}
	})
}
