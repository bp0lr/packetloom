package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
)

var wsHandshakeHeaders = map[string]struct{}{
	"Upgrade":                  {},
	"Connection":               {},
	"Sec-Websocket-Key":        {},
	"Sec-Websocket-Version":    {},
	"Sec-Websocket-Extensions": {},
	"Sec-Websocket-Protocol":   {},
}

func sameWSHostPort(clientHost, tunnelAddr, defaultPort string) bool {
	normalize := func(raw, fallbackPort string) (string, bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", false
		}
		host, port, err := net.SplitHostPort(raw)
		if err != nil {
			host = strings.Trim(raw, "[]")
			port = fallbackPort
		}
		if host == "" || port == "" {
			return "", false
		}
		return net.JoinHostPort(strings.ToLower(host), port), true
	}
	want, ok1 := normalize(tunnelAddr, defaultPort)
	got, ok2 := normalize(clientHost, defaultPort)
	return ok1 && ok2 && want == got
}

func cloneHeaderWithoutWSHandshake(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vals := range h {
		if _, skip := wsHandshakeHeaders[http.CanonicalHeaderKey(k)]; skip {
			continue
		}
		if strings.EqualFold(k, "Host") {
			continue
		}
		// Proxy credentials and Packetloom-internal headers are for this proxy
		// only; never forward them upstream.
		if strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "Proxy-Connection") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(k), "x-packetloom-") {
			continue
		}
		cloned := make([]string, len(vals))
		copy(cloned, vals)
		out[k] = cloned
	}
	return out
}

// newUpgradeRequest snapshots an upgrade request with an absolute URL so it can
// be exposed to capture hooks as WebSocketData.Handshake.
func newUpgradeRequest(req *http.Request, scheme string) *Request {
	u := *req.URL
	u.Scheme = scheme
	u.Host = req.Host
	return &Request{
		Method: req.Method,
		URL:    &u,
		Proto:  req.Proto,
		Header: req.Header,
	}
}

// cloneHeader deep-copies a multivalued header map.
func cloneHeader(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, vals := range h {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// requestedSubprotocols returns the subprotocols offered by the client, in
// client order, using the same parser as the Gorilla upgrader.
func requestedSubprotocols(h http.Header) []string {
	return websocket.Subprotocols(&http.Request{Header: h})
}

// upstreamSubprotocol validates the protocol selected by the upstream against
// the client's offer and returns the single value to echo to the client (nil
// when the upstream selected none). Selecting a protocol the client did not
// offer is a protocol violation: it is rejected instead of relaying a
// different negotiation on each side.
func upstreamSubprotocol(offered []string, selected string) ([]string, error) {
	if selected == "" {
		return nil, nil
	}
	for _, protocol := range offered {
		if protocol == selected {
			return []string{selected}, nil
		}
	}
	return nil, errors.New("websocket: upstream selected a subprotocol not offered by the client")
}

// newHandshakeResponse snapshots the upstream handshake response. A 101 has no
// body, so Body and BodyReader are left nil.
func newHandshakeResponse(resp *http.Response) *Response {
	if resp == nil {
		return nil
	}
	return &Response{
		StatusCode: resp.StatusCode,
		Header:     cloneHeader(resp.Header),
		Proto:      resp.Proto,
	}
}

// newWebSocketData builds WebSocket state honoring the configured retention.
func (proxy *Proxy) newWebSocketData() *WebSocketData {
	return newWebSocketData(
		!proxy.Opts.DisableWebSocketMessageRetention,
		proxy.Opts.MaxRetainedWebSocketMessages,
		proxy.Opts.MaxRetainedWebSocketBytes,
	)
}

type webSocketHandler struct {
	proxy *Proxy
}

func newWebSocketHandler(proxy *Proxy) *webSocketHandler {
	return &webSocketHandler{proxy: proxy}
}

// connResponseWriter 自定义 ResponseWriter，包装 net.Conn
// 用于让 websocket.Upgrader 能够升级连接
type connResponseWriter struct {
	conn        net.Conn
	header      http.Header
	statusCode  int
	wroteHeader bool
}

func newConnResponseWriter(conn net.Conn) *connResponseWriter {
	return &connResponseWriter{
		conn:   conn,
		header: make(http.Header),
	}
}

func (w *connResponseWriter) Header() http.Header {
	return w.header
}

func (w *connResponseWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.conn.Write(data)
}

func (w *connResponseWriter) WriteHeader(statusCode int) {
	w.wroteHeader = true
	w.statusCode = statusCode
}

// Hijack 劫持连接，返回底层的 net.Conn 和 bufio.ReadWriter
// websocket.Upgrader.Upgrade() 需要调用这个方法
func (w *connResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	buf := bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn))
	return w.conn, buf, nil
}

// handle 处理 WebSocket 连接
// serverConn: 与服务器的连接（已经建立 TCP 连接）
// clientConn: 与客户端的连接（已经完成 CONNECT，客户端发送了 WebSocket 握手请求）
func (h *webSocketHandler) handle(serverConn, clientConn net.Conn, f *Flow) error {
	wsData := h.proxy.newWebSocketData()
	f.WebSocket = wsData

	// 步骤 1: 读取客户端握手请求
	buf := bufio.NewReader(clientConn)
	clientReq, err := http.ReadRequest(buf)
	if err != nil {
		log.Errorf("Failed to read client handshake: %v", safeLogError(err))
		wsData.setError(err)
		return err
	}

	log.Debugf("Client WebSocket handshake: %s", clientReq.Method)
	wsData.Handshake = newUpgradeRequest(clientReq, "ws")
	clientProtocols := requestedSubprotocols(clientReq.Header)

	// 步骤 2: 使用 Dialer 连接到服务器
	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			return serverConn, nil
		},
		// 使用已有的连接，不需要重新拨号
		HandshakeTimeout: 0,
		Subprotocols:     clientProtocols,
	}

	if f != nil && f.ConnContext != nil && f.ConnContext.ServerConn != nil {
		if tunnelAddr := f.ConnContext.ServerConn.Address; tunnelAddr != "" {
			if !sameWSHostPort(clientReq.Host, tunnelAddr, "80") {
				err := fmt.Errorf("websocket Host does not match CONNECT authority")
				wsData.setError(err)
				return err
			}
		}
	}
	serverURL := "ws://" + clientReq.Host + clientReq.URL.RequestURI()
	log.Debugf("Connecting to server: %s", safeLogDestination("ws", clientReq.Host))

	// Forwards the client's application headers (Authorization, Cookie,
	// X-Lab-*, Origin, etc.). The clone removes WS handshake headers,
	// Host and Proxy-Authorization/Proxy-Connection; Gorilla adds its own and
	// the subprotocol is negotiated with Dialer.Subprotocols, not as a header.
	serverWS, serverResp, err := dialer.Dial(serverURL, cloneHeaderWithoutWSHandshake(clientReq.Header))
	if err != nil {
		log.Errorf("Failed to dial server: %v", safeLogError(err))
		wsData.HandshakeResponse = newHandshakeResponse(serverResp)
		if serverResp != nil {
			wsData.HandshakeStatus = serverResp.StatusCode
		}
		wsData.setError(err)
		return err
	}
	defer serverWS.Close()

	selectedProtocols, selErr := upstreamSubprotocol(clientProtocols, serverWS.Subprotocol())
	if selErr != nil {
		log.Errorf("Invalid upstream subprotocol: %v", safeLogError(selErr))
		wsData.setError(selErr)
		return selErr
	}

	log.Debugf("Server WebSocket connected")

	// 步骤 3: 使用 Upgrader 升级客户端连接
	respWriter := newConnResponseWriter(clientConn)

	upgrader := &websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin: func(r *http.Request) bool {
			return true // 代理模式下总是允许
		},
		Subprotocols: selectedProtocols,
	}

	clientWS, err := upgrader.Upgrade(respWriter, clientReq, nil)
	if err != nil {
		log.Errorf("Failed to upgrade client connection: %v", safeLogError(err))
		wsData.HandshakeResponse = newHandshakeResponse(serverResp)
		if serverResp != nil {
			wsData.HandshakeStatus = serverResp.StatusCode
		}
		wsData.setError(err)
		return err
	}
	defer clientWS.Close()

	log.Debugf("Client WebSocket upgraded successfully")

	wsData.HandshakeResponse = newHandshakeResponse(serverResp)
	if serverResp != nil {
		wsData.HandshakeStatus = serverResp.StatusCode
	}

	clientWS.SetReadLimit(h.proxy.Opts.MaxWebSocketMessageBytes)
	serverWS.SetReadLimit(h.proxy.Opts.MaxWebSocketMessageBytes)

	wsData.markStarted()
	for _, addon := range h.proxy.Addons {
		addon.WebSocketStart(f)
	}

	// 步骤 4: 双向转发消息
	return h.forwardMessages(clientWS, serverWS, f)
}

// forwardMessages 双向转发 WebSocket 消息
func (h *webSocketHandler) forwardMessages(clientWS, serverWS *websocket.Conn, f *Flow) error {
	defer func() {
		for _, addon := range h.proxy.Addons {
			addon.WebSocketEnd(f)
		}
	}()

	maxBytes := h.proxy.Opts.MaxWebSocketMessageBytes
	clientWS.SetReadLimit(maxBytes)
	serverWS.SetReadLimit(maxBytes)

	var msgMu sync.Mutex
	var closeRecorded sync.Once

	// Gorilla consumes Close control frames inside ReadMessage, so the
	// incremental hook would never see them. SetCloseHandler observes the real
	// received Close on each side (direction is the side that sent it), keeps
	// the default echo behavior, and dispatches through the same serialized
	// per-message channel. Only the first received Close is recorded: a Close
	// response to a close originated by the proxy (stop) is not evidence of a
	// peer termination. No Close is synthesized for EOF/1006/local closes.
	observeClose := func(conn *websocket.Conn, fromClient bool) func(code int, text string) error {
		return func(code int, text string) error {
			// Default Gorilla close handler behavior: echo the close code back
			// on the same connection (text is not echoed by default).
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(time.Second))

			// A Close received after the proxy already decided the termination
			// (local shutdown, read error, or the echo to a close the proxy
			// sent in stop) is not a peer-initiated close: do not record it.
			if _, reason, _ := f.WebSocket.termination(); reason != "" {
				return nil
			}

			closeRecorded.Do(func() {
				payload := formatClosePayload(code, text)
				msgMu.Lock()
				observed := f.WebSocket.addMessage(websocket.CloseMessage, payload, fromClient)
				for _, addon := range h.proxy.Addons {
					addon.WebSocketMessage(f)
				}
				h.proxy.webSocketMessageEvent(f, observed)
				msgMu.Unlock()
			})
			return nil
		}
	}
	clientWS.SetCloseHandler(observeClose(clientWS, true))
	serverWS.SetCloseHandler(observeClose(serverWS, false))

	// The first direction to terminate decides the recorded close cause; the
	// other direction is unblocked by closing both connections, and its own
	// error is ignored so WebSocketEnd observes a single, well-defined cause.
	type termination struct {
		once   sync.Once
		code   int
		reason string
		err    error
	}
	var term termination
	var closeOnce sync.Once

	record := func(code int, reason string, err error) {
		term.once.Do(func() {
			term.code, term.reason, term.err = code, reason, err
			f.WebSocket.setTermination(code, reason, err)
			if err != nil {
				f.setErr(err)
			}
		})
	}

	stop := func() {
		closeOnce.Do(func() {
			code, _, _ := f.WebSocket.termination()
			if code == 0 {
				code = websocket.CloseNormalClosure
			}
			// CloseAbnormalClosure (1006) is not a valid wire code and must not
			// be synthesized; for it, just close the transports. Other codes
			// are valid to send (1005 means an empty payload).
			if code != websocket.CloseAbnormalClosure {
				deadline := time.Now().Add(time.Second)
				message := websocket.FormatCloseMessage(code, "")
				_ = clientWS.WriteControl(websocket.CloseMessage, message, deadline)
				_ = serverWS.WriteControl(websocket.CloseMessage, message, deadline)
			}
			_ = clientWS.Close()
			_ = serverWS.Close()
		})
	}

	var wg sync.WaitGroup
	pump := func(src, dst *websocket.Conn, fromClient bool) {
		defer wg.Done()
		for {
			msgType, msg, err := src.ReadMessage()
			if err != nil {
				code, reason, cerr := classifyWebSocketReadError(err)
				if h.proxy.isShuttingDown() {
					code, reason = websocket.CloseGoingAway, "shutdown"
				}
				record(code, reason, cerr)
				stop()
				return
			}

			// Retention and notification are serialized so message hooks see
			// the same order as Sequence, even with two reading directions.
			msgMu.Lock()
			observed := f.WebSocket.addMessage(msgType, msg, fromClient)
			for _, addon := range h.proxy.Addons {
				addon.WebSocketMessage(f)
			}
			h.proxy.webSocketMessageEvent(f, observed)
			msgMu.Unlock()

			if err := dst.WriteMessage(msgType, msg); err != nil {
				log.Errorf("WebSocket forward write error: %v", safeLogError(err))
				record(websocket.CloseInternalServerErr, "forward_error", err)
				stop()
				return
			}
		}
	}

	wg.Add(2)
	go pump(clientWS, serverWS, true)
	go pump(serverWS, clientWS, false)
	wg.Wait()

	_, _, termErr := f.WebSocket.termination()
	return termErr
}

// formatClosePayload reconstructs the Close payload observed on the wire: no
// bytes for 1005 (Gorilla's synthetic "no status" code for an empty Close
// payload) and the two-byte status code plus text otherwise. This is evidence
// for the close event, never a synthesized close for EOF/1006/local closes.
func formatClosePayload(code int, text string) []byte {
	if code == websocket.CloseNoStatusReceived {
		return nil
	}
	if code < 0 || code > 0xffff {
		code = 0
	}
	payload := make([]byte, 2+len(text))
	binary.BigEndian.PutUint16(payload[:2], uint16(code)) // #nosec G115 -- code is bounded to 0..65535 above
	copy(payload[2:], text)
	return payload
}

// classifyWebSocketReadError maps a read failure to an observable close cause.
// A Close frame without a status payload is a valid peer close: Gorilla
// synthesizes CloseNoStatusReceived (1005), which must not be reported as an
// error. CloseAbnormalClosure (1006), read-limit and protocol failures stay
// errors so truncation is never hidden.
func classifyWebSocketReadError(err error) (code int, reason string, reported error) {
	if errors.Is(err, websocket.ErrReadLimit) {
		return websocket.CloseMessageTooBig, "message_too_big", err
	}
	var closeErr *websocket.CloseError
	if errors.As(err, &closeErr) {
		switch closeErr.Code {
		case websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseNoStatusReceived:
			return closeErr.Code, "closed", nil
		}
		return closeErr.Code, "peer_error", err
	}
	return websocket.CloseInternalServerErr, "read_error", err
}

func (h *webSocketHandler) handleWSS(res http.ResponseWriter, req *http.Request, f *Flow) error {
	// 修复 WebSocket URL，确保包含完整的 scheme 和 host
	serverURL := "wss://" + req.Host + req.URL.RequestURI()
	log.Debugf("Connecting to WSS server: %s", safeLogDestination("wss", req.Host))
	if parsedURL, err := url.Parse(serverURL); err == nil {
		req.URL = parsedURL
	}

	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	wsData := h.proxy.newWebSocketData()
	wsData.Handshake = newUpgradeRequest(req, "wss")
	f.WebSocket = wsData
	clientProtocols := requestedSubprotocols(req.Header)

	// 步骤 1: 获取上游连接
	plainConn, err := h.proxy.getUpstreamConn(req.Context(), req)
	if err != nil {
		log.Errorf("Failed to get upstream connection: %v", safeLogError(err))
		wsData.setError(err)
		res.WriteHeader(http.StatusBadGateway)
		return err
	}

	// 步骤 2: 创建并初始化 ServerConn
	serverConn := newServerConn()
	serverConn.Address = req.Host
	serverConn.Conn = &wrapServerConn{
		Conn:    plainConn,
		proxy:   h.proxy,
		connCtx: connCtx,
	}
	connCtx.ServerConn = serverConn

	// 步骤 3: 调用 addon 的 ServerConnected 回调
	for _, addon := range connCtx.proxy.Addons {
		addon.ServerConnected(connCtx)
	}

	// 步骤 4: 创建 Dialer，使用自定义 NetDial
	dialer := &websocket.Dialer{
		NetDial: func(network, addr string) (net.Conn, error) {
			return serverConn.Conn, nil
		},
		TLSClientConfig: h.proxy.upstreamTLSConfigFor(serverConn.Address, plainConn.RemoteAddr()),
		Subprotocols:    clientProtocols,
	}

	upstreamHeader := cloneHeaderWithoutWSHandshake(req.Header)
	serverWS, serverResp, err := dialer.Dial(serverURL, upstreamHeader)
	if err != nil {
		log.Errorf("Failed to dial WSS server: %v", safeLogError(err))
		wsData.HandshakeResponse = newHandshakeResponse(serverResp)
		if serverResp != nil {
			wsData.HandshakeStatus = serverResp.StatusCode
		}
		wsData.setError(err)
		_ = serverConn.Conn.Close()
		// The upstream responded without an upgrade (401/403/404...): its real
		// response is returned to the client instead of an opaque 502, so the
		// browser/agent sees the reason.
		if serverResp != nil && serverResp.StatusCode != http.StatusSwitchingProtocols {
			writeHandshakeRejection(res, serverResp)
			return err
		}
		res.WriteHeader(http.StatusBadGateway)
		return err
	}
	defer serverWS.Close()

	selectedProtocols, selErr := upstreamSubprotocol(clientProtocols, serverWS.Subprotocol())
	if selErr != nil {
		log.Errorf("Invalid WSS upstream subprotocol: %v", safeLogError(selErr))
		wsData.setError(selErr)
		_ = serverConn.Conn.Close()
		res.WriteHeader(http.StatusBadGateway)
		return selErr
	}

	// Record the negotiated upstream ALPN and handshake status for capture.
	if tlsConn, ok := serverWS.UnderlyingConn().(*tls.Conn); ok {
		serverConn.NegotiatedProtocol = tlsConn.ConnectionState().NegotiatedProtocol
	}

	upgrader := &websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin: func(r *http.Request) bool {
			return true // 代理模式下总是允许
		},
		Subprotocols: selectedProtocols,
	}

	clientWS, err := upgrader.Upgrade(res, req, nil)
	if err != nil {
		log.Errorf("Failed to upgrade client connection: %v", safeLogError(err))
		wsData.HandshakeResponse = newHandshakeResponse(serverResp)
		if serverResp != nil {
			wsData.HandshakeStatus = serverResp.StatusCode
		}
		wsData.setError(err)
		return err
	}
	defer clientWS.Close()

	log.Debugf("Client WSS upgraded successfully")

	wsData.HandshakeResponse = newHandshakeResponse(serverResp)
	if serverResp != nil {
		wsData.HandshakeStatus = serverResp.StatusCode
	}

	clientWS.SetReadLimit(h.proxy.Opts.MaxWebSocketMessageBytes)
	serverWS.SetReadLimit(h.proxy.Opts.MaxWebSocketMessageBytes)

	wsData.markStarted()
	for _, addon := range h.proxy.Addons {
		addon.WebSocketStart(f)
	}

	// 双向转发消息
	return h.forwardMessages(clientWS, serverWS, f)
}

// writeHandshakeRejection relays the status, headers and a bounded body
// (64 KiB) from a WebSocket handshake rejected by the upstream.
func writeHandshakeRejection(res http.ResponseWriter, upstream *http.Response) {
	for key, values := range upstream.Header {
		if strings.HasPrefix(strings.ToLower(key), "x-packetloom-") {
			continue
		}
		for _, value := range values {
			res.Header().Add(key, value)
		}
	}
	res.WriteHeader(upstream.StatusCode)
	if upstream.Body != nil {
		_, _ = io.Copy(res, io.LimitReader(upstream.Body, 64<<10))
		_ = upstream.Body.Close()
	}
}
