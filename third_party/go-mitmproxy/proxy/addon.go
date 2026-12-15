package proxy

import (
	"io"
	"net/http"
	"time"

	log "github.com/sirupsen/logrus"
)

type Addon interface {
	// A client has connected to mitmproxy. Note that a connection can correspond to multiple HTTP requests.
	ClientConnected(*ClientConn)

	// A client connection has been closed (either by us or the client).
	ClientDisconnected(*ClientConn)

	// Mitmproxy has connected to a server.
	ServerConnected(*ConnContext)

	// A server connection has been closed (either by us or the server).
	ServerDisconnected(*ConnContext)

	// The TLS handshake with the server has been completed successfully.
	TlsEstablishedServer(*ConnContext)

	// HTTP request headers were successfully read. At this point, the body is empty.
	Requestheaders(*Flow)

	// The full HTTP request has been read.
	Request(*Flow)

	// HTTP response headers were successfully read. At this point, the body is empty.
	Responseheaders(*Flow)

	// The full HTTP response has been read.
	Response(*Flow)

	// Stream request body modifier
	StreamRequestModifier(*Flow, io.Reader) io.Reader

	// Stream response body modifier
	StreamResponseModifier(*Flow, io.Reader) io.Reader

	// onAccessProxyServer
	AccessProxyServer(req *http.Request, res http.ResponseWriter)

	WebSocketStart(*Flow)
	WebSocketMessage(*Flow)
	WebSocketEnd(*Flow)

	// Server-Sent Events hooks
	// SSE stream started (detected text/event-stream content type)
	SSEStart(*Flow)
	// Each SSE event received (access via f.SSE.Events[len(f.SSE.Events)-1])
	SSEMessage(*Flow)
	// SSE stream ended
	SSEEnd(*Flow)

	// HTTP request failed with error
	RequestError(*Flow, error)

	// HTTP CONNECT request failed with error
	HTTPConnectError(*Flow, error)
}

// BodyStreamAddon is an optional extension of Addon. It is invoked for every
// HTTP body the proxy forwards, in buffered and streaming modes alike, so
// callers can persist bytes incrementally without buffering the whole body.
//
// Order per side is exactly Start, Chunk* (zero or more), End. The chunk slice
// is only valid during the call: implementations MUST copy any bytes they keep.
// End receives nil on a clean EOF and a non-nil error otherwise, including
// ErrBodyAborted when the flow ended before the body was fully forwarded.
//
// Start and Chunk return an error to abort forwarding: a non-nil error stops
// the body (and the flow) instead of producing a falsely complete capture. The
// error is also recorded in Flow.Err before End is notified.
//
// Start is only invoked when a body is actually going to be read/forwarded; a
// short-circuited flow therefore may not emit body hooks for that side.
type BodyStreamAddon interface {
	RequestBodyStart(*Flow) error
	RequestBodyChunk(*Flow, []byte) error
	RequestBodyEnd(*Flow, error)

	ResponseBodyStart(*Flow) error
	ResponseBodyChunk(*Flow, []byte) error
	ResponseBodyEnd(*Flow, error)
}

// FlowLifecycleAddon is an optional extension of Addon. FlowEnd is notified
// exactly once per flow, after every other hook for that flow (including
// WebSocketEnd and SSEEnd) and before Flow.Done() is closed. Flow.Err carries
// the terminal error, if any.
type FlowLifecycleAddon interface {
	FlowEnd(*Flow)
}

// WebSocketMessageAddon is an optional extension of Addon. WebSocketMessageEvent
// is invoked once for every reassembled WebSocket message, whether or not the
// engine retains it in Flow.WebSocket.Messages. The content slice is owned by
// the engine and must not be mutated; the engine does not reuse or mutate it
// after the call.
type WebSocketMessageAddon interface {
	WebSocketMessageEvent(*Flow, *WebSocketMessage)
}

// SSEEventAddon is an optional extension of Addon. SSEMessageEvent is invoked
// once for every parsed SSE event, whether or not the engine retains it in
// Flow.SSE.Events. The event pointer must not be mutated.
type SSEEventAddon interface {
	SSEMessageEvent(*Flow, *SSEEvent)
}

// BaseAddon do nothing
type BaseAddon struct{}

// flowEnd notifies the optional FlowLifecycleAddon hooks.
func (proxy *Proxy) flowEnd(f *Flow) {
	for _, addon := range proxy.Addons {
		if hooks, ok := addon.(FlowLifecycleAddon); ok {
			hooks.FlowEnd(f)
		}
	}
}

// webSocketMessageEvent notifies the optional WebSocketMessageAddon hooks.
func (proxy *Proxy) webSocketMessageEvent(f *Flow, msg *WebSocketMessage) {
	for _, addon := range proxy.Addons {
		if hooks, ok := addon.(WebSocketMessageAddon); ok {
			hooks.WebSocketMessageEvent(f, msg)
		}
	}
}

// sseMessageEvent notifies the optional SSEEventAddon hooks.
func (proxy *Proxy) sseMessageEvent(f *Flow, event *SSEEvent) {
	for _, addon := range proxy.Addons {
		if hooks, ok := addon.(SSEEventAddon); ok {
			hooks.SSEMessageEvent(f, event)
		}
	}
}

func (addon *BaseAddon) ClientConnected(*ClientConn)                                  {}
func (addon *BaseAddon) ClientDisconnected(*ClientConn)                               {}
func (addon *BaseAddon) ServerConnected(*ConnContext)                                 {}
func (addon *BaseAddon) ServerDisconnected(*ConnContext)                              {}
func (addon *BaseAddon) TlsEstablishedServer(*ConnContext)                            {}
func (addon *BaseAddon) Requestheaders(*Flow)                                         {}
func (addon *BaseAddon) Request(*Flow)                                                {}
func (addon *BaseAddon) Responseheaders(*Flow)                                        {}
func (addon *BaseAddon) Response(*Flow)                                               {}
func (addon *BaseAddon) StreamRequestModifier(f *Flow, in io.Reader) io.Reader        { return in }
func (addon *BaseAddon) StreamResponseModifier(f *Flow, in io.Reader) io.Reader       { return in }
func (addon *BaseAddon) AccessProxyServer(req *http.Request, res http.ResponseWriter) {}
func (addon *BaseAddon) WebSocketStart(*Flow)                                         {}
func (addon *BaseAddon) WebSocketMessage(*Flow)                                       {}
func (addon *BaseAddon) WebSocketEnd(*Flow)                                           {}
func (addon *BaseAddon) SSEStart(*Flow)                                               {}
func (addon *BaseAddon) SSEMessage(*Flow)                                             {}
func (addon *BaseAddon) SSEEnd(*Flow)                                                 {}
func (addon *BaseAddon) RequestError(*Flow, error)                                    {}
func (addon *BaseAddon) HTTPConnectError(*Flow, error)                                {}

// LogAddon log connection and flow
type LogAddon struct {
	BaseAddon
}

func (addon *LogAddon) ClientConnected(client *ClientConn) {
	log.Infof("%v client connect\n", client.Conn.RemoteAddr())
}

func (addon *LogAddon) ClientDisconnected(client *ClientConn) {
	log.Infof("%v client disconnect\n", client.Conn.RemoteAddr())
}

func (addon *LogAddon) ServerConnected(connCtx *ConnContext) {
	log.Infof("%v server connect %v (%v->%v)\n", connCtx.ClientConn.Conn.RemoteAddr(), connCtx.ServerConn.Address, connCtx.ServerConn.Conn.LocalAddr(), connCtx.ServerConn.Conn.RemoteAddr())
}

func (addon *LogAddon) ServerDisconnected(connCtx *ConnContext) {
	log.Infof("%v server disconnect %v (%v->%v) - %v\n", connCtx.ClientConn.Conn.RemoteAddr(), connCtx.ServerConn.Address, connCtx.ServerConn.Conn.LocalAddr(), connCtx.ServerConn.Conn.RemoteAddr(), connCtx.FlowCount.Load())
}

func (addon *LogAddon) Requestheaders(f *Flow) {
	log.Debugf("%v Requestheaders %v %v\n", f.ConnContext.ClientConn.Conn.RemoteAddr(), f.Request.Method, safeLogURL(f.Request.URL))
}

func (addon *LogAddon) Response(f *Flow) {
	var StatusCode int
	if f.Response != nil {
		StatusCode = f.Response.StatusCode
	}
	var contentLen int
	if f.Response != nil && f.Response.Body != nil {
		contentLen = len(f.Response.Body)
	}
	log.Infof("%v %v %v %v %v - %v ms\n", f.ConnContext.ClientConn.Conn.RemoteAddr(), f.Request.Method, safeLogURL(f.Request.URL), StatusCode, contentLen, time.Since(f.StartTime).Milliseconds())
}

func (addon *LogAddon) RequestError(f *Flow, err error) {
	var StatusCode int
	if f.Response != nil {
		StatusCode = f.Response.StatusCode
	}
	log.Errorf("%v %v %v %v - ERROR: %v - %v ms\n", f.ConnContext.ClientConn.Conn.RemoteAddr(), f.Request.Method, safeLogURL(f.Request.URL), StatusCode, safeLogError(err), time.Since(f.StartTime).Milliseconds())
}

func (addon *LogAddon) HTTPConnectError(f *Flow, err error) {
	log.Errorf("%v CONNECT ERROR %v - %v\n", f.ConnContext.ClientConn.Conn.RemoteAddr(), f.Request.URL.Host, safeLogError(err))
}

// WebSocketStart 记录 WebSocket 连接建立
func (addon *LogAddon) WebSocketStart(f *Flow) {
	log.Infof("%v WebSocket START %s - %s\n",
		f.ConnContext.ClientConn.Conn.RemoteAddr(),
		safeLogURL(f.Request.URL),
		f.ConnContext.ServerConn.Address)
}

// WebSocketMessageEvent 记录 WebSocket 消息
func (addon *LogAddon) WebSocketMessageEvent(f *Flow, lastMsg *WebSocketMessage) {
	direction := "C->S"
	if !lastMsg.FromClient {
		direction = "S->C"
	}
	msgType := "TEXT"
	if lastMsg.Type == 2 {
		msgType = "BINARY"
	}

	// 只记录消息长度，不记录内容
	log.Infof("%v WebSocket MSG %s %s [%s] len=%d\n",
		f.ConnContext.ClientConn.Conn.RemoteAddr(),
		safeLogURL(f.Request.URL),
		direction,
		msgType,
		len(lastMsg.Content))
}

// WebSocketEnd 记录 WebSocket 连接结束
func (addon *LogAddon) WebSocketEnd(f *Flow) {
	retained, dropped := 0, int64(0)
	if f.WebSocket != nil {
		retained, dropped = f.WebSocket.RetainedMessages, f.WebSocket.DroppedMessages
	}
	log.Infof("%v WebSocket END %s - %d retained / %d dropped messages\n",
		f.ConnContext.ClientConn.Conn.RemoteAddr(),
		safeLogURL(f.Request.URL),
		retained,
		dropped)
}

// SSEStart 记录 SSE 流开始
func (addon *LogAddon) SSEStart(f *Flow) {
	log.Infof("%v SSE START %s - %s\n",
		f.ConnContext.ClientConn.Conn.RemoteAddr(),
		safeLogURL(f.Request.URL),
		f.ConnContext.ServerConn.Address)
}

// SSEMessageEvent 记录 SSE 事件
func (addon *LogAddon) SSEMessageEvent(f *Flow, event *SSEEvent) {
	// 只记录事件长度，不记录内容
	log.Infof("%v SSE EVENT %s [%s] id=%s data_len=%d\n",
		f.ConnContext.ClientConn.Conn.RemoteAddr(),
		safeLogURL(f.Request.URL),
		event.Event,
		event.ID,
		len(event.Data))
}

// SSEEnd 记录 SSE 流结束
func (addon *LogAddon) SSEEnd(f *Flow) {
	var StatusCode int
	if f.Response != nil {
		StatusCode = f.Response.StatusCode
	}
	eventCount := 0
	if f.SSE != nil {
		eventCount = len(f.SSE.Events)
		if dropped := f.SSE.DroppedEvents; dropped > 0 {
			log.Infof("%v %v %v [SSE] dropped %d events after retention cap\n",
				f.ConnContext.ClientConn.Conn.RemoteAddr(), f.Request.Method, safeLogURL(f.Request.URL), dropped)
		}
	}

	// 记录格式与 Response 保持一致，但标注为 SSE
	log.Infof("%v %v %v %v %d [SSE] - %v ms\n",
		f.ConnContext.ClientConn.Conn.RemoteAddr(),
		f.Request.Method,
		safeLogURL(f.Request.URL),
		StatusCode,
		eventCount,
		time.Since(f.StartTime).Milliseconds())
}

type UpstreamCertAddon struct {
	BaseAddon
	UpstreamCert bool // Connect to upstream server to look up certificate details.
}

func NewUpstreamCertAddon(upstreamCert bool) *UpstreamCertAddon {
	return &UpstreamCertAddon{UpstreamCert: upstreamCert}
}

func (addon *UpstreamCertAddon) ClientConnected(conn *ClientConn) {
	conn.UpstreamCert = addon.UpstreamCert
}
