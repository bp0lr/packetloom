package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	uuid "github.com/google/uuid"
)

// flow http request
type Request struct {
	Method string
	URL    *url.URL
	Proto  string
	Header http.Header
	Body   []byte

	raw *http.Request
}

func newRequest(req *http.Request) *Request {
	return &Request{
		Method: req.Method,
		URL:    req.URL,
		Proto:  req.Proto,
		Header: req.Header,
		raw:    req,
	}
}

func (r *Request) Raw() *http.Request {
	return r.raw
}

func (req *Request) MarshalJSON() ([]byte, error) {
	r := make(map[string]interface{})
	r["method"] = req.Method
	r["url"] = req.URL.String()
	r["proto"] = req.Proto
	r["header"] = req.Header
	return json.Marshal(r)
}

func (req *Request) UnmarshalJSON(data []byte) error {
	r := make(map[string]interface{})
	err := json.Unmarshal(data, &r)
	if err != nil {
		return err
	}

	rawurl, ok := r["url"].(string)
	if !ok {
		return errors.New("url parse error")
	}
	u, err := url.Parse(rawurl)
	if err != nil {
		return err
	}

	rawheader, ok := r["header"].(map[string]interface{})
	if !ok {
		return errors.New("rawheader parse error")
	}

	header := make(map[string][]string)
	for k, v := range rawheader {
		vals, ok := v.([]interface{})
		if !ok {
			return errors.New("header parse error")
		}

		svals := make([]string, 0)
		for _, val := range vals {
			sval, ok := val.(string)
			if !ok {
				return errors.New("header parse error")
			}
			svals = append(svals, sval)
		}
		header[k] = svals
	}

	*req = Request{
		Method: r["method"].(string),
		URL:    u,
		Proto:  r["proto"].(string),
		Header: header,
	}
	return nil
}

// flow http response
type Response struct {
	StatusCode int         `json:"statusCode"`
	Header     http.Header `json:"header"`
	Proto      string      `json:"proto"` // protocol reported by the upstream response (e.g. "HTTP/1.1", "HTTP/2.0")
	Body       []byte      `json:"-"`
	BodyReader io.Reader

	close bool // connection close
}

// flow
type Flow struct {
	Id          uuid.UUID
	ConnContext *ConnContext
	Request     *Request
	Response    *Response
	WebSocket   *WebSocketData
	SSE         *SSEData // Server-Sent Events data

	// https://docs.mitmproxy.org/stable/overview-features/#streaming
	// 如果为 true，则不缓冲 Request.Body 和 Response.Body，且不进入之后的 Addon.Request 和 Addon.Response
	Stream            bool
	UseSeparateClient bool // use separate http client to send http request
	StartTime         time.Time

	// Err is the terminal error of the flow, set before FlowEnd is notified.
	// It is nil when the flow completed without a proxy-level error.
	Err   error
	errMu sync.Mutex
	done  chan struct{}
}

func newFlow() *Flow {
	return &Flow{
		Id:        uuid.New(),
		StartTime: time.Now(),
		done:      make(chan struct{}),
	}
}

func (f *Flow) Done() <-chan struct{} {
	return f.done
}

func (f *Flow) finish() {
	close(f.done)
}

// setErr records the first terminal error observed for the flow.
func (f *Flow) setErr(err error) {
	if err == nil {
		return
	}
	f.errMu.Lock()
	if f.Err == nil {
		f.Err = err
	}
	f.errMu.Unlock()
}

func (f *Flow) MarshalJSON() ([]byte, error) {
	j := make(map[string]interface{})
	j["id"] = f.Id
	j["request"] = f.Request
	j["response"] = f.Response
	return json.Marshal(j)
}

type WebSocketMessage struct {
	// Sequence is assigned by the engine in observation order, starting at 0.
	Sequence   uint64
	Type       int
	Content    []byte
	FromClient bool
	Timestamp  time.Time
}

func (m *WebSocketMessage) MarshalJSON() ([]byte, error) {
	typeAlias := struct {
		Type       int    `json:"type"`
		Content    string `json:"content"` // base64 encoded
		FromClient bool   `json:"fromClient"`
		Timestamp  string `json:"timestamp"`
	}{
		Type:       m.Type,
		Content:    string(m.Content), // []byte 会被编码为 base64
		FromClient: m.FromClient,
		Timestamp:  m.Timestamp.Format(time.RFC3339Nano),
	}
	return json.Marshal(typeAlias)
}

func newWebSocketMessage(msgType int, content []byte, fromClient bool) *WebSocketMessage {
	return &WebSocketMessage{
		Type:       msgType,
		Content:    content,
		FromClient: fromClient,
		Timestamp:  time.Now(),
	}
}

type WebSocketData struct {
	Messages []*WebSocketMessage

	// Handshake is the client upgrade request observed by the proxy. It is nil
	// when the handshake could not be read.
	Handshake *Request
	// HandshakeResponse is the upstream HTTP response to the WebSocket
	// handshake as returned by the dialer (status, multivalued headers and
	// Proto), including a non-101 rejection. Body and BodyReader are always
	// nil. It is nil when no HTTP response was obtained (dial/TLS/timeout).
	HandshakeResponse *Response
	// HandshakeStatus is the status code returned by the upstream server for
	// the WebSocket handshake (for example 101). Zero when unknown.
	HandshakeStatus int

	// CloseCode, CloseReason and Err describe how the connection ended. They
	// are recorded once, before WebSocketEnd is notified.
	CloseCode   int
	CloseReason string
	Err         error

	// RetainedMessages, RetainedBytes and DroppedMessages describe the bounded
	// retention of the Messages slice. DroppedMessages counts messages not
	// retained because the count or byte cap was reached.
	RetainedMessages int
	RetainedBytes    int64
	DroppedMessages  int64

	mu              sync.Mutex
	nextSeq         uint64
	retain          bool
	maxRetained     int
	maxRetainedSize int64
	started         bool
}

// markStarted records that WebSocketStart was notified.
func (wsData *WebSocketData) markStarted() {
	wsData.mu.Lock()
	wsData.started = true
	wsData.mu.Unlock()
}

// hadStarted reports whether WebSocketStart was notified.
func (wsData *WebSocketData) hadStarted() bool {
	wsData.mu.Lock()
	defer wsData.mu.Unlock()
	return wsData.started
}

// setError records the first upgrade or termination error without fabricating a
// close reason. Used for failures before the WebSocket connection exists.
func (wsData *WebSocketData) setError(err error) {
	if err == nil {
		return
	}
	wsData.mu.Lock()
	if wsData.Err == nil {
		wsData.Err = err
	}
	wsData.mu.Unlock()
}

func newWebSocketData(retain bool, maxRetained int, maxRetainedBytes int64) *WebSocketData {
	if maxRetained <= 0 {
		maxRetained = defaultMaxRetainedWebSocketMessages
	}
	if maxRetainedBytes <= 0 {
		maxRetainedBytes = defaultMaxRetainedWebSocketBytes
	}
	return &WebSocketData{
		Messages:        make([]*WebSocketMessage, 0),
		retain:          retain,
		maxRetained:     maxRetained,
		maxRetainedSize: maxRetainedBytes,
	}
}

// addMessage records an observed message and returns it, so incremental hooks
// do not depend on the retained Messages slice. The message content is owned by
// the engine: callers must not mutate it.
func (wsData *WebSocketData) addMessage(msgType int, content []byte, fromClient bool) *WebSocketMessage {
	msg := newWebSocketMessage(msgType, content, fromClient)
	wsData.mu.Lock()
	msg.Sequence = wsData.nextSeq
	wsData.nextSeq++
	if wsData.retain {
		if len(wsData.Messages) < wsData.maxRetained &&
			wsData.RetainedBytes+int64(len(content)) <= wsData.maxRetainedSize {
			wsData.Messages = append(wsData.Messages, msg)
			wsData.RetainedMessages = len(wsData.Messages)
			wsData.RetainedBytes += int64(len(content))
		} else {
			wsData.DroppedMessages++
		}
	}
	wsData.mu.Unlock()
	return msg
}

// setTermination records the first termination cause of the connection.
func (wsData *WebSocketData) setTermination(code int, reason string, err error) {
	wsData.mu.Lock()
	if wsData.CloseReason == "" {
		wsData.CloseCode = code
		wsData.CloseReason = reason
		wsData.Err = err
	}
	wsData.mu.Unlock()
}

func (wsData *WebSocketData) termination() (int, string, error) {
	wsData.mu.Lock()
	defer wsData.mu.Unlock()
	return wsData.CloseCode, wsData.CloseReason, wsData.Err
}

// SSEEvent represents a single Server-Sent Event
type SSEEvent struct {
	ID    string    `json:"id,omitempty"`    // event id
	Event string    `json:"event,omitempty"` // event type (default: "message")
	Data  string    `json:"data"`            // event data
	Retry int       `json:"retry,omitempty"` // retry interval in milliseconds
	Raw   string    `json:"raw"`             // raw event text
	Time  time.Time `json:"timestamp"`       // when this event was received
}

// SSEData holds parsed SSE events for a flow.
type SSEData struct {
	Events []*SSEEvent

	// DroppedEvents counts events not retained because the count or byte cap
	// was reached. RetainedBytes is the retained raw event size. Truncated and
	// Err describe a stream aborted because an event exceeded MaxSSEEventBytes.
	DroppedEvents int64
	RetainedBytes int64
	Truncated     bool
	Err           error

	mu              sync.Mutex
	retain          bool
	maxRetained     int
	maxRetainedSize int64
}

func newSSEData(retain bool, maxRetained int, maxRetainedBytes int64) *SSEData {
	if maxRetained <= 0 {
		maxRetained = defaultMaxRetainedSSEEvents
	}
	if maxRetainedBytes <= 0 {
		maxRetainedBytes = defaultMaxRetainedSSEBytes
	}
	return &SSEData{
		Events:          make([]*SSEEvent, 0),
		retain:          retain,
		maxRetained:     maxRetained,
		maxRetainedSize: maxRetainedBytes,
	}
}

// addEvent records a parsed event and returns it, so incremental hooks do not
// depend on the retained Events slice.
func (sseData *SSEData) addEvent(event *SSEEvent) *SSEEvent {
	size := int64(len(event.Raw))
	if size == 0 {
		size = int64(len(event.Data))
	}
	sseData.mu.Lock()
	if sseData.retain {
		if len(sseData.Events) < sseData.maxRetained &&
			sseData.RetainedBytes+size <= sseData.maxRetainedSize {
			sseData.Events = append(sseData.Events, event)
			sseData.RetainedBytes += size
		} else {
			sseData.DroppedEvents++
		}
	}
	sseData.mu.Unlock()
	return event
}

// setErr records the first terminal error of the SSE stream.
func (sseData *SSEData) setErr(err error) {
	if err == nil {
		return
	}
	sseData.mu.Lock()
	if sseData.Err == nil {
		sseData.Err = err
		if errors.Is(err, ErrSSEEventTooLarge) {
			sseData.Truncated = true
		}
	}
	sseData.mu.Unlock()
}
