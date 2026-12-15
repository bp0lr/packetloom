package model

import "time"

// Protocol identifies the observed protocol of a capture.
// WebSocket captures (ws/wss) contain the HTTP handshake in request/response
// and its messages in WebSocketMessage.
type Protocol string

const (
	ProtocolHTTP  Protocol = "http"
	ProtocolHTTPS Protocol = "https"
	ProtocolWS    Protocol = "ws"
	ProtocolWSS   Protocol = "wss"
)

// CaptureState is the durable state of a capture.
// Only a capture in complete state can enqueue passive work.
type CaptureState string

const (
	// CaptureStateCapturing: admission accepted and partial evidence possible.
	CaptureStateCapturing CaptureState = "capturing"
	// CaptureStateComplete: persistence confirmed; the only transition from
	// capturing that enables passive queueing.
	CaptureStateComplete CaptureState = "complete"
	// CaptureStateInterrupted: no orderly close (shutdown, timeout, process
	// cut). Keeps already confirmed evidence.
	CaptureStateInterrupted CaptureState = "interrupted"
	// CaptureStateError: recorded failure (proxy, persistence, protocol).
	// The proxy error is distinct from an upstream error response.
	CaptureStateError CaptureState = "error"
)

// CaptureError Kind. Closed set so api/health can classify without
// interpreting free text.
const (
	CaptureErrorKindScopeDenied  = "scope_denied"
	CaptureErrorKindUpstreamDial = "upstream_dial"
	CaptureErrorKindUpstreamTLS  = "upstream_tls"
	CaptureErrorKindProtocol     = "protocol"
	CaptureErrorKindPersistence  = "persistence"
	CaptureErrorKindCanceled     = "canceled"
	CaptureErrorKindInternal     = "internal"
)

// IdentitySource declares how an explicit HTTP identity was established.
// It is never derived from the capturer's agent_id.
type IdentitySource string

const (
	// IdentitySourceCredential: declared for the credential in config.
	IdentitySourceCredential IdentitySource = "credential"
	// IdentitySourceOperator: explicitly reported for a capture by the
	// operator or an authenticated client; never inferred.
	IdentitySourceOperator IdentitySource = "operator"
)

// Identity is the explicit, trusted HTTP identity of a capture.
// Its absence (nil field) means unknown, never "confirmed anonymous".
type Identity struct {
	Value  string         `json:"value"`
	Source IdentitySource `json:"source"`
}

// Header is a header as observed: name and value. They are kept as an ordered
// array with duplicates; casing is not normalized and duplicates are not
// removed.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Message groups the fields common to request and response.
type Message struct {
	// Protocol is the HTTP version observed on that proxy side
	// (for example "HTTP/1.1" or "HTTP/2"). Go does not guarantee an exact
	// wire image.
	Protocol string `json:"protocol"`
	// HeadersComplete indicates that a REAL header block was observed on that
	// side, even if it was empty. Default false = unknown (for example
	// status-only or an error without a header block); it is not inferred from
	// an empty array.
	HeadersComplete bool `json:"headers_complete"`
	// Headers is the observed ordered, multivalued list.
	Headers []Header `json:"headers"`
	// Body is nil if no body was observed in that direction.
	Body *BodyRef `json:"body,omitempty"`
}

// Request describes the request message observed by the proxy.
type Request struct {
	Message
	Method string `json:"method"`
	// URL is the effective URL observed by the proxy (without proxy
	// credentials).
	URL string `json:"url"`
}

// Response describes the response message observed by the proxy.
// An upstream error status (4xx/5xx) is a legitimate response, not a
// CaptureError.
type Response struct {
	Message
	Status int `json:"status"`
}

// CaptureError is a structured error from the proxy or persistence.
// It never contains tokens, credentials or bodies.
type CaptureError struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// Producer declares the version of a component that produces derived data
// (capture, Context Pack). Plan §9 requires version and provenance per
// derivation.
type Producer struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Recommended name for the capture engine's Capture.Source.Name.
const SourcePacketloomCapture = "packetloom-capture"

// Capture is the corpus's central v1 DTO.
//
// ID and Sequence are assigned by Store.BeginCapture; capture does not invent
// them. Sequence is durable and monotonically increasing within the project
// (the store may use a global counter as long as that property is preserved).
type Capture struct {
	ID          string       `json:"id"`
	Sequence    int64        `json:"sequence"`
	ProjectID   string       `json:"project_id"`
	AgentID     string       `json:"agent_id"`
	Identity    *Identity    `json:"identity,omitempty"`
	StartedAt   time.Time    `json:"started_at"`
	CompletedAt *time.Time   `json:"completed_at,omitempty"`
	State       CaptureState `json:"state"`
	Protocol    Protocol     `json:"protocol"`
	// Destination is the authorized host:port authority used in the dial
	// (for CONNECT, the tunnel authority). An inconsistent Host/CONNECT is
	// rejected before connecting and does not produce a valid capture.
	Destination string        `json:"destination"`
	Request     Request       `json:"request"`
	Response    *Response     `json:"response,omitempty"`
	Error       *CaptureError `json:"error,omitempty"`
	Source      Producer      `json:"source"`
	// Session is the session/run label the agent declared as the proxy
	// username ("" if none declared).
	Session string `json:"session,omitempty"`
	// ReplayOf is the original capture ID when this capture is a replay/probe
	// generated by Packetloom.
	ReplayOf string `json:"replay_of,omitempty"`
	// ActionOperationID, ActionKind and ActionVariantIndex are internal
	// metadata from the action journal. They are not part of the public DTO.
	ActionOperationID  string `json:"-"`
	ActionKind         string `json:"-"`
	ActionVariantIndex int    `json:"-"`
}

// HasIdentity reports whether the capture declares an explicit HTTP identity.
func (c Capture) HasIdentity() bool {
	return c.Identity != nil && c.Identity.Value != ""
}
