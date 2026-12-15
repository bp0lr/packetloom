package model

import "time"

// Direction indicates the direction of a WebSocket message relative to the
// client.
type Direction string

const (
	DirectionClientToServer Direction = "client_to_server"
	DirectionServerToClient Direction = "server_to_client"
)

// Opcode identifies the persisted WebSocket message type. Messages are
// reassembled: TCP frames and original fragmentation are not persisted.
// "continuation" does not exist in the corpus because fragments are joined.
type Opcode string

const (
	OpcodeText   Opcode = "text"
	OpcodeBinary Opcode = "binary"
	OpcodeClose  Opcode = "close"
	OpcodePing   Opcode = "ping"
	OpcodePong   Opcode = "pong"
)

// WebSocketMessageState declares the state of a persisted message.
// A message exceeding the operational maximum is persisted as truncated/error
// explicitly; it never silently disappears.
type WebSocketMessageState string

const (
	WSMessageComplete  WebSocketMessageState = "complete"
	WSMessageTruncated WebSocketMessageState = "truncated"
	WSMessageError     WebSocketMessageState = "error"
)

// WebSocketMessage is a WS/WSS event persisted incrementally.
//
// Capture has no list of all messages: the corpus is paged by sequence and
// bounded per connection. ID and Sequence are assigned by Store.
type WebSocketMessage struct {
	ID        string `json:"id"`
	CaptureID string `json:"capture_id"`
	ProjectID string `json:"project_id"`
	// Sequence is monotonically increasing within the parent capture.
	Sequence  int64     `json:"sequence"`
	Direction Direction `json:"direction"`
	Opcode    Opcode    `json:"opcode"`
	Time      time.Time `json:"time"`
	// Body declares the kept prefix and the message's observed size.
	Body BodyRef `json:"body"`
	// State declares whether the message is complete, truncated by limit or
	// failed.
	State WebSocketMessageState `json:"state"`
}
