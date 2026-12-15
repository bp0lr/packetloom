package model

import "io"

// BodySide identifies the direction of a body within a capture.
// These are the only values accepted by Reader.OpenBody and by the API's
// ?side= query.
type BodySide string

const (
	BodySideRequest  BodySide = "request"
	BodySideResponse BodySide = "response"
)

// Documented values for BodyRef.Reason (the field is open so capture can
// declare new reasons without breaking consumers).
const (
	// TruncationReasonMaxStoredBytes: only the prefix allowed by
	// maxStoredBytes was kept; the full stream kept being forwarded.
	TruncationReasonMaxStoredBytes = "max_stored_bytes"
	// TruncationReasonMessageLimit: the WebSocket message exceeded the
	// operational maximum (limits.max_ws_message_bytes) and was closed
	// explicitly.
	TruncationReasonMessageLimit = "ws_message_limit"
)

// SHA256EmptyHex is the lowercase hex SHA-256 of the empty string. An
// observed zero-length body that was kept uses this digest, not an empty hash.
const SHA256EmptyHex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// BodyRef declares which part of an observed body was kept.
//
// It is the only serializable reference to a body: the blob's private physical
// path is never exposed. StoredSHA256 is the SHA-256 of the kept bytes
// (prefix), NEVER of the full body; ObservedBytes declares how many bytes went
// through the proxy, including those not kept.
//
// A nil BodyRef in Message.Body means missing body (not observed). If the body
// existed and the kept prefix is zero bytes (including an observed empty body),
// StoredSHA256 is SHA256EmptyHex. An empty StoredSHA256 is only valid when no
// evidence was kept and the store declares it explicitly; it does not represent
// an empty body.
type BodyRef struct {
	// StoredSHA256 is the lowercase hex digest of the kept bytes;
	// SHA256EmptyHex if the kept prefix is 0 bytes and a body existed.
	StoredSHA256 string `json:"stored_sha256"`
	// StoredBytes is the number of kept bytes (prefix length).
	StoredBytes int64 `json:"stored_bytes"`
	// ObservedBytes is the total number of bytes observed in that direction.
	ObservedBytes int64 `json:"observed_bytes"`
	// Truncated is true if ObservedBytes > StoredBytes.
	Truncated bool `json:"truncated"`
	// Reason explains the truncation when Truncated is true
	// (see TruncationReason*), or any other reason declared by capture.
	Reason string `json:"reason,omitempty"`
	// ContentType is the observed Content-Type (not inferred from analysis).
	ContentType string `json:"content_type,omitempty"`
	// ContentEncoding is the observed Content-Encoding ("identity", "gzip",
	// "br", ...). An encoding unsupported by analysis does not invalidate the
	// evidence, but prevents treating the body as complete input.
	ContentEncoding string `json:"content_encoding,omitempty"`
}

// BodyWriter writes the kept prefix of a body while counting observed bytes.
// Constant memory: Write does not materialize the full body.
//
// Contract:
//   - Write counts every received byte in ObservedBytes and persists only up
//     to maxStoredBytes; the hash is computed over the persisted prefix.
//   - Finish is mandatory before referencing the body in a capture. It returns
//     the BodyRef with hash/bytes/truncation; the caller fills in
//     ContentType/ContentEncoding if known.
//   - A successful Finish publishes the durable blob and takes EXACTLY one
//     ownership pin for THIS writer. Repeating Finish returns the same BodyRef
//     and does not duplicate the pin.
//   - Abort before Finish discards temporaries and leaves no referencable blob.
//   - Abort after Finish idempotently releases THIS writer's pin; it does NOT
//     delete the durable/referenced blob. It is the terminal close: the caller
//     must not assume future use of the BodyRef after Abort if it was not
//     attached.
//   - The context received by Writer.NewBodyWriter is retained by the writer
//     and used on every Write. It must live until the terminal Finish/Abort: it
//     must not be canceled when NewBodyWriter returns nor use a scope shorter
//     than the body. Capture passes the manager's base context for HTTP and WS;
//     AppendWebSocket/FinalizeCapture keep their own bounded ctx.
//   - After Finish or Abort, Write returns an error.
//
// The pin is per writer, never inferred by project/hash on attach: two writers
// with identical content have independent pins. The caller keeps the pin until
// durable attach or the last attempt and always calls terminal Abort (also
// after a successful Finish). GC excludes pins under the same mutex as
// Finish/Abort; any temporary grace is only for orphans, not an in-flight
// protection guarantee.
type BodyWriter interface {
	io.Writer
	Finish() (BodyRef, error)
	Abort() error
}
