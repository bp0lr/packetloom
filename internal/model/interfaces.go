package model

import (
	"context"
	"io"
	"time"
)

// Writer is the corpus's durable write boundary.
//
// A single process is the volume's owner/writer. All captures belong to a
// project and are never mixed across projects.
type Writer interface {
	// BeginCapture admits and persists the initial capturing state. It assigns
	// ID and Sequence (ignoring input values) and returns the full capture.
	// Before accepting it must verify quota/disk and return ErrQuotaExceeded
	// without having persisted a capture recognizable as durable.
	BeginCapture(ctx context.Context, capture Capture) (Capture, error)

	// UpdateCapture persists state and metadata of an existing capture in the
	// same project. It preserves ID, Sequence and ProjectID; an ID from another
	// project or a missing one returns ErrNotFound.
	UpdateCapture(ctx context.Context, capture Capture) error

	// FinalizeCapture persists the capture's final state. It is idempotent for
	// the same final state.
	FinalizeCapture(ctx context.Context, capture Capture) error

	// NewBodyWriter creates a bounded writer for a body's prefix.
	// maxStoredBytes > 0; observed bytes are counted even though only up to
	// that limit are kept. The writer RETAINS ctx and uses it on every Write:
	// it must live until the terminal Finish/Abort and not be canceled when
	// NewBodyWriter returns (capture passes the manager's base context for
	// HTTP/WS; AppendWebSocket/FinalizeCapture use their own bounded ctx).
	// Finish publishes the durable blob and takes exactly one ownership pin
	// for that writer (repeating Finish does not duplicate it). Abort before
	// Finish discards the temporary; Abort after Finish releases the writer's
	// pin without deleting the durable blob. The caller keeps the pin until
	// durable attach or the last attempt and always calls terminal Abort;
	// release is not inferred by project/hash on attach. FinalizeCapture
	// validates that every referenced BodyRef is durable.
	NewBodyWriter(ctx context.Context, projectID string, maxStoredBytes int64) (BodyWriter, error)

	// AppendWebSocket persists a WS message incrementally. It ignores input ID
	// and Sequence, assigns them in the store (Sequence increasing within the
	// capture) and returns the persisted message. The parent capture must
	// exist in the project; otherwise it returns ErrNotFound. It persists
	// State and BodyRef exactly as declared by capture (explicit truncation
	// included).
	AppendWebSocket(ctx context.Context, message WebSocketMessage) (WebSocketMessage, error)
}

// Reader is the read boundary. Every method requires a non-empty projectID
// (ErrInvalidArgument) and never returns rows from another project
// (ErrNotFound). Bodies are read by reference; complete lists are not
// materialized.
type Reader interface {
	// ListCaptures pages the project's captures with a stable snapshot,
	// including those in capturing (an in-flight WS/SSE connection is not
	// hidden). It returns the metadata version committed at the query's
	// watermark, so a late completion does not change an already-open list.
	// Order: Sequence descending. SnapshotSeq is the commit watermark (not
	// Capture.Sequence). filter.SnapshotSeq lets an existing watermark be
	// reopened: 0=current, future=ErrInvalidArgument, expired=ErrSnapshotExpired,
	// negative=ErrInvalidArgument; if it disagrees with the cursor,
	// ErrCursorInvalid.
	ListCaptures(ctx context.Context, projectID string, filter CaptureFilter) (CapturePage, error)

	// GetCapture returns the metadata of a capture in the project.
	GetCapture(ctx context.Context, projectID, captureID string) (Capture, error)

	// OpenBody returns the kept bytes of the requested side and its BodyRef.
	// ErrNotFound if the capture does not exist/belong or there is no body on
	// that side; ErrBodyUnavailable if the body is referenced but the blob is
	// unavailable or corrupt. The caller must close the reader.
	OpenBody(ctx context.Context, projectID, captureID string, side BodySide) (io.ReadCloser, BodyRef, error)

	// ListWebSocket pages WS/WSS messages of a capture in the project, in
	// ascending Sequence order. filter.SnapshotSeq follows the same watermark
	// semantics as ListCaptures.
	ListWebSocket(ctx context.Context, projectID, captureID string, filter WebSocketFilter) (WebSocketPage, error)

	// OpenWebSocketBody returns the kept bytes of a WS/WSS message and its
	// BodyRef. ACL identical to OpenBody: project required, capture and
	// sequence must belong to the project (ErrNotFound), missing or corrupt
	// blob -> ErrBodyUnavailable. The caller must close the reader.
	// api exposes it only on the WS body raw route.
	OpenWebSocketBody(ctx context.Context, projectID, captureID string, sequence int64) (io.ReadCloser, BodyRef, error)
}

// StoreStats is the operational status exposed by health and diagnostics.
type StoreStats struct {
	Captures      int64      `json:"captures"`
	BodyBlobs     int64      `json:"body_blobs"`
	BytesOnDisk   int64      `json:"bytes_on_disk"`
	QuotaBytes    int64      `json:"quota_bytes"`
	OldestCapture *time.Time `json:"oldest_capture,omitempty"`
}

// Store is the complete boundary composed by cmd/packetloom. Modules must
// depend on the small interface they use (Writer, Reader), not on Store,
// except for composition.
type Store interface {
	Writer
	Reader

	// Stats reports usage and capacity. It exposes no internal paths or
	// secrets.
	Stats(ctx context.Context) (StoreStats, error)

	// Ready verifies operational persistence and admission. An error degrades
	// /readyz; readiness is not presented before migrations/lock/recovery.
	Ready(ctx context.Context) error

	// Close closes the writer and read connections. It is idempotent.
	Close() error
}

// ContextBuilder builds deterministic, redacted and budgeted Context Packs.
// It must read only through Reader (with a stable snapshot) and enforce a
// required projectID. Redaction is the builder's responsibility: the
// ContextPack is always redacted; raw evidence is only served through
// Reader.OpenBody with raw permission.
//
// If request.CaptureID is empty, it summarizes the snapshot of
// request.Filter; otherwise it is limited to that capture in the project.
// request.SnapshotSeq is propagated as a watermark (0=current, >0=existing
// neither future nor expired, <0 invalid, expired ErrSnapshotExpired). Same
// snapshot + same request + same versions => same pack.
type ContextBuilder interface {
	BuildContext(ctx context.Context, projectID string, request ContextRequest) (ContextPack, error)
}

// CAProvider delivers Packetloom's PUBLIC CA certificate in PEM for
// GET /v1/ca.pem. It never delivers the private key; a CA failure is not
// silently regenerated.
type CAProvider interface {
	CAPEM(ctx context.Context) ([]byte, error)
}
