// Package model fixes Packetloom's v1 DTOs, states, errors and contracts.
//
// It is the sole owner of the JSON representations crossing modules
// (store, capture, api, context) and of the sentinel errors those modules
// share. It contains no I/O, scope decisions or authorization logic: only
// structs, constants and boundary signatures.
//
// Field and value names are part of the contract published in
// the API contract. Changing them breaks consumers and requires a version.
package model

import "errors"

// Sentinel errors shared by all modules. Consumers must compare with
// errors.Is/errors.As; implementations may wrap them with
// fmt.Errorf("%w: detail", ...) but must never replace them with ad hoc errors.
var (
	// ErrNotFound indicates the resource does not exist or belongs to another
	// project. A foreign record is never returned: for the consumer it is
	// indistinguishable from missing.
	ErrNotFound = errors.New("packetloom: not found")

	// ErrInvalidArgument indicates a malformed or out-of-range parameter
	// (empty projectID, unknown body side, negative limits, etc.).
	ErrInvalidArgument = errors.New("packetloom: invalid argument")

	// ErrUnauthenticated indicates a missing, malformed, unknown or revoked
	// credential. It never reveals whether the token existed.
	ErrUnauthenticated = errors.New("packetloom: unauthenticated")

	// ErrPermissionDenied indicates an authenticated Principal lacking the
	// permission required for the operation.
	ErrPermissionDenied = errors.New("packetloom: permission denied")

	// ErrQuotaExceeded indicates capture admission must be rejected before the
	// forward due to quota, reserved margin or full disk. Nothing is
	// acknowledged as durable when this error is returned.
	ErrQuotaExceeded = errors.New("packetloom: capacity exceeded")

	// ErrBodyUnavailable indicates a capture references a body whose durable
	// copy is unavailable or corrupt. It is distinct from "no body".
	ErrBodyUnavailable = errors.New("packetloom: body unavailable")

	// ErrPayloadTooLarge indicates an API/MCP request or response exceeds the
	// configured limit for that operation. It is applied by api; store and
	// capture do not use it for captured bodies (those are truncated and
	// declared).
	ErrPayloadTooLarge = errors.New("packetloom: payload too large")

	// ErrCursorInvalid indicates a missing or corrupt opaque cursor, or one
	// bound to another project/filters. The cursor never grants authorization.
	ErrCursorInvalid = errors.New("packetloom: invalid cursor")

	// ErrSnapshotExpired indicates the requested snapshot_seq/cursor can no
	// longer be honored because retention removed rows or blobs within its
	// range and the store cannot deliver the page without presenting it as
	// complete. It is distinct from ErrCursorInvalid (malformed or foreign
	// cursor) and from PageCompletenessPartial (servable page declared
	// incomplete).
	ErrSnapshotExpired = errors.New("packetloom: snapshot expired")

	// ErrRateLimited indicates the requester exceeded its active traffic quota
	// (replay/probe). The API maps it to 429 with Retry-After.
	ErrRateLimited = errors.New("packetloom: rate limited")

	// ErrOperationConflict indicates the operation_id already exists for the
	// same action but with a different command.
	ErrOperationConflict = errors.New("packetloom: operation id already used with a different request")

	// ErrOperationInProgress indicates another execution with the same
	// operation_id is reserved or dispatching.
	ErrOperationInProgress = errors.New("packetloom: operation already in progress")

	// ErrOperationUnresolved indicates the operation may have been sent and its
	// outcome could not be confirmed yet; it is not resent.
	ErrOperationUnresolved = errors.New("packetloom: operation outcome unresolved")

	// ErrOperationAbandoned indicates an operator closed the operation without
	// a confirmed outcome; it is not resent.
	ErrOperationAbandoned = errors.New("packetloom: operation abandoned")

	// ErrOperationExpired indicates the operation's durable evidence was purged
	// by retention; it is never resent with the same operation_id.
	ErrOperationExpired = errors.New("packetloom: operation expired")
)
