package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	pctx "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
)

// ErrorCode is the stable identifier of a REST v1 API error.
// Clients must branch on code, never on the message text.
type ErrorCode string

const (
	// CodeUnauthorized: missing, malformed, or invalid credential.
	CodeUnauthorized ErrorCode = "unauthorized"
	// CodeForbidden: valid credential without the required permission.
	CodeForbidden ErrorCode = "forbidden"
	// CodeNotFound: the resource does not exist or belongs to another project.
	// Both cases are indistinguishable.
	CodeNotFound ErrorCode = "not_found"
	// CodeInvalidArgument: malformed or out-of-range parameter.
	CodeInvalidArgument ErrorCode = "invalid_argument"
	// CodeInvalidCursor: corrupt opaque cursor or one bound to other filters,
	// project, or snapshot.
	CodeInvalidCursor ErrorCode = "invalid_cursor"
	// CodeBodyUnavailable: the capture references a body whose durable copy is
	// unavailable. It is distinct from "no body" (ErrNotFound).
	CodeBodyUnavailable ErrorCode = "body_unavailable"
	// CodeSnapshotInvalidated: retention invalidated the query snapshot.
	CodeSnapshotInvalidated ErrorCode = "snapshot_invalidated"
	// CodePayloadTooLarge: the request exceeds the accepted byte limit.
	CodePayloadTooLarge ErrorCode = "payload_too_large"
	// CodeQuotaExceeded: capacity/quota exhausted; admission rejected.
	CodeQuotaExceeded ErrorCode = "quota_exceeded"
	// CodeConflict: the operation conflicts with durable state
	// (expired lease, exhausted attempts).
	CodeConflict ErrorCode = "conflict"
	// CodeUnavailable: persistence, admission, or CA not operational.
	CodeUnavailable ErrorCode = "unavailable"
	// CodeInternal: internal failure with no detail exposed to the client.
	CodeInternal ErrorCode = "internal"
	// CodeOriginForbidden: Origin not allowed by API policy.
	CodeOriginForbidden ErrorCode = "origin_forbidden"
	// CodeHostForbidden: Host header outside the allowlist.
	CodeHostForbidden ErrorCode = "host_forbidden"
	// CodeMethodNotAllowed: HTTP method not supported by the route.
	CodeMethodNotAllowed ErrorCode = "method_not_allowed"
	// CodeRateLimited: active traffic (replay/probe) quota exceeded.
	CodeRateLimited ErrorCode = "rate_limited"
	// CodeOperationExpired: durable evidence of a replay/probe operation was
	// purged by retention; operation_id is not resent.
	CodeOperationExpired ErrorCode = "operation_expired"
	// CodeFeatureDisabled: the requested endpoint or tool belongs to a feature
	// that is not enabled in this instance.
	CodeFeatureDisabled ErrorCode = "feature_disabled"
)

var errFeatureDisabled = errors.New("api: feature disabled")

// ErrorBody is the documented error body.
type ErrorBody struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

// ErrorResponse is the JSON envelope of every REST v1 error.
type ErrorResponse struct {
	Error     ErrorBody `json:"error"`
	RequestID string    `json:"request_id"`
}

// statusForCode maps a stable code to its HTTP status.
func statusForCode(code ErrorCode) int {
	switch code {
	case CodeUnauthorized:
		return http.StatusUnauthorized
	case CodeForbidden, CodeOriginForbidden, CodeHostForbidden:
		return http.StatusForbidden
	case CodeNotFound, CodeFeatureDisabled:
		return http.StatusNotFound
	case CodeInvalidArgument:
		return http.StatusBadRequest
	case CodeInvalidCursor:
		return http.StatusUnprocessableEntity
	case CodeBodyUnavailable, CodeSnapshotInvalidated, CodeConflict:
		return http.StatusConflict
	case CodePayloadTooLarge:
		return http.StatusRequestEntityTooLarge
	case CodeQuotaExceeded:
		return http.StatusInsufficientStorage
	case CodeUnavailable:
		return http.StatusServiceUnavailable
	case CodeMethodNotAllowed:
		return http.StatusMethodNotAllowed
	case CodeRateLimited:
		return http.StatusTooManyRequests
	case CodeOperationExpired:
		return http.StatusGone
	case CodeInternal:
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}

// safeMessage returns the fixed message per code. err.Error() is never
// serialized so paths, SQL, tokens, and internal details are not exposed.
func safeMessage(code ErrorCode) string {
	switch code {
	case CodeUnauthorized:
		return "authentication required or credential invalid"
	case CodeForbidden:
		return "credential lacks the required permission"
	case CodeNotFound:
		return "resource not found"
	case CodeFeatureDisabled:
		return "feature is disabled"
	case CodeInvalidArgument:
		return "invalid request parameter"
	case CodeInvalidCursor:
		return "cursor is invalid or bound to other filters"
	case CodeBodyUnavailable:
		return "body evidence is unavailable"
	case CodeSnapshotInvalidated:
		return "snapshot was invalidated by retention"
	case CodePayloadTooLarge:
		return "payload exceeds the configured limit"
	case CodeQuotaExceeded:
		return "capacity exceeded"
	case CodeConflict:
		return "request conflicts with the resource state"
	case CodeUnavailable:
		return "service temporarily unavailable"
	case CodeOriginForbidden:
		return "origin is not allowed"
	case CodeHostForbidden:
		return "host header is not allowed"
	case CodeMethodNotAllowed:
		return "method not allowed"
	case CodeRateLimited:
		return "active traffic rate limit exceeded; retry later"
	case CodeOperationExpired:
		return "operation evidence expired; use a new operation id"
	default:
		return "internal error"
	}
}

// writeError writes a JSON ErrorResponse. It never includes the original error.
func writeError(w http.ResponseWriter, r *http.Request, code ErrorCode, message string) {
	if message == "" {
		message = safeMessage(code)
	}
	status := statusForCode(code)
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if code == CodeUnauthorized && h.Get("WWW-Authenticate") == "" {
		h.Set("WWW-Authenticate", `Bearer realm="packetloom"`)
	}
	if code == CodeRateLimited && h.Get("Retry-After") == "" {
		h.Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorResponse{
		Error:     ErrorBody{Code: code, Message: message},
		RequestID: requestIDFrom(r.Context()),
	})
}

// writeModelError translates contract errors into the REST response and logs
// only the internal detail.
func writeModelError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	code := codeForError(err)
	if code == CodeInternal || code == CodeUnavailable {
		if logger != nil {
			logger.ErrorContext(r.Context(), "api: request failed",
				"request_id", requestIDFrom(r.Context()),
				"code", string(code),
				"err", err,
			)
		}
	}
	writeError(w, r, code, "")
}

// codeForError maps model sentinel errors to API codes.
func codeForError(err error) ErrorCode {
	switch {
	case err == nil:
		return CodeInternal
	case errors.Is(err, model.ErrUnauthenticated):
		return CodeUnauthorized
	case errors.Is(err, model.ErrPermissionDenied):
		return CodeForbidden
	case errors.Is(err, errFeatureDisabled):
		return CodeFeatureDisabled
	case errors.Is(err, model.ErrNotFound):
		return CodeNotFound
	case errors.Is(err, model.ErrInvalidArgument):
		return CodeInvalidArgument
	case errors.Is(err, pctx.ErrBudgetTooSmall):
		return CodeInvalidArgument
	case errors.Is(err, model.ErrCursorInvalid):
		return CodeInvalidCursor
	case errors.Is(err, model.ErrSnapshotExpired):
		return CodeSnapshotInvalidated
	case errors.Is(err, model.ErrBodyUnavailable):
		return CodeBodyUnavailable
	case errors.Is(err, model.ErrPayloadTooLarge):
		return CodePayloadTooLarge
	case errors.Is(err, model.ErrQuotaExceeded):
		return CodeQuotaExceeded
	case errors.Is(err, model.ErrRateLimited):
		return CodeRateLimited
	case errors.Is(err, model.ErrOperationConflict), errors.Is(err, model.ErrOperationInProgress),
		errors.Is(err, model.ErrOperationUnresolved), errors.Is(err, model.ErrOperationAbandoned):
		return CodeConflict
	case errors.Is(err, model.ErrOperationExpired):
		return CodeOperationExpired
	case errors.Is(err, errServiceUnavailable):
		return CodeUnavailable
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return CodeUnavailable
	default:
		return CodeInternal
	}
}

// methodNotAllowed responds 405 JSON with the corresponding Allow header.
func methodNotAllowed(w http.ResponseWriter, r *http.Request, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, r, CodeMethodNotAllowed, "")
}
