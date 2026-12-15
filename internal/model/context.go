package model

import "time"

// ContextSchemaVersion is the Context Pack v2 schema version (adds optional
// correlations with opaque HMAC scope).
const ContextSchemaVersion = 2

// Safety limits for Context Pack construction. The effective budget is
// min(request.MaxBytes (or configured default), MaxContextBytes). MaxCaptures
// bounds enumeration work in addition to the budget.
const (
	MaxContextBytes        int64 = 1 << 20
	DefaultContextCaptures       = 500
	MaxContextCaptures           = 2000
)

// TokenEstimatorBytesDiv4V1 declares the token estimation heuristic.
// It is an ESTIMATE, never an exact token count.
const TokenEstimatorBytesDiv4V1 = "bytes_div_4_v1" // #nosec G101 -- public estimator identifier, not a credential

// RedactionPolicyDefaultV1 is the redaction policy always applied to Context
// Packs. Context is never delivered unredacted; access to raw evidence
// requires raw permission and the bodies endpoint.
const RedactionPolicyDefaultV1 = "default-v1"

// RedactionPolicyNone declares a pack built with global redaction off
// (config "redaction": "off"): values come out complete.
const RedactionPolicyNone = "none"

// Completeness declares the completeness state of a Context Pack relative to
// its snapshot. "partial" or "unknown" are not negative security results.
type Completeness string

const (
	CompletenessComplete Completeness = "complete"
	CompletenessPartial  Completeness = "partial"
	CompletenessUnknown  Completeness = "unknown"
)

// TimeRange declares the time window covered by a summary.
type TimeRange struct {
	Since *time.Time `json:"since,omitempty"`
	Until *time.Time `json:"until,omitempty"`
}

// ContextRequest defines which bounded snapshot is summarized in a Context
// Pack.
//
// If CaptureID is non-empty, the pack is limited to that capture (it must
// belong to the project) and Filter is not applied. If CaptureID is empty, the
// snapshot defined by Filter is summarized with the same criteria as
// GET /v1/captures; optional Filter.CaptureID restricts the snapshot to an
// exact capture.
//
// MaxBytes == 0 uses the configured default budget; it is clamped to
// MaxContextBytes. MaxCaptures == 0 uses DefaultContextCaptures; it is clamped
// to MaxContextCaptures.
//
// SnapshotSeq lets the pack be built over the same set returned by
// ListCaptures: 0 = current snapshot; >0 = existing watermark neither future
// nor expired; <0 invalid; expired → ErrSnapshotExpired.
type ContextRequest struct {
	CaptureID   string       `json:"capture_id,omitempty"`
	Filter      CaptureQuery `json:"filter"`
	MaxBytes    int64        `json:"max_bytes,omitempty"`
	MaxCaptures int          `json:"max_captures,omitempty"`
	SnapshotSeq int64        `json:"snapshot_seq,omitempty"`
	// Correlations declares explicit grouping policies by selector values.
	// Requires raw permission in the API; values are never emitted.
	Correlations []ContextCorrelationPolicy `json:"correlations,omitempty"`
}

// ContextSelector identifies a capture value for correlation.
// Location: query|header|json; Source: request|response.
// For query/header Name is used; for json Path is used (dot path with
// indices).
type ContextSelector struct {
	Source   string `json:"source"`
	Location string `json:"location"`
	Name     string `json:"name,omitempty"`
	Path     string `json:"path,omitempty"`
}

// ContextCorrelationPolicy groups captures by the canonical value of their
// selectors. The name is a stable slug.
type ContextCorrelationPolicy struct {
	Name      string            `json:"name"`
	Selectors []ContextSelector `json:"selectors"`
}

// ContextCorrelationGroup is a group with an opaque HMAC scope. Selector
// values are never included.
type ContextCorrelationGroup struct {
	Scope      string         `json:"scope"`
	Captures   int            `json:"captures"`
	Operations map[string]int `json:"operations,omitempty"`
	Refs       []string       `json:"refs"`
}

// ContextCorrelationSummary groups the results of a policy. TotalGroups is
// the number of groups before applying the budget.
type ContextCorrelationSummary struct {
	Name        string                    `json:"name"`
	TotalGroups int                       `json:"total_groups"`
	Truncated   bool                      `json:"truncated"`
	Groups      []ContextCorrelationGroup `json:"groups"`
}

// ContextSnapshot identifies the exact snapshot the pack was built over. Seq
// is the commit watermark (snapshot_seq) from the first page of
// Reader.ListCaptures, not a Capture.Sequence.
type ContextSnapshot struct {
	ID        string `json:"id"`
	Seq       int64  `json:"seq"`
	ProjectID string `json:"project_id"`
	Captures  int    `json:"captures"`
}

// ContextSummary is the aggregated summary of the snapshot.
type ContextSummary struct {
	Captures          int            `json:"captures"`
	Operations        int            `json:"operations"`
	Hosts             []string       `json:"hosts"`
	Methods           map[string]int `json:"methods"`
	Statuses          map[string]int `json:"statuses"`
	WebSocketMessages int            `json:"websocket_messages"`
	Window            TimeRange      `json:"window"`
}

// ContextInventoryItem groups an observed endpoint with its refs.
// Operation is the deterministic route/operation label (for example
// "/v1/items/{n}"); it does not invent sessions by temporal proximity.
type ContextInventoryItem struct {
	Operation string         `json:"operation"`
	Host      string         `json:"host"`
	Method    string         `json:"method"`
	Count     int            `json:"count"`
	Statuses  map[string]int `json:"statuses,omitempty"`
	Refs      []string       `json:"refs"`
}

// ContextOperation details an operation with field distribution.
type ContextOperation struct {
	Operation        string                     `json:"operation"`
	Host             string                     `json:"host"`
	Method           string                     `json:"method"`
	Count            int                        `json:"count"`
	Refs             []string                   `json:"refs"`
	RequestFields    []ContextFieldDistribution `json:"request_fields,omitempty"`
	ResponseFields   []ContextFieldDistribution `json:"response_fields,omitempty"`
	ResponseStatuses map[string]int             `json:"response_statuses,omitempty"`
}

// ContextFieldDistribution declares observed values of a field.
// Missing counts captures where the field was not present; Distinct is the
// total number of distinct values, even when Values is bounded.
type ContextFieldDistribution struct {
	Name            string              `json:"name"`
	Location        string              `json:"location"`
	Distinct        int                 `json:"distinct"`
	Missing         int                 `json:"missing"`
	Values          []ContextFieldValue `json:"values,omitempty"`
	ValuesTruncated bool                `json:"values_truncated"`
}

// ContextFieldValue is an observed value with its frequency.
type ContextFieldValue struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// ContextWebSocketTransition summarizes the message sequence of a WS/WSS
// connection. CaptureID is the connection identity (parent capture).
type ContextWebSocketTransition struct {
	CaptureID  string                   `json:"capture_id"`
	Messages   int                      `json:"messages"`
	LongestRun int                      `json:"longest_run"`
	Changes    []ContextWebSocketChange `json:"changes"`
}

// ContextWebSocketChange is an event included in the transition.
type ContextWebSocketChange struct {
	Sequence      int64     `json:"sequence"`
	Direction     Direction `json:"direction"`
	Opcode        Opcode    `json:"opcode"`
	Time          time.Time `json:"time"`
	ObservedBytes int64     `json:"observed_bytes"`
}

// ContextOmission declares data left out of the pack and why.
// Nothing is silently omitted: a partial pack declares it. Count==0
// declares unknown magnitude (for example, a cutoff due to max_captures); it
// does not mean zero omissions.
type ContextOmission struct {
	Kind   string   `json:"kind"`
	Reason string   `json:"reason"`
	Count  int      `json:"count"`
	Refs   []string `json:"refs,omitempty"`
}

// ContextOmission Kind.
const (
	OmissionKindCaptures     = "captures"
	OmissionKindOperations   = "operations"
	OmissionKindFields       = "fields"
	OmissionKindValues       = "values"
	OmissionKindWebSocket    = "websocket"
	OmissionKindCorrelations = "correlations"
)

// ContextOmission Reason. missing/truncated/redacted/unknown/unsupported
// describe the input, not a negative security result.
const (
	OmissionReasonBudget      = "budget"
	OmissionReasonRetention   = "retention"
	OmissionReasonTruncated   = "truncated"
	OmissionReasonRedacted    = "redacted"
	OmissionReasonUnknown     = "unknown"
	OmissionReasonUnsupported = "unsupported"
	OmissionReasonMissing     = "missing"
)

// ContextBudget declares the budget and actual consumption of the pack.
// MaxBytes is the effective budget (budget_bytes clamped to MaxContextBytes);
// Bytes is the stabilized serialized size. Exhausted is true if there is at
// least one omission with reason="budget" (bytes, max_captures, view caps or
// body scan budget): it does not imply Bytes==MaxBytes.
// EstimatedTokens uses TokenEstimatorBytesDiv4V1 and is an estimate.
type ContextBudget struct {
	MaxBytes        int64  `json:"max_bytes"`
	Bytes           int64  `json:"bytes"`
	EstimatedTokens int64  `json:"estimated_tokens"`
	TokenEstimator  string `json:"token_estimator"`
	Exhausted       bool   `json:"exhausted"`
}

// ContextPack is a deterministic, redacted and budgeted Context Pack.
//
// Same snapshot + same ContextRequest + same versions produce the same pack.
// Refs point to canonical evidence (see CaptureRef et al.); original content is
// only served with raw permission.
type ContextPack struct {
	SchemaVersion int                          `json:"schema_version"`
	Source        Producer                     `json:"source"`
	Snapshot      ContextSnapshot              `json:"snapshot"`
	Refs          []string                     `json:"refs"`
	Summary       ContextSummary               `json:"summary"`
	Inventory     []ContextInventoryItem       `json:"inventory"`
	Operations    []ContextOperation           `json:"operations"`
	Fields        []ContextFieldDistribution   `json:"fields"`
	WebSocket     []ContextWebSocketTransition `json:"websocket_transitions"`
	Correlations  []ContextCorrelationSummary  `json:"correlations,omitempty"`
	Omissions     []ContextOmission            `json:"omissions"`
	Completeness  Completeness                 `json:"completeness"`
	// Redaction is the applied policy; always RedactionPolicyDefaultV1.
	Redaction string        `json:"redaction"`
	Budget    ContextBudget `json:"budget"`
}
