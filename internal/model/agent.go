package model

import "time"

// Agent surface types: search, site map, status, dynamic tokens and active
// capability (replay/probe).

// SearchQuery is a full-text search within a project.
type SearchQuery struct {
	// Q is the search text. With Raw=false it is searched as a literal phrase.
	Q string `json:"q"`
	// Raw enables FTS5 syntax (AND/OR/NOT/NEAR, prefixes with *).
	Raw bool `json:"raw,omitempty"`
	// Fields restricts columns: url, req_headers, req_body, resp_headers,
	// resp_body. Empty = all.
	Fields  []string `json:"fields,omitempty"`
	Session string   `json:"session,omitempty"`
	Host    string   `json:"host,omitempty"`
	Limit   int      `json:"limit,omitempty"`
	// Before pages backwards (numeric cursor returned as next_cursor).
	Before int64 `json:"before,omitempty"`
}

// SearchHit is an internal result: capture and position in the index.
type SearchHit struct {
	Capture Capture
	Rowid   int64
}

// SearchResultItem is a compact search result for agents.
type SearchResultItem struct {
	CaptureID string    `json:"capture_id"`
	StartedAt time.Time `json:"started_at"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	Status    int       `json:"status,omitempty"`
	Session   string    `json:"session,omitempty"`
	Field     string    `json:"match_field,omitempty"`
	Snippet   string    `json:"snippet,omitempty"`
}

// SearchResult is a page of search results.
type SearchResult struct {
	Items      []SearchResultItem `json:"items"`
	NextCursor string             `json:"next_cursor"`
	// IndexLag is the number of captures not yet indexed (recent results
	// may be missing while it is > 0).
	IndexLag int64 `json:"index_lag"`
}

// CompactCapture is a one-line view of a capture for agent listings (saves
// context).
type CompactCapture struct {
	ID        string    `json:"id"`
	Sequence  int64     `json:"seq"`
	StartedAt time.Time `json:"started_at"`
	State     string    `json:"state"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`
	Status    int       `json:"status,omitempty"`
	RespBytes int64     `json:"resp_bytes,omitempty"`
	MIME      string    `json:"mime,omitempty"`
	Session   string    `json:"session,omitempty"`
	ReplayOf  string    `json:"replay_of,omitempty"`
}

// HostFilter bounds the site map.
type HostFilter struct {
	Session    string `json:"session,omitempty"`
	HostSuffix string `json:"host_suffix,omitempty"`
}

// ServiceStatus is the operational status an agent checks before trusting
// that its captures are being stored.
type ServiceStatus struct {
	Version           string `json:"version"`
	Ready             bool   `json:"ready"`
	Degraded          string `json:"degraded,omitempty"`
	InflightCaptures  int    `json:"inflight_captures"`
	MaxConcurrent     int    `json:"max_concurrent_captures"`
	AdmissionWaiting  int    `json:"admission_waiting"`
	AdmissionRejected int64  `json:"admission_rejected_total"`
	DBBytes           int64  `json:"db_bytes"`
	WALBytes          int64  `json:"wal_bytes"`
	FTSBytes          int64  `json:"fts_bytes"`
	BlobBytes         int64  `json:"blob_bytes"`
	BlobCapacity      int64  `json:"blob_capacity_bytes"`
	QuotaBytes        int64  `json:"quota_bytes"`
	IndexLag          int64  `json:"search_index_lag"`
}

// TokenRequest requests a dynamic token.
type TokenRequest struct {
	AgentID     string   `json:"agent_id"`
	Permissions []string `json:"permissions"`
	// TTLSeconds: 0 = 24 h; maximum 30 days.
	TTLSeconds int64 `json:"ttl_seconds,omitempty"`
}

// TokenInfo describes a dynamic token (never includes the secret).
type TokenInfo struct {
	ID          string     `json:"id"`
	AgentID     string     `json:"agent_id"`
	Permissions []string   `json:"permissions"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// IssuedToken is the issuance response: the plaintext token is shown ONCE.
type IssuedToken struct {
	TokenInfo
	Token string `json:"token"`
}

// ReplayMutations describes how to modify the original request.
type ReplayMutations struct {
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	QuerySet   map[string]string `json:"query_set,omitempty"`
	QueryDel   []string          `json:"query_del,omitempty"`
	HeadersSet map[string]string `json:"headers_set,omitempty"`
	HeadersDel []string          `json:"headers_del,omitempty"`
	// Body replaces the body (text). BodyBase64 replaces it with bytes.
	Body       *string `json:"body,omitempty"`
	BodyBase64 *string `json:"body_base64,omitempty"`
	// JSONSet sets values in a JSON body by dot path ("user.id",
	// "items.0.name").
	JSONSet map[string]any `json:"json_set,omitempty"`
}

// ReplayRequest asks to resend a capture with mutations.
type ReplayRequest struct {
	Mutations ReplayMutations `json:"mutations"`
	// Session labels the new capture; empty uses the requester's or the
	// original's.
	Session         string `json:"session,omitempty"`
	FollowRedirects bool   `json:"follow_redirects,omitempty"`
	TimeoutMS       int    `json:"timeout_ms,omitempty"`
	// MaxBodyBytes bounds the returned response body (not the captured one).
	MaxBodyBytes int64 `json:"max_body_bytes,omitempty"`
	// ClientOperationID idempotently identifies the command. Empty generates
	// a random one and the result returns it in OperationID.
	ClientOperationID string `json:"client_operation_id,omitempty"`
}

// ResponseDiff compares a replay's response against the original.
type ResponseDiff struct {
	OriginalStatus int      `json:"original_status"`
	StatusChanged  bool     `json:"status_changed"`
	LengthDelta    int64    `json:"length_delta"`
	BodyEqual      bool     `json:"body_equal"`
	Similarity     float64  `json:"similarity"`
	HeadersAdded   []string `json:"headers_added,omitempty"`
	HeadersRemoved []string `json:"headers_removed,omitempty"`
	HeadersChanged []string `json:"headers_changed,omitempty"`
}

// ReplayResult is the result of a replay.
type ReplayResult struct {
	OperationID   string        `json:"operation_id,omitempty"`
	CaptureID     string        `json:"capture_id,omitempty"`
	ReplayOf      string        `json:"replay_of"`
	Method        string        `json:"method"`
	URL           string        `json:"url"`
	Status        int           `json:"status"`
	Headers       []Header      `json:"headers"`
	Body          string        `json:"body,omitempty"`
	BodyBase64    string        `json:"body_base64,omitempty"`
	BodyBytes     int64         `json:"body_bytes"`
	BodyTruncated bool          `json:"body_truncated"`
	DurationMS    int64         `json:"duration_ms"`
	Error         string        `json:"error,omitempty"`
	Diff          *ResponseDiff `json:"diff,omitempty"`
}

// ProbeRequest asks for a test template over a capture.
type ProbeRequest struct {
	// Template: auth_strip, method_swap, id_swap.
	Template string `json:"template"`
	// Params restricts parameters (id_swap); empty = all.
	Params      []string `json:"params,omitempty"`
	Session     string   `json:"session,omitempty"`
	MaxVariants int      `json:"max_variants,omitempty"`
	TimeoutMS   int      `json:"timeout_ms,omitempty"`
	// ClientOperationID idempotently identifies the command. Empty generates
	// a random one and the result returns it in OperationID.
	ClientOperationID string `json:"client_operation_id,omitempty"`
}

// ProbeVariant is the compact result of a variant.
type ProbeVariant struct {
	Variant     string   `json:"variant"`
	CaptureID   string   `json:"capture_id,omitempty"`
	Status      int      `json:"status"`
	LengthDelta int64    `json:"length_delta"`
	Similarity  float64  `json:"similarity"`
	Flags       []string `json:"flags,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// ProbeResult summarizes a template. Flags are heuristics, not verdicts.
type ProbeResult struct {
	OperationID    string         `json:"operation_id,omitempty"`
	Template       string         `json:"template"`
	ReplayOf       string         `json:"replay_of"`
	OriginalStatus int            `json:"original_status"`
	Variants       []ProbeVariant `json:"variants"`
	Summary        string         `json:"summary"`
}

// States of a replay/probe action and its variants in the durable journal.
const (
	ActionStateReserved    = "reserved"
	ActionStateDispatching = "dispatching"
	ActionStateTerminal    = "terminal"
	ActionStateUnresolved  = "unresolved"
	ActionStateAbandoned   = "abandoned"
	ActionStateExpired     = "expired"
	ActionKindReplay       = "replay"
	ActionKindProbe        = "probe"
	ActionEventAbandon     = "abandon"
	ActionErrorNotSent     = "not_sent"
	ActionErrorPreSend     = "pre_send_error"
	ActionErrorPostSend    = "post_send_error"
	ActionErrorTimeout     = "timeout"
	ActionErrorUpstream    = "upstream_error"
	ActionErrorCaptureWait = "capture_wait_timeout"
	ActionErrorCaptureMiss = "capture_missing"
	ActionErrorCanceled    = "canceled"
	ActionErrorRateLimited = "rate_limited"
	ActionErrorInvalidReq  = "invalid_request"
	ActionErrorUnresolved  = "unresolved"
	ActionErrorAbandoned   = "abandoned"
	ActionErrorExpired     = "expired"
	ActionErrorInternal    = "internal"
)

// ActionRecord is the durable row of an action (replay/probe).
type ActionRecord struct {
	ID            string                `json:"id"`
	ProjectID     string                `json:"project_id"`
	Action        string                `json:"action"`
	OperationID   string                `json:"operation_id"`
	CommandSHA256 string                `json:"command_sha256"`
	AgentID       string                `json:"agent_id"`
	Session       string                `json:"session"`
	State         string                `json:"state"`
	PossiblySent  bool                  `json:"possibly_sent"`
	SnapshotSeq   int64                 `json:"snapshot_seq"`
	CaptureID     string                `json:"capture_id,omitempty"`
	ErrorClass    string                `json:"error_class,omitempty"`
	OutcomeJSON   string                `json:"outcome_json,omitempty"`
	CreatedAt     time.Time             `json:"created_at"`
	UpdatedAt     time.Time             `json:"updated_at"`
	CompletedAt   *time.Time            `json:"completed_at,omitempty"`
	Variants      []ActionVariantRecord `json:"variants,omitempty"`
}

// ActionVariantRecord is a durable variant of an action.
type ActionVariantRecord struct {
	ActionID      string    `json:"action_id"`
	VariantIndex  int       `json:"variant_index"`
	VariantSHA256 string    `json:"variant_sha256"`
	State         string    `json:"state"`
	PossiblySent  bool      `json:"possibly_sent"`
	CaptureID     string    `json:"capture_id,omitempty"`
	ErrorClass    string    `json:"error_class,omitempty"`
	OutcomeJSON   string    `json:"outcome_json,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ActionVariantReservation declares a variant when reserving an action.
type ActionVariantReservation struct {
	VariantIndex  int    `json:"variant_index"`
	VariantSHA256 string `json:"variant_sha256"`
}

// ActionReservation is the atomic reservation entry of an action.
type ActionReservation struct {
	ProjectID     string
	Action        string
	OperationID   string
	CommandSHA256 string
	AgentID       string
	Session       string
	CaptureID     string
	SnapshotSeq   int64
	OutcomeJSON   string
	Variants      []ActionVariantReservation
}

// ActionReservationResult is the result of ReserveAction. Created=false
// indicates the action already existed (terminal) and must be reconstructed.
type ActionReservationResult struct {
	Created  bool
	Action   ActionRecord
	Variants []ActionVariantRecord
}

// ActionRecoveryReport summarizes an action reconciliation at startup.
type ActionRecoveryReport struct {
	ReservedClosed       int64 `json:"reserved_closed"`
	DispatchingRecovered int64 `json:"dispatching_recovered"`
	UnresolvedRecovered  int64 `json:"unresolved_recovered"`
	RemainingUnresolved  int64 `json:"remaining_unresolved"`
}
