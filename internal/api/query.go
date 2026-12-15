package api

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

// invalidParamError describes an invalid request parameter. It wraps
// model.ErrInvalidArgument so REST and MCP share the classification. The
// message (param/reason) is fixed parser text returned to the client so it can
// fix the request; it must never include internal data.
type invalidParamError struct {
	param  string
	reason string
}

func (e *invalidParamError) Error() string {
	return "invalid parameter " + e.param + ": " + e.reason
}

func (e *invalidParamError) Unwrap() error { return model.ErrInvalidArgument }

func invalidParam(param, reason string) error {
	return &invalidParamError{param: param, reason: reason}
}

// rejectUnknown rejects undocumented parameters and repeated values. An unknown
// filter (for example project_id) is not silently ignored.
func rejectUnknown(values url.Values, allowed map[string]bool) error {
	for key, list := range values {
		if !allowed[key] {
			return invalidParam(key, "unknown query parameter")
		}
		if len(list) > 1 {
			return invalidParam(key, "duplicate query parameter")
		}
	}
	return nil
}

func oneValue(values url.Values, key string) (string, bool) {
	list, ok := values[key]
	if !ok || len(list) != 1 {
		return "", false
	}
	return list[0], true
}

// parseCaptureQuery parses the common capture filters. Limits and cursor are
// validated in parseCaptureFilter.
func parseCaptureQuery(values url.Values) (model.CaptureQuery, error) {
	var query model.CaptureQuery

	if raw, ok := oneValue(values, "capture_id"); ok {
		captureID, err := parseID("capture_id", raw)
		if err != nil {
			return query, err
		}
		query.CaptureID = captureID
	}
	if raw, ok := oneValue(values, "host"); ok {
		host := strings.TrimSpace(raw)
		if host == "" || len(host) > 255 || !isSafeHost(host) {
			return query, invalidParam("host", "must be a host name or host:port")
		}
		query.Host = host
	}
	if raw, ok := oneValue(values, "method"); ok {
		method := strings.TrimSpace(raw)
		if method == "" || len(method) > 16 || !isHTTPToken(method) {
			return query, invalidParam("method", "must be an HTTP method token")
		}
		query.Method = method
	}
	if raw, ok := oneValue(values, "status"); ok {
		status, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || status < 100 || status > 599 {
			return query, invalidParam("status", "must be an HTTP status between 100 and 599")
		}
		query.Status = status
	}
	if raw, ok := oneValue(values, "agent_id"); ok {
		agentID := strings.TrimSpace(raw)
		if agentID == "" || len(agentID) > 128 || !isSafeToken(agentID) {
			return query, invalidParam("agent_id", "must be a bounded identifier")
		}
		query.AgentID = agentID
	}
	if raw, ok := oneValue(values, "since"); ok {
		since, err := parseRFC3339(raw)
		if err != nil {
			return query, invalidParam("since", "must be RFC3339")
		}
		query.Since = &since
	}
	if raw, ok := oneValue(values, "until"); ok {
		until, err := parseRFC3339(raw)
		if err != nil {
			return query, invalidParam("until", "must be RFC3339")
		}
		query.Until = &until
	}
	if query.Since != nil && query.Until != nil && !query.Since.Before(*query.Until) {
		return query, invalidParam("until", "must be after since")
	}
	if err := parseAgentFilters(values, &query); err != nil {
		return query, err
	}
	return query, nil
}

// parseAgentFilters parses the agent-oriented filters.
func parseAgentFilters(values url.Values, query *model.CaptureQuery) error {
	bounded := func(key string, max int) (string, bool, error) {
		raw, ok := oneValue(values, key)
		if !ok {
			return "", false, nil
		}
		v := strings.TrimSpace(raw)
		if v == "" || len(v) > max || strings.IndexFunc(v, func(r rune) bool { return r < 0x20 }) >= 0 {
			return "", false, invalidParam(key, "must be a non-empty bounded value")
		}
		return v, true, nil
	}
	if v, ok, err := bounded("session", 64); err != nil {
		return err
	} else if ok {
		norm := cfgpkg.NormalizeSession(v)
		if norm == "" {
			return invalidParam("session", "must match [a-z0-9._-]{1,64}")
		}
		query.Session = norm
	}
	if v, ok, err := bounded("path_prefix", 512); err != nil {
		return err
	} else if ok {
		if !strings.HasPrefix(v, "/") {
			return invalidParam("path_prefix", "must start with /")
		}
		query.PathPrefix = v
	}
	if v, ok, err := bounded("url_contains", 512); err != nil {
		return err
	} else if ok {
		query.URLContains = v
	}
	if v, ok, err := bounded("host_suffix", 255); err != nil {
		return err
	} else if ok {
		if !isSafeHost(strings.TrimPrefix(v, ".")) {
			return invalidParam("host_suffix", "must be a host name")
		}
		query.HostSuffix = v
	}
	if v, ok, err := bounded("status_class", 3); err != nil {
		return err
	} else if ok {
		v = strings.TrimSuffix(strings.ToLower(v), "xx")
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 5 {
			return invalidParam("status_class", "must be 1-5 or 1xx-5xx")
		}
		query.StatusClass = n
	}
	if v, ok, err := bounded("content_type", 128); err != nil {
		return err
	} else if ok {
		query.ContentType = v
	}
	if v, ok, err := bounded("header", 512); err != nil {
		return err
	} else if ok {
		name, _, _ := strings.Cut(v, ":")
		if strings.TrimSpace(name) == "" || !isHTTPToken(strings.TrimSpace(name)) {
			return invalidParam("header", "must be name or name:value")
		}
		query.Header = v
	}
	if raw, ok := oneValue(values, "replay_of"); ok {
		id, err := parseID("replay_of", raw)
		if err != nil {
			return err
		}
		query.ReplayOf = id
	}
	return nil
}

// parseCaptureFilter adds pagination to CaptureQuery.
func parseCaptureFilter(values url.Values) (model.CaptureFilter, error) {
	var filter model.CaptureFilter
	query, err := parseCaptureQuery(values)
	if err != nil {
		return filter, err
	}
	filter.CaptureQuery = query
	if raw, ok := oneValue(values, "limit"); ok {
		limit, err := parseLimit(raw)
		if err != nil {
			return filter, err
		}
		filter.Limit = limit
	}
	if raw, ok := oneValue(values, "cursor"); ok {
		cursor, err := parseCursor(raw)
		if err != nil {
			return filter, err
		}
		filter.Cursor = cursor
	}
	snapshotSeq, err := parseSnapshotSeq(values)
	if err != nil {
		return filter, err
	}
	if filter.Cursor != "" && snapshotSeq > 0 {
		return filter, invalidParam("snapshot_seq", "cannot be combined with cursor")
	}
	filter.SnapshotSeq = snapshotSeq
	return filter, nil
}

// parseWebSocketFilter parses the GET /v1/captures/{id}/websocket query.
func parseWebSocketFilter(values url.Values) (model.WebSocketFilter, error) {
	var filter model.WebSocketFilter
	if raw, ok := oneValue(values, "limit"); ok {
		limit, err := parseLimit(raw)
		if err != nil {
			return filter, err
		}
		filter.Limit = limit
	}
	if raw, ok := oneValue(values, "cursor"); ok {
		cursor, err := parseCursor(raw)
		if err != nil {
			return filter, err
		}
		filter.Cursor = cursor
	}
	if raw, ok := oneValue(values, "after_sequence"); ok {
		sequence, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || sequence < 0 {
			return filter, invalidParam("after_sequence", "must be a non-negative integer")
		}
		filter.AfterSequence = sequence
	}
	snapshotSeq, err := parseSnapshotSeq(values)
	if err != nil {
		return filter, err
	}
	if filter.Cursor != "" && snapshotSeq > 0 {
		return filter, invalidParam("snapshot_seq", "cannot be combined with cursor")
	}
	filter.SnapshotSeq = snapshotSeq
	return filter, nil
}

// parseContextBudget parses budget_bytes and max_captures with the contract
// limits: 0 uses the builder default; high values are clamped.
func parseContextBudget(values url.Values) (maxBytes int64, maxCaptures int, err error) {
	if raw, ok := oneValue(values, "budget_bytes"); ok {
		parsed, parseErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if parseErr != nil || parsed < 0 {
			return 0, 0, invalidParam("budget_bytes", "must be a non-negative integer")
		}
		if parsed > model.MaxContextBytes {
			parsed = model.MaxContextBytes
		}
		maxBytes = parsed
	}
	if raw, ok := oneValue(values, "max_captures"); ok {
		parsed, parseErr := strconv.Atoi(strings.TrimSpace(raw))
		if parseErr != nil || parsed < 0 {
			return 0, 0, invalidParam("max_captures", "must be a non-negative integer")
		}
		if parsed > model.MaxContextCaptures {
			parsed = model.MaxContextCaptures
		}
		maxCaptures = parsed
	}
	return maxBytes, maxCaptures, nil
}

// parseSnapshotSeq parses ?snapshot_seq= as a commit watermark: 0 is the
// current snapshot; a positive value requests an existing watermark. The store
// validates future/expired values (ErrInvalidArgument/ErrSnapshotExpired).
func parseSnapshotSeq(values url.Values) (int64, error) {
	raw, ok := oneValue(values, "snapshot_seq")
	if !ok {
		return 0, nil
	}
	sequence, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || sequence < 0 {
		return 0, invalidParam("snapshot_seq", "must be a non-negative integer")
	}
	return sequence, nil
}

// parseView parses ?view=raw|redacted on endpoints that expose a view. The
// default is redacted; raw requires raw permission and is always explicit.
func parseView(values url.Values) (raw bool, err error) {
	value, ok := oneValue(values, "view")
	if !ok {
		return false, nil
	}
	return parseViewValue(value)
}

// parseViewValue validates the view selector for REST and MCP.
func parseViewValue(value string) (bool, error) {
	switch value {
	case "", "redacted":
		return false, nil
	case "raw":
		return true, nil
	default:
		return false, invalidParam("view", "must be redacted or raw")
	}
}

// parseSequence validates a WebSocket message sequence.
func parseSequence(raw string) (int64, error) {
	sequence, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || sequence < 0 {
		return 0, invalidParam("sequence", "must be a non-negative integer")
	}
	return sequence, nil
}

func parseLimit(raw string) (int, error) {
	limit, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || limit < 0 {
		return 0, invalidParam("limit", "must be a non-negative integer")
	}
	if limit > model.MaxPageLimit {
		limit = model.MaxPageLimit
	}
	return limit, nil
}

func parseCursor(raw string) (string, error) {
	cursor := strings.TrimSpace(raw)
	if cursor == "" || len(cursor) > 1024 || !isSafeToken(cursor) {
		return "", invalidParam("cursor", "must be an opaque cursor")
	}
	return cursor, nil
}

// parseID validates an opaque resource ID (capture, message) before touching
// the store. IDs are opaque, not paths: separators and controls are rejected.
func parseID(param, raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > 256 || !isSafeToken(id) {
		return "", invalidParam(param, "must be an opaque identifier")
	}
	return id, nil
}

// parseSide validates ?side=request|response.
func parseSide(raw string) (model.BodySide, error) {
	switch model.BodySide(strings.TrimSpace(raw)) {
	case model.BodySideRequest:
		return model.BodySideRequest, nil
	case model.BodySideResponse:
		return model.BodySideResponse, nil
	default:
		return "", invalidParam("side", "must be request or response")
	}
}

func parseRFC3339(raw string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

// isSafeToken accepts the printable subset without separators used by IDs,
// cursors, and filter tokens. It avoids controls, spaces, and '/' in responses.
func isSafeToken(value string) bool {
	if value == "" {
		return false
	}
	for index := range len(value) {
		c := value[index]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '"' || c == '\'' {
			return false
		}
	}
	return true
}

// isSafeHost accepts host, IPv4, [IPv6], or host:port without spaces or paths.
func isSafeHost(value string) bool {
	for index := range len(value) {
		c := value[index]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '@' || c == '"' {
			return false
		}
	}
	return true
}

// isHTTPToken implements the RFC 9110 token subset for methods.
func isHTTPToken(value string) bool {
	for index := range len(value) {
		c := value[index]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return value != ""
}
