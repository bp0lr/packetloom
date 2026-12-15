// Package context derives bounded, deterministic Context Packs from Packetloom
// captures. It never returns raw evidence: every header, URL, query, cookie and
// structured body value that leaves this package passes through the redaction
// rules in this file. Raw evidence stays in the store and is only reachable
// through the explicit raw permission.
//
// The extraction, compaction and pack-budget semantics are maintained as part
// of Packetloom's own context package.
//
// # Snapshot
//
// With ContextRequest.CaptureID empty the builder pages Reader.ListCaptures
// with a stable cursor and anchors ContextSnapshot.Seq to the returned commit
// watermark. With CaptureID set it performs a single versioned
// Reader.ListCaptures call filtered by the exact CaptureID and the requested
// SnapshotSeq watermark, so the metadata is the version committed at that
// watermark (empty result means not found in that snapshot). It never reads
// current metadata through Reader.GetCapture. WebSocket pages are requested at
// the same watermark.
//
// # Budget
//
// The pack is serialized, measured in bytes and rebuilt with every view limit
// halved until it fits the requested budget. Summary aggregates are never
// truncated by the budget; only inventory/operation/field/value/WS views are.
// If even the minimal pack exceeds the budget, BuildContext returns
// ErrBudgetTooSmall instead of returning an oversized or falsely complete
// pack. Budget.Bytes is the serialized size of the returned pack and
// Budget.EstimatedTokens is ceil(bytes/4), labelled as an estimate.
//
// # Omissions
//
// Every truncation is declared in Omissions. A budget omission with Count == 0
// means the exact number of omitted records is unknown (for example the
// snapshot had more cursor pages than MaxCaptures or WS pages exceeded the
// per-connection cap). If any contribution to a (kind, reason) key is unknown,
// the published Count stays 0 even when other views contribute exact counters;
// unknown precision is never summed away. Completeness is complete only when no omission exists
// and the snapshot/capture states are terminal and consistent; partial and
// unknown describe input coverage, never a security verdict.
//
// Importers should alias this package (for example `pctx`) because its name
// collides with the standard library `context` package.
package context

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/packetloom/packetloom/internal/model"
)

// redactionDisabled turns off all product redaction (config
// "redaction": "off"). It is global to the process: with redaction off no
// view (REST, MCP, Context Pack, findings, snippets, replay) masks cookies,
// tokens, headers or values. Intended for controlled environments where
// agents need to see the complete evidence.
var redactionDisabled atomic.Bool

// SetRedactionDisabled enables or disables global redaction.
func SetRedactionDisabled(off bool) { redactionDisabled.Store(off) }

// RedactionDisabled reports whether global redaction is off.
func RedactionDisabled() bool { return redactionDisabled.Load() }

// RedactionPolicy returns the current policy to declare in a Context Pack.
func RedactionPolicy() string {
	if RedactionDisabled() {
		return model.RedactionPolicyNone
	}
	return model.RedactionPolicyDefaultV1
}

// RedactionMarker replaces every value classified as secret. It is a fixed
// string so repeated derivations of the same capture are byte-identical.
const RedactionMarker = "[REDACTED]"

// sensitiveKeys maps normalized structured-key names to the marker. The list is
// intentionally conservative about secrets and avoids generic words such as
// "code" or "id" that are common non-secret fields.
var sensitiveKeys = map[string]bool{
	"accesstoken":        true,
	"apikey":             true,
	"auth":               true,
	"authorization":      true,
	"authtoken":          true,
	"bearer":             true,
	"clientsecret":       true,
	"cookie":             true,
	"credential":         true,
	"credentials":        true,
	"csrf":               true,
	"csrftoken":          true,
	"idtoken":            true,
	"key":                true,
	"pass":               true,
	"passwd":             true,
	"password":           true,
	"privatekey":         true,
	"proxyauthorization": true,
	"pwd":                true,
	"refreshtoken":       true,
	"secret":             true,
	"secretkey":          true,
	"session":            true,
	"sessionid":          true,
	"sessiontoken":       true,
	"setcookie":          true,
	"sig":                true,
	"signature":          true,
	"token":              true,
	"xapikey":            true,
	"xsrf":               true,
	"xsrftoken":          true,
}

// cookieAttributes are Set-Cookie attributes whose values are not secrets and
// therefore stay readable in a redacted view.
var cookieAttributes = map[string]bool{
	"comment":     true,
	"domain":      true,
	"expires":     true,
	"httponly":    true,
	"max-age":     true,
	"partitioned": true,
	"path":        true,
	"priority":    true,
	"samesite":    true,
	"secure":      true,
	"version":     true,
}

// NormalizeSensitiveName lowercases a key or header name and removes separators
// so "X-Api-Key", "api_key" and "apiKey" share one classification.
func NormalizeSensitiveName(name string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	return strings.NewReplacer("-", "", "_", "", " ", "", ".", "").Replace(normalized)
}

// IsSensitiveName reports whether a header or structured-body key names a
// secret. It is a bounded allowlist, not universal secret detection: callers
// must keep corpus access privileged. The safe view prefers over-redacting
// (for example tokenizer) rather than publishing a credential.
func IsSensitiveName(name string) bool {
	if RedactionDisabled() {
		return false
	}
	decoded := name
	if value, err := url.QueryUnescape(name); err == nil && value != name {
		decoded = value
	}
	return isSensitiveNormalized(NormalizeSensitiveName(decoded))
}

func isSensitiveNormalized(normalized string) bool {
	if normalized == "" {
		return false
	}
	// Indexed notation: user[password], token[], password[0].
	if strings.ContainsAny(normalized, "[]") {
		for _, part := range strings.FieldsFunc(normalized, func(r rune) bool {
			return r == '[' || r == ']'
		}) {
			if part != "" && isSensitiveNormalized(part) {
				return true
			}
		}
		return false
	}
	if sensitiveKeys[normalized] {
		return true
	}
	// Markers in any position: SecretAccessKey, password_confirmation,
	// passphrase, userSession, tokenizer...
	for _, marker := range []string{
		"token", "secret", "password", "passwd", "passphrase", "apikey",
		"credential", "signature", "privatekey", "accesskey", "session",
		"authentication",
	} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	// Authorization-like header names (for example X-Authorization).
	return strings.Contains(normalized, "authorization")
}

// RedactHeaderValue returns a redacted copy of a single header value. Cookie
// headers keep their cookie names but mask every value; URL-bearing headers
// keep their URL structure with secret query parameters, userinfo and fragments
// removed.
func RedactHeaderValue(name, value string) string {
	if value == "" || RedactionDisabled() {
		return value
	}
	normalized := NormalizeSensitiveName(name)
	switch normalized {
	case "cookie", "cookie2":
		return redactCookieHeader(value, false)
	case "setcookie":
		return RedactSetCookieHeader(value)
	case "contentlocation", "location", "origin", "referer", "referrer":
		return RedactURL(value)
	}
	if IsSensitiveName(name) || strings.Contains(normalized, "authentication") ||
		strings.HasPrefix(normalized, "xauth") {
		return RedactionMarker
	}
	// A header with a non-sensitive name can carry a credential value
	// (Authentication, X-Auth, X-Custom with Bearer/Basic/PEM).
	if redacted := redactStringValue(value); redacted != value {
		return redacted
	}
	return value
}

// RedactHeader is a convenience pair for ordered header slices owned by the
// model package. Callers map their header DTO through it and keep order and
// duplicate names untouched.
func RedactHeader(name, value string) (string, string) {
	return name, RedactHeaderValue(name, value)
}

// RedactURL masks userinfo, sensitive query parameters and any fragment while
// preserving scheme, host, port and path. An unparsable URL degrades to the
// fixed marker instead of leaking a possibly credential-bearing string.
func RedactURL(raw string) string {
	if raw == "" || RedactionDisabled() {
		return raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return RedactionMarker
	}
	if parsed.User != nil {
		if _, hasPassword := parsed.User.Password(); hasPassword {
			parsed.User = url.UserPassword(RedactionMarker, RedactionMarker)
		} else {
			parsed.User = url.User(RedactionMarker)
		}
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery = RedactQuery(parsed.RawQuery)
	}
	if parsed.Fragment != "" {
		parsed.Fragment = RedactionMarker
	}
	return parsed.String()
}

// RedactQuery rewrites sensitive query parameters. Parameter order,
// duplicates and non-sensitive values are preserved; secrets are replaced with
// the URL-escaped marker. An ambiguous part (`;` as an alternative separator
// or an invalid escape) fails closed: the entire part is replaced, without
// inventing a backend parsing. The stored original URL is not modified.
func RedactQuery(rawQuery string) string {
	if rawQuery == "" || RedactionDisabled() {
		return rawQuery
	}
	parts := strings.Split(rawQuery, "&")
	for index, part := range parts {
		if part == "" {
			continue
		}
		if strings.Contains(part, ";") {
			parts[index] = RedactionMarker
			continue
		}
		if _, err := url.QueryUnescape(part); err != nil {
			parts[index] = RedactionMarker
			continue
		}
		rawName, _, _ := strings.Cut(part, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil {
			parts[index] = RedactionMarker
			continue
		}
		if !IsSensitiveName(name) {
			continue
		}
		parts[index] = rawName + "=" + url.QueryEscape(RedactionMarker)
	}
	return strings.Join(parts, "&")
}

// RedactCookieHeader applies Cookie header semantics: all name=value segments
// are cookie pairs and are masked. Set-Cookie uses the internal path that
// preserves non-secret attributes.
func RedactCookieHeader(value string) string {
	return redactCookieHeader(value, false)
}

// RedactSetCookieHeader masks the Set-Cookie value and preserves non-secret
// attributes (Path, Domain, Expires, Max-Age, SameSite, Secure, HttpOnly).
func RedactSetCookieHeader(value string) string {
	return redactCookieHeader(value, true)
}

func redactCookieHeader(value string, setCookie bool) string {
	if strings.TrimSpace(value) == "" || RedactionDisabled() {
		return value
	}
	segments := strings.Split(value, ";")
	for index, segment := range segments {
		trimmed := strings.TrimSpace(segment)
		if trimmed == "" {
			continue
		}
		name, _, hasValue := strings.Cut(trimmed, "=")
		if !hasValue {
			continue
		}
		lowerName := strings.ToLower(strings.TrimSpace(name))
		if setCookie && index > 0 && cookieAttributes[lowerName] {
			continue
		}
		segments[index] = name + "=" + RedactionMarker
	}
	return strings.Join(segments, ";")
}

// RedactJSONBody returns a canonical compact JSON copy with sensitive keys
// masked recursively. Non-JSON input returns an error: callers must omit that
// body from redacted views instead of publishing it as "redacted" text.
func RedactJSONBody(data []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("redact json body: empty input")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("redact json body: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("redact json body: trailing data after JSON value")
	}
	redacted, err := json.Marshal(redactJSONValue(value))
	if err != nil {
		return nil, fmt.Errorf("redact json body: %w", err)
	}
	return redacted, nil
}

// RedactJSONValue returns a redacted copy of an already-decoded structured
// value. Useful when a caller decoded a body for extraction and must not put
// the decoded map back into an output structure.
func RedactJSONValue(value any) any {
	return redactJSONValue(value)
}

func redactJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, entry := range typed {
			if IsSensitiveName(key) {
				result[key] = RedactionMarker
				continue
			}
			result[key] = redactJSONValue(entry)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, entry := range typed {
			result[index] = redactJSONValue(entry)
		}
		return result
	case string:
		return redactStringValue(typed)
	default:
		return typed
	}
}

// RedactValueString sanitizes a scalar value that will be exposed as a field
// distribution: private key material and credential schemes collapse to the
// marker, and values that are URLs keep their structure with secret query
// parameters, userinfo and fragment redacted. It reports whether the value
// changed so callers can declare a redaction omission.
func RedactValueString(value string) (string, bool) {
	redacted := redactStringValue(value)
	return redacted, redacted != value
}

// redactStringValue masks embedded private key material and credential-bearing
// authorization schemes even when the surrounding key is not secret-named.
func redactStringValue(value string) string {
	if RedactionDisabled() {
		return value
	}
	if strings.Contains(value, "-----BEGIN ") && strings.Contains(value, "PRIVATE KEY-----") {
		return RedactionMarker
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	for _, scheme := range []string{"bearer ", "basic ", "digest ", "token "} {
		if strings.HasPrefix(lower, scheme) {
			return RedactionMarker
		}
	}
	for _, prefix := range []string{"http://", "https://", "ws://", "wss://"} {
		if strings.HasPrefix(lower, prefix) {
			if redacted := RedactURL(value); redacted != value {
				return redacted
			}
			return value
		}
	}
	// Relative URLs with query (for example "/cb?token=...").
	if (strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//")) && strings.Contains(value, "?") {
		if redacted := RedactURL(value); redacted != value {
			return redacted
		}
	}
	return value
}
