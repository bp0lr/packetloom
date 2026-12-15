package context

import (
	"bytes"
	stdcontext "context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/packetloom/packetloom/internal/model"
)

const (
	correlationDomain             = "packetloom-context-correlation-v1"
	maxCorrelationPolicies        = 32
	maxCorrelationSelectors       = 8
	maxCorrelationSelectorNameLen = 256
	maxCorrelationPathLen         = 512
	maxCorrelationPathSegments    = 16
)

var (
	// ErrCorrelationKeyMissing indicates the builder has no HMAC key and
	// correlations were requested. It is a configuration error, never degraded
	// to a predictable scope.
	ErrCorrelationKeyMissing = errors.New("packetloom: correlation key is not configured")
	correlationNameRE        = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)
	correlationPathSegRE     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// WithCorrelationKey configures the HMAC key used to emit opaque correlation
// scopes. The key is never exposed in the pack.
func WithCorrelationKey(key []byte) Option {
	return func(builder *Builder) {
		if len(key) > 0 {
			builder.correlationKey = append([]byte(nil), key...)
		}
	}
}

type correlationAccumulator struct {
	name   string
	groups map[string]*correlationGroup
}

type correlationGroup struct {
	scope      string
	captures   int
	operations map[string]int
	refs       []string
}

type correlationResolver struct {
	ctx       stdcontext.Context
	reader    model.Reader
	projectID string
	key       []byte
	remaining int64
	jsonCache map[string]jsonCacheEntry
}

type jsonCacheEntry struct {
	ok     bool
	doc    any
	reason string
}

func validateCorrelationPolicies(policies []model.ContextCorrelationPolicy) error {
	if len(policies) == 0 {
		return nil
	}
	if len(policies) > maxCorrelationPolicies {
		return fmt.Errorf("%w: at most %d correlation policies are allowed", model.ErrInvalidArgument, maxCorrelationPolicies)
	}
	names := make(map[string]bool, len(policies))
	for index, policy := range policies {
		if !correlationNameRE.MatchString(policy.Name) {
			return fmt.Errorf("%w: correlations[%d].name must match [A-Za-z0-9._-]{1,64}", model.ErrInvalidArgument, index)
		}
		key := strings.ToLower(policy.Name)
		if names[key] {
			return fmt.Errorf("%w: duplicate correlation name", model.ErrInvalidArgument)
		}
		names[key] = true
		if len(policy.Selectors) == 0 || len(policy.Selectors) > maxCorrelationSelectors {
			return fmt.Errorf("%w: correlations[%d] requires 1..%d selectors", model.ErrInvalidArgument, index, maxCorrelationSelectors)
		}
		for selIndex, selector := range policy.Selectors {
			switch selector.Source {
			case "request", "response":
			default:
				return fmt.Errorf("%w: correlations[%d].selectors[%d].source must be request or response", model.ErrInvalidArgument, index, selIndex)
			}
			switch selector.Location {
			case "query":
				if selector.Source != "request" {
					return fmt.Errorf("%w: correlations[%d].selectors[%d]: query selectors require source request", model.ErrInvalidArgument, index, selIndex)
				}
				if err := validateSelectorName(selector.Name); err != nil {
					return fmt.Errorf("%w: correlations[%d].selectors[%d].name: %v", model.ErrInvalidArgument, index, selIndex, err)
				}
				if selector.Path != "" {
					return fmt.Errorf("%w: correlations[%d].selectors[%d]: query selector must not set path", model.ErrInvalidArgument, index, selIndex)
				}
			case "header":
				if err := validateSelectorName(selector.Name); err != nil {
					return fmt.Errorf("%w: correlations[%d].selectors[%d].name: %v", model.ErrInvalidArgument, index, selIndex, err)
				}
				if selector.Path != "" {
					return fmt.Errorf("%w: correlations[%d].selectors[%d]: header selector must not set path", model.ErrInvalidArgument, index, selIndex)
				}
			case "json":
				if err := validateSelectorPath(selector.Path); err != nil {
					return fmt.Errorf("%w: correlations[%d].selectors[%d].path: %v", model.ErrInvalidArgument, index, selIndex, err)
				}
				if selector.Name != "" {
					return fmt.Errorf("%w: correlations[%d].selectors[%d]: json selector must not set name", model.ErrInvalidArgument, index, selIndex)
				}
			default:
				return fmt.Errorf("%w: correlations[%d].selectors[%d].location must be query, header or json", model.ErrInvalidArgument, index, selIndex)
			}
		}
	}
	return nil
}

func validateSelectorName(name string) error {
	if strings.TrimSpace(name) == "" || len(name) > maxCorrelationSelectorNameLen {
		return fmt.Errorf("must be 1..%d bytes", maxCorrelationSelectorNameLen)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return errors.New("contains control characters")
		}
	}
	return nil
}

func validateSelectorPath(path string) error {
	if path == "" || len(path) > maxCorrelationPathLen {
		return fmt.Errorf("must be 1..%d bytes", maxCorrelationPathLen)
	}
	parts := strings.Split(path, ".")
	if len(parts) > maxCorrelationPathSegments {
		return fmt.Errorf("at most %d path segments", maxCorrelationPathSegments)
	}
	for _, part := range parts {
		if part == "" || !correlationPathSegRE.MatchString(part) {
			return errors.New("segments must match [A-Za-z0-9_-]+")
		}
	}
	return nil
}

func buildCorrelationAccumulators(
	ctx stdcontext.Context,
	reader model.Reader,
	projectID string,
	key []byte,
	captures []model.Capture,
	policies []model.ContextCorrelationPolicy,
	omissions *omissionCollector,
) ([]*correlationAccumulator, error) {
	if len(policies) == 0 {
		return nil, nil
	}
	resolver := &correlationResolver{
		ctx:       ctx,
		reader:    reader,
		projectID: projectID,
		key:       append([]byte(nil), key...),
		remaining: maxCapturedBodyScanBytes,
		jsonCache: make(map[string]jsonCacheEntry),
	}
	result := make([]*correlationAccumulator, 0, len(policies))
	for _, policy := range policies {
		acc := &correlationAccumulator{name: policy.Name, groups: make(map[string]*correlationGroup)}
		for _, capture := range captures {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			scope, reason := correlationScope(capture, policy, resolver)
			if reason != "" {
				omissions.add(model.OmissionKindCorrelations, reason, 1, model.CaptureRef(capture.ID))
				continue
			}
			group := acc.groups[scope]
			if group == nil {
				group = &correlationGroup{scope: scope, operations: make(map[string]int)}
				acc.groups[scope] = group
			}
			group.captures++
			group.refs = append(group.refs, model.CaptureRef(capture.ID))
			group.operations[correlationOperationLabel(capture)]++
		}
		result = append(result, acc)
	}
	return result, nil
}

func correlationOperationLabel(capture model.Capture) string {
	method := strings.TrimSpace(capture.Request.Method)
	if method == "" {
		method = "UNKNOWN"
	}
	host := capture.Destination
	path := "/"
	if parsed, err := url.Parse(capture.Request.URL); err == nil {
		if parsed.Host != "" {
			host = parsed.Host
		}
		path = pathTemplate(parsed.Path)
	}
	return method + " " + host + path
}

func correlationScope(capture model.Capture, policy model.ContextCorrelationPolicy, resolver *correlationResolver) (string, string) {
	var buf bytes.Buffer
	writeLenString(&buf, correlationDomain)
	writeLenString(&buf, resolver.projectID)
	writeLenString(&buf, policy.Name)
	for _, selector := range policy.Selectors {
		value, reason := resolver.selectorValue(capture, selector)
		if reason != "" {
			return "", reason
		}
		writeLenString(&buf, selector.Source)
		writeLenString(&buf, selector.Location)
		writeLenString(&buf, selector.Name)
		writeLenString(&buf, selector.Path)
		writeLenString(&buf, value)
	}
	mac := hmac.New(sha256.New, resolver.key)
	mac.Write(buf.Bytes())
	return hex.EncodeToString(mac.Sum(nil)), ""
}

func writeLenString(buf *bytes.Buffer, value string) {
	buf.WriteString(strconv.Itoa(len(value)))
	buf.WriteByte(':')
	buf.WriteString(value)
}

func (r *correlationResolver) selectorValue(capture model.Capture, selector model.ContextSelector) (string, string) {
	switch selector.Location {
	case "query":
		parsed, err := url.Parse(capture.Request.URL)
		if err != nil {
			return "", model.OmissionReasonUnsupported
		}
		values, err := url.ParseQuery(parsed.RawQuery)
		if err != nil {
			return "", model.OmissionReasonUnsupported
		}
		list := append([]string(nil), values[selector.Name]...)
		if len(list) == 0 {
			return "", model.OmissionReasonMissing
		}
		sort.Strings(list)
		return encodeCorrelationValues("query", list), ""
	case "header":
		var headers []model.Header
		if selector.Source == "response" {
			if capture.Response == nil {
				return "", model.OmissionReasonMissing
			}
			headers = capture.Response.Headers
		} else {
			headers = capture.Request.Headers
		}
		var values []string
		for _, header := range headers {
			if strings.EqualFold(strings.TrimSpace(header.Name), selector.Name) {
				values = append(values, strings.TrimSpace(header.Value))
			}
		}
		if len(values) == 0 {
			return "", model.OmissionReasonMissing
		}
		return encodeCorrelationValues("header", values), ""
	case "json":
		doc, reason := r.jsonDocument(capture, selector.Source)
		if reason != "" {
			return "", reason
		}
		value, reason := lookupJSONSelector(doc, selector.Path)
		if reason != "" {
			return "", reason
		}
		return value, ""
	default:
		return "", model.OmissionReasonUnsupported
	}
}

func encodeCorrelationValues(kind string, values []string) string {
	var buf bytes.Buffer
	writeLenString(&buf, kind)
	writeLenString(&buf, strconv.Itoa(len(values)))
	for _, value := range values {
		writeLenString(&buf, value)
	}
	return buf.String()
}

func (r *correlationResolver) jsonDocument(capture model.Capture, source string) (any, string) {
	cacheKey := capture.ID + "\x00" + source
	if entry, ok := r.jsonCache[cacheKey]; ok {
		if entry.ok {
			return entry.doc, ""
		}
		return nil, entry.reason
	}
	remember := func(doc any, ok bool, reason string) (any, string) {
		r.jsonCache[cacheKey] = jsonCacheEntry{ok: ok, doc: doc, reason: reason}
		if ok {
			return doc, ""
		}
		return nil, reason
	}
	if source == "response" && capture.Response == nil {
		return remember(nil, false, model.OmissionReasonMissing)
	}
	if capture.State == model.CaptureStateCapturing {
		return remember(nil, false, model.OmissionReasonUnknown)
	}
	var ref *model.BodyRef
	if source == "response" {
		ref = capture.Response.Body
	} else {
		ref = capture.Request.Body
	}
	if ref == nil || ref.StoredBytes == 0 {
		if capture.State == model.CaptureStateComplete {
			return remember(nil, false, model.OmissionReasonMissing)
		}
		return remember(nil, false, model.OmissionReasonUnknown)
	}
	if ref.Truncated || ref.ObservedBytes > ref.StoredBytes {
		return remember(nil, false, model.OmissionReasonTruncated)
	}
	encoding := strings.ToLower(strings.TrimSpace(ref.ContentEncoding))
	if encoding != "" && encoding != "identity" {
		return remember(nil, false, model.OmissionReasonUnsupported)
	}
	contentType := strings.ToLower(ref.ContentType)
	if strings.TrimSpace(contentType) == "" {
		return remember(nil, false, model.OmissionReasonUnknown)
	}
	if !strings.Contains(contentType, "json") {
		return remember(nil, false, model.OmissionReasonMissing)
	}
	if ref.StoredBytes > maxScanBodyBytes {
		return remember(nil, false, model.OmissionReasonTruncated)
	}
	if r.remaining < ref.StoredBytes {
		return remember(nil, false, model.OmissionReasonBudget)
	}
	side := model.BodySideRequest
	if source == "response" {
		side = model.BodySideResponse
	}
	reader, _, err := r.reader.OpenBody(r.ctx, r.projectID, capture.ID, side)
	if err != nil {
		if errors.Is(err, model.ErrBodyUnavailable) || errors.Is(err, model.ErrNotFound) {
			return remember(nil, false, model.OmissionReasonMissing)
		}
		return remember(nil, false, model.OmissionReasonUnknown)
	}
	data, readErr := io.ReadAll(io.LimitReader(reader, maxScanBodyBytes+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		return remember(nil, false, model.OmissionReasonMissing)
	}
	r.remaining -= int64(len(data))
	if len(data) > maxScanBodyBytes {
		return remember(nil, false, model.OmissionReasonTruncated)
	}
	doc, err := decodeJSON(data)
	if err != nil {
		return remember(nil, false, model.OmissionReasonUnsupported)
	}
	return remember(doc, true, "")
}

func lookupJSONSelector(doc any, path string) (string, string) {
	node := doc
	for _, part := range strings.Split(path, ".") {
		switch current := node.(type) {
		case map[string]any:
			value, ok := current[part]
			if !ok {
				return "", model.OmissionReasonMissing
			}
			node = value
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(current) {
				return "", model.OmissionReasonMissing
			}
			node = current[index]
		default:
			return "", model.OmissionReasonMissing
		}
	}
	switch value := node.(type) {
	case string:
		return "s:" + value, ""
	case json.Number:
		return "n:" + value.String(), ""
	case bool:
		if value {
			return "b:1", ""
		}
		return "b:0", ""
	case nil:
		return "", model.OmissionReasonMissing
	default:
		return "", model.OmissionReasonUnsupported
	}
}

func (accumulator *accumulator) correlationSummaries(limits packLimits, omissions *omissionCollector) []model.ContextCorrelationSummary {
	if len(accumulator.correlations) == 0 {
		return nil
	}
	result := make([]model.ContextCorrelationSummary, 0, len(accumulator.correlations))
	for _, corr := range accumulator.correlations {
		scopes := make([]string, 0, len(corr.groups))
		for scope := range corr.groups {
			scopes = append(scopes, scope)
		}
		sort.Strings(scopes)
		total := len(scopes)
		truncated := false
		if len(scopes) > limits.correlationGroups {
			omissions.add(model.OmissionKindCorrelations, model.OmissionReasonBudget, len(scopes)-limits.correlationGroups)
			scopes = scopes[:limits.correlationGroups]
			truncated = true
		}
		groups := make([]model.ContextCorrelationGroup, 0, len(scopes))
		for _, scope := range scopes {
			group := corr.groups[scope]
			refs := sortedUnique(group.refs)
			if len(refs) > limits.correlationRefs {
				omissions.add(model.OmissionKindCorrelations, model.OmissionReasonBudget, len(refs)-limits.correlationRefs)
				refs = refs[:limits.correlationRefs]
				truncated = true
			}
			operations := group.operations
			if len(operations) > limits.correlationOps {
				keys := make([]string, 0, len(operations))
				for key := range operations {
					keys = append(keys, key)
				}
				sort.Slice(keys, func(i, j int) bool {
					if operations[keys[i]] != operations[keys[j]] {
						return operations[keys[i]] > operations[keys[j]]
					}
					return keys[i] < keys[j]
				})
				omissions.add(model.OmissionKindCorrelations, model.OmissionReasonBudget, len(keys)-limits.correlationOps)
				keys = keys[:limits.correlationOps]
				capped := make(map[string]int, len(keys))
				for _, key := range keys {
					capped[key] = operations[key]
				}
				operations = capped
				truncated = true
			}
			groups = append(groups, model.ContextCorrelationGroup{
				Scope:      group.scope,
				Captures:   group.captures,
				Operations: copyCounts(operations),
				Refs:       refs,
			})
		}
		if total > len(groups) {
			truncated = true
		}
		result = append(result, model.ContextCorrelationSummary{
			Name:        corr.name,
			TotalGroups: total,
			Truncated:   truncated,
			Groups:      groups,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}
