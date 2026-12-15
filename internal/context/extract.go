package context

import (
	stdcontext "context"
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
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// Extraction limits. They are internal memory and work caps, not visible
// budgets: the pack budget is applied later.
const (
	maxFieldDepth             = 4
	maxDistinctValuesPerField = 200
	maxFieldValueBytes        = 128
	maxScanBodyBytes          = 256 << 10
	maxCapturedBodyScanBytes  = 8 << 20
	maxWSMessagesPerCapture   = 512
	maxOmissionRefs           = 8
)

// Field locations declared in ContextFieldDistribution.Location.
const (
	locationRequestQuery = "request.query"
	locationRequestJSON  = "request.json"
	locationRequestForm  = "request.form"
	locationResponseJSON = "response.json"
	locationResponseForm = "response.form"
)

var (
	uuidSegmentRE   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	numberSegmentRE = regexp.MustCompile(`^[0-9]+$`)
	hexSegmentRE    = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	opaqueSegmentRE = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
)

// pathTemplate reduces an observed path to a stable label. Numeric segments,
// UUIDs, long hex and long opaque segments are collapsed, so /items/42 and
// /items/43 share /items/{n}, with no session heuristics.
func pathTemplate(path string) string {
	if path == "" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for index, segment := range segments {
		switch {
		case uuidSegmentRE.MatchString(segment):
			segments[index] = "{uuid}"
		case numberSegmentRE.MatchString(segment):
			segments[index] = "{n}"
		case hexSegmentRE.MatchString(segment), opaqueSegmentRE.MatchString(segment):
			segments[index] = "{id}"
		}
	}
	return strings.Join(segments, "/")
}

type fieldAccumulator struct {
	name          string
	location      string
	presence      int
	lastCaptureID string
	missing       int
	omittedValues int
	redacted      bool
	values        map[string]*model.ContextFieldValue
}

type operationAccumulator struct {
	operation      string
	host           string
	method         string
	count          int
	refs           []string
	statuses       map[string]int
	requestFields  map[string]*fieldAccumulator
	responseFields map[string]*fieldAccumulator
	// Missing denominators: only captures whose side was actually inspected.
	// An unsupported/truncated/omitted body does not prove absence.
	requestQueryInspected int
	requestBodyInspected  int
	responseBodyInspected int
}

type wsAccumulator struct {
	captureID  string
	messages   int
	longestRun int
	changes    []model.ContextWebSocketChange
}

type omissionKey struct {
	kind   string
	reason string
}

type omissionCollector struct {
	items   map[omissionKey]*model.ContextOmission
	unknown map[omissionKey]bool
}

func newOmissionCollector() *omissionCollector {
	return &omissionCollector{
		items:   map[omissionKey]*model.ContextOmission{},
		unknown: map[omissionKey]bool{},
	}
}

func (collector *omissionCollector) add(kind, reason string, count int, refs ...string) {
	if count < 0 {
		count = 0
	}
	key := omissionKey{kind: kind, reason: reason}
	item := collector.items[key]
	if item == nil {
		item = &model.ContextOmission{Kind: kind, Reason: reason}
		collector.items[key] = item
	}
	item.Count += count
	for _, ref := range refs {
		if ref != "" && !containsString(item.Refs, ref) && len(item.Refs) < maxOmissionRefs {
			item.Refs = append(item.Refs, ref)
		}
	}
}

// addUnknown records that the omitted count for (kind, reason) is unknown.
// If there are also exact counts for the same key, the pack publishes Count
// 0: precision is never invented by summing over the unknown.
func (collector *omissionCollector) addUnknown(kind, reason string, refs ...string) {
	collector.add(kind, reason, 0, refs...)
	collector.unknown[omissionKey{kind: kind, reason: reason}] = true
}

func (collector *omissionCollector) clone() *omissionCollector {
	copied := newOmissionCollector()
	for key, item := range collector.items {
		value := *item
		value.Refs = append([]string(nil), item.Refs...)
		copied.items[key] = &value
	}
	for key, unknown := range collector.unknown {
		copied.unknown[key] = unknown
	}
	return copied
}

func (collector *omissionCollector) list() []model.ContextOmission {
	result := make([]model.ContextOmission, 0, len(collector.items))
	for key, item := range collector.items {
		copied := *item
		if collector.unknown[key] {
			copied.Count = 0
		}
		copied.Refs = sortedCopy(item.Refs)
		result = append(result, copied)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Kind != result[j].Kind {
			return result[i].Kind < result[j].Kind
		}
		return result[i].Reason < result[j].Reason
	})
	return result
}

type accumulator struct {
	operations   map[string]*operationAccumulator
	hosts        map[string]int
	methods      map[string]int
	statuses     map[string]int
	ws           map[string]*wsAccumulator
	correlations []*correlationAccumulator
	omissions    *omissionCollector
	refs         []string
	firstSeen    time.Time
	lastSeen     time.Time
	incomplete   bool
	unknown      bool
	wsMessages   int
}

func newAccumulator() *accumulator {
	return &accumulator{
		operations: map[string]*operationAccumulator{},
		hosts:      map[string]int{},
		methods:    map[string]int{},
		statuses:   map[string]int{},
		ws:         map[string]*wsAccumulator{},
		omissions:  newOmissionCollector(),
	}
}

// addCapture incorporates a capture into the accumulator. It does not read
// bodies: the scanner does that beforehand, with its own byte budget.
// Grouping uses only method, host and path template; it does not infer
// sessions or ownership.
func (accumulator *accumulator) addCapture(capture model.Capture, scanner *bodyScanner) {
	accumulator.refs = append(accumulator.refs, model.CaptureRef(capture.ID))
	accumulator.observeWindow(capture)
	if capture.State != model.CaptureStateComplete {
		accumulator.incomplete = true
	}
	if capture.State == model.CaptureStateCapturing {
		accumulator.unknown = true
	}
	if capture.Error != nil {
		accumulator.incomplete = true
	}

	parsed, parseErr := url.Parse(capture.Request.URL)
	host := capture.Destination
	path := "/"
	if parseErr == nil {
		if parsed.Host != "" {
			host = parsed.Host
		}
		path = pathTemplate(parsed.Path)
	} else {
		accumulator.omissions.add(model.OmissionKindOperations, model.OmissionReasonUnknown, 1, model.CaptureRef(capture.ID))
	}

	method := strings.TrimSpace(capture.Request.Method)
	key := host + "\x00" + method + "\x00" + path
	operation := accumulator.operations[key]
	if operation == nil {
		operation = &operationAccumulator{
			operation: path, host: host, method: method,
			statuses:       map[string]int{},
			requestFields:  map[string]*fieldAccumulator{},
			responseFields: map[string]*fieldAccumulator{},
		}
		accumulator.operations[key] = operation
	}
	operation.count++
	operation.refs = append(operation.refs, model.CaptureRef(capture.ID))
	if capture.Response != nil {
		status := strconv.Itoa(capture.Response.Status)
		operation.statuses[status]++
		accumulator.statuses[status]++
	}
	if host != "" {
		accumulator.hosts[host]++
	}
	if method != "" {
		accumulator.methods[method]++
	}

	if parseErr == nil {
		if accumulator.addQueryFields(capture, operation, parsed) && capture.State == model.CaptureStateComplete {
			operation.requestQueryInspected++
		}
	}
	if scanner != nil {
		if scanner.scan(accumulator, capture, operation, model.BodySideRequest) {
			operation.requestBodyInspected++
		}
		if scanner.scan(accumulator, capture, operation, model.BodySideResponse) {
			operation.responseBodyInspected++
		}
	}
}

func (accumulator *accumulator) observeWindow(capture model.Capture) {
	if capture.StartedAt.IsZero() {
		return
	}
	if accumulator.firstSeen.IsZero() || capture.StartedAt.Before(accumulator.firstSeen) {
		accumulator.firstSeen = capture.StartedAt
	}
	end := capture.StartedAt
	if capture.CompletedAt != nil {
		end = *capture.CompletedAt
	}
	if accumulator.lastSeen.IsZero() || end.After(accumulator.lastSeen) {
		accumulator.lastSeen = end
	}
}

func (accumulator *accumulator) addQueryFields(capture model.Capture, operation *operationAccumulator, parsed *url.URL) bool {
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonUnsupported, 1, model.RequestRef(capture.ID))
		return false
	}
	accumulator.addValuesFields(capture, operation, locationRequestQuery, query)
	return true
}

// addValuesFields adds a name=[]value set (query or form). Sensitive names
// never contribute values; the field and a redacted omission are recorded.
func (accumulator *accumulator) addValuesFields(capture model.Capture, operation *operationAccumulator, location string, values url.Values) {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if IsSensitiveName(name) {
			accumulator.addField(capture, operation, location, name, "", false, true)
			accumulator.omissions.add(model.OmissionKindValues, model.OmissionReasonRedacted, 1, model.CaptureRef(capture.ID))
			continue
		}
		entries := values[name]
		if len(entries) == 0 {
			accumulator.addField(capture, operation, location, name, "", false, false)
			continue
		}
		for _, entry := range entries {
			accumulator.addField(capture, operation, location, name, entry, true, false)
		}
	}
}

func (accumulator *accumulator) addField(capture model.Capture, operation *operationAccumulator, location, name, value string, hasValue, redacted bool) {
	target := operation.requestFields
	if location == locationResponseJSON || location == locationResponseForm {
		target = operation.responseFields
	}
	fieldKey := location + "\x00" + name
	field := target[fieldKey]
	if field == nil {
		field = &fieldAccumulator{name: name, location: location, values: map[string]*model.ContextFieldValue{}}
		target[fieldKey] = field
	}
	if field.lastCaptureID != capture.ID {
		field.lastCaptureID = capture.ID
		field.presence++
	}
	if redacted {
		if !field.redacted {
			field.redacted = true
		}
		return
	}
	if !hasValue {
		return
	}
	if cleaned, changed := RedactValueString(value); changed {
		value = cleaned
		accumulator.omissions.add(model.OmissionKindValues, model.OmissionReasonRedacted, 1, model.CaptureRef(capture.ID))
	}
	if len(value) > maxFieldValueBytes {
		accumulator.omissions.add(model.OmissionKindValues, model.OmissionReasonTruncated, 1, model.CaptureRef(capture.ID))
	}
	display := value
	key := value
	if len(value) > maxFieldValueBytes {
		display = displayFieldValue(value)
		// The key is also bounded so huge values are not retained in memory.
		key = display
	}
	if _, present := field.values[key]; !present {
		if len(field.values) >= maxDistinctValuesPerField {
			field.omittedValues++
			return
		}
	}
	entry := field.values[key]
	if entry == nil {
		entry = &model.ContextFieldValue{Value: display}
		field.values[key] = entry
	}
	entry.Count++
}

func displayFieldValue(value string) string {
	if len(value) <= maxFieldValueBytes {
		return value
	}
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(digest[:])[:16]
}

// addWebSocket incorporates a connection's messages. The identity is the
// parent capture (WS/WSS): sessions are not inferred and connections are not
// joined by temporal proximity. Changes contains the first event and every
// direction+opcode change; LongestRun is the longest run of that pair.
func (accumulator *accumulator) addWebSocket(captureID string, messages []model.WebSocketMessage, omitted int, incomplete bool) {
	summary := &wsAccumulator{captureID: captureID}
	previous := ""
	currentRun := 0
	accumulator.wsMessages += len(messages)
	for _, message := range messages {
		switch message.State {
		case model.WSMessageComplete:
		case model.WSMessageTruncated:
			accumulator.omissions.add(model.OmissionKindWebSocket, model.OmissionReasonTruncated, 1, model.WebSocketRef(captureID, message.Sequence))
			accumulator.incomplete = true
		case model.WSMessageError:
			accumulator.omissions.add(model.OmissionKindWebSocket, model.OmissionReasonUnknown, 1, model.WebSocketRef(captureID, message.Sequence))
			accumulator.incomplete = true
		default:
			accumulator.omissions.add(model.OmissionKindWebSocket, model.OmissionReasonUnknown, 1, model.WebSocketRef(captureID, message.Sequence))
			accumulator.incomplete = true
		}
		label := string(message.Direction) + "/" + string(message.Opcode)
		if label == previous {
			currentRun++
		} else {
			currentRun = 1
			previous = label
			summary.changes = append(summary.changes, model.ContextWebSocketChange{
				Sequence:      message.Sequence,
				Direction:     message.Direction,
				Opcode:        message.Opcode,
				Time:          message.Time,
				ObservedBytes: message.Body.ObservedBytes,
			})
		}
		if currentRun > summary.longestRun {
			summary.longestRun = currentRun
		}
	}
	summary.messages = len(messages)
	if omitted > 0 {
		accumulator.omissions.add(model.OmissionKindWebSocket, model.OmissionReasonBudget, omitted, model.CaptureRef(captureID))
	}
	if incomplete {
		accumulator.incomplete = true
	}
	accumulator.ws[captureID] = summary
}

// bodyScanner reads and parses bodies declared as JSON or form with an
// overall budget. It does not decode content-encodings: a gzip/br is valid
// evidence but unsupported input for field inventory.
type bodyScanner struct {
	ctx       stdcontext.Context
	reader    model.Reader
	projectID string
	remaining int64
}

// scan returns true only if the side was inspected enough to assert
// presence/absence of structured fields. The reasons unknown, unsupported,
// truncated, missing, budget and capturing return false and are already
// declared as an omission; they never feed Missing.
func (scanner *bodyScanner) scan(accumulator *accumulator, capture model.Capture, operation *operationAccumulator, side model.BodySide) bool {
	var ref *model.BodyRef
	refName := model.RequestRef(capture.ID)
	locationJSON := locationRequestJSON
	locationForm := locationRequestForm
	if side == model.BodySideResponse {
		if capture.Response == nil {
			return false
		}
		ref = capture.Response.Body
		refName = model.ResponseRef(capture.ID)
		locationJSON = locationResponseJSON
		locationForm = locationResponseForm
	} else {
		ref = capture.Request.Body
	}
	// An in-flight capture has not confirmed its BodyRef yet: the snapshot may
	// show a prefix that the live blob has already extended. It is not read; it
	// is declared.
	if capture.State == model.CaptureStateCapturing {
		if ref != nil && ref.StoredBytes > 0 {
			accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonUnknown, 1, refName)
		}
		return false
	}
	// interrupted/error do not confirm the complete side: their observed
	// fields still contribute presence, but do not prove absence for Missing.
	confirmed := capture.State == model.CaptureStateComplete
	if ref == nil || ref.StoredBytes == 0 {
		// No observed body on this side: absence of body fields is known only
		// if the capture is confirmed.
		return confirmed
	}
	if ref.Truncated || ref.ObservedBytes > ref.StoredBytes {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonTruncated, 1, refName)
		return false
	}
	encoding := strings.ToLower(strings.TrimSpace(ref.ContentEncoding))
	if encoding != "" && encoding != "identity" {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonUnsupported, 1, refName)
		return false
	}
	contentType := strings.ToLower(ref.ContentType)
	isJSON := strings.Contains(contentType, "json")
	isForm := strings.HasPrefix(contentType, "application/x-www-form-urlencoded")
	if !isJSON && !isForm {
		// A body without a declared Content-Type is not inventory input; it is
		// declared unknown instead of assuming there were no fields.
		if strings.TrimSpace(contentType) == "" {
			accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonUnknown, 1, refName)
			return false
		}
		// Declared unstructured type: it is known not to contribute these
		// fields.
		return confirmed
	}
	if ref.StoredBytes > maxScanBodyBytes {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonTruncated, 1, refName)
		return false
	}
	if scanner.remaining < ref.StoredBytes {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonBudget, 1, refName)
		return false
	}
	reader, _, err := scanner.reader.OpenBody(scanner.ctx, scanner.projectID, capture.ID, side)
	if err != nil {
		reason := model.OmissionReasonUnknown
		if errors.Is(err, model.ErrBodyUnavailable) || errors.Is(err, model.ErrNotFound) {
			reason = model.OmissionReasonMissing
		}
		accumulator.omissions.add(model.OmissionKindFields, reason, 1, refName)
		return false
	}
	data, readErr := io.ReadAll(io.LimitReader(reader, maxScanBodyBytes+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonMissing, 1, refName)
		return false
	}
	scanner.remaining -= int64(len(data))
	if len(data) > maxScanBodyBytes {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonTruncated, 1, refName)
		return false
	}
	if isForm {
		values, err := url.ParseQuery(string(data))
		if err != nil {
			accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonUnsupported, 1, refName)
			return false
		}
		location := locationForm
		if side == model.BodySideRequest {
			location = locationRequestForm
		}
		accumulator.addValuesFields(capture, operation, location, values)
		return confirmed
	}
	value, err := decodeJSON(data)
	if err != nil {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonUnsupported, 1, refName)
		return false
	}
	location := locationJSON
	if side == model.BodySideRequest {
		location = locationRequestJSON
	}
	seen := map[string]bool{}
	truncatedDepth := walkJSON(value, "", 0, func(path, display string, hasValue, redacted bool) {
		if path == "" {
			return
		}
		if redacted {
			accumulator.omissions.add(model.OmissionKindValues, model.OmissionReasonRedacted, 1, refName)
		}
		if seen[path] && hasValue {
			// Presence is counted once per capture; repetitions within arrays
			// still contribute value frequency.
			accumulator.addField(capture, operation, location, path, display, true, redacted)
			return
		}
		seen[path] = true
		accumulator.addField(capture, operation, location, path, display, hasValue, redacted)
	})
	if truncatedDepth > 0 {
		accumulator.omissions.add(model.OmissionKindFields, model.OmissionReasonBudget, truncatedDepth, refName)
	}
	return confirmed
}

func decodeJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return value, nil
}

// walkJSON walks scalar leaves up to maxFieldDepth. Arrays collapse indices as
// [] to avoid unlimited cardinality. A sensitive key is reported as redacted
// and its value is never visited. It returns the number of containers not
// descended due to the depth limit, so they can be declared as an omission
// instead of being silently lost.
func walkJSON(value any, prefix string, depth int, visit func(path, display string, hasValue, redacted bool)) int {
	switch typed := value.(type) {
	case map[string]any:
		if depth >= maxFieldDepth {
			return 1
		}
		truncated := 0
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			if IsSensitiveName(key) {
				visit(path, "", false, true)
				continue
			}
			truncated += walkJSON(typed[key], path, depth+1, visit)
		}
		return truncated
	case []any:
		if depth >= maxFieldDepth {
			return 1
		}
		path := "[]"
		if prefix != "" {
			path = prefix + "[]"
		}
		truncated := 0
		for _, entry := range typed {
			truncated += walkJSON(entry, path, depth+1, visit)
		}
		return truncated
	case string:
		visit(prefix, typed, true, false)
	case json.Number:
		visit(prefix, typed.String(), true, false)
	case bool:
		visit(prefix, strconv.FormatBool(typed), true, false)
	case nil:
		// null contributes no distribution value.
	default:
		visit(prefix, fmt.Sprint(typed), true, false)
	}
	return 0
}

// assembleFields merges fields from all operations (same location and name)
// for the pack's Fields block. Missing is the sum of captures from operations
// where the field was observed at least once and was not present.
func (accumulator *accumulator) assembleFields() []*fieldAccumulator {
	merged := map[string]*fieldAccumulator{}
	keys := make([]string, 0, len(accumulator.operations))
	for key := range accumulator.operations {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		operation := accumulator.operations[key]
		for _, field := range operation.requestFields {
			mergeField(merged, operation, field)
		}
		for _, field := range operation.responseFields {
			mergeField(merged, operation, field)
		}
	}
	result := make([]*fieldAccumulator, 0, len(merged))
	for _, field := range merged {
		result = append(result, field)
	}
	return result
}

func mergeField(merged map[string]*fieldAccumulator, operation *operationAccumulator, source *fieldAccumulator) {
	key := source.location + "\x00" + source.name
	target := merged[key]
	if target == nil {
		target = &fieldAccumulator{name: source.name, location: source.location, values: map[string]*model.ContextFieldValue{}}
		merged[key] = target
	}
	target.presence += source.presence
	target.omittedValues += source.omittedValues
	if source.redacted {
		target.redacted = true
	}
	entries := make([]model.ContextFieldValue, 0, len(source.values))
	for _, entry := range source.values {
		entries = append(entries, *entry)
	}
	// Stable order: map iteration must not decide which values fall under the
	// cardinality cap.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Count != entries[j].Count {
			return entries[i].Count > entries[j].Count
		}
		return entries[i].Value < entries[j].Value
	})
	for _, entry := range entries {
		existing := target.values[entry.Value]
		if existing == nil {
			if len(target.values) >= maxDistinctValuesPerField {
				target.omittedValues++
				continue
			}
			existing = &model.ContextFieldValue{Value: entry.Value}
			target.values[entry.Value] = existing
		}
		existing.Count += entry.Count
	}
	target.missing += maxInt(0, inspectedCount(operation, source.location)-source.presence)
}

// inspectedCount returns how many captures of the operation have that side
// actually inspected. It is the only valid denominator for Missing.
func inspectedCount(operation *operationAccumulator, location string) int {
	switch location {
	case locationRequestQuery:
		return operation.requestQueryInspected
	case locationRequestJSON, locationRequestForm:
		return operation.requestBodyInspected
	case locationResponseJSON, locationResponseForm:
		return operation.responseBodyInspected
	default:
		return 0
	}
}

func maxInt(left, right int) int {
	if left > right {
		return left
	}
	return right
}

func containsString(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}
