package context

import (
	"bytes"
	stdcontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// Semantic and consumer-visible tests: stable grouping, bounded snapshot,
// deterministic budget and secrets absent from output. They are not run
// during editing batches.

type fakeReader struct {
	captures []model.Capture
	bodies   map[string][]byte
	ws       map[string][]model.WebSocketMessage
	// commits models the store's commit watermark: a capture is only visible
	// in snapshots whose SnapshotSeq is >= its commit.
	commits map[string]int64
}

func newFakeReader() *fakeReader {
	return &fakeReader{
		bodies:  map[string][]byte{},
		ws:      map[string][]model.WebSocketMessage{},
		commits: map[string]int64{},
	}
}

func (reader *fakeReader) ListCaptures(ctx stdcontext.Context, projectID string, filter model.CaptureFilter) (model.CapturePage, error) {
	if err := ctx.Err(); err != nil {
		return model.CapturePage{}, err
	}
	if projectID == "" {
		return model.CapturePage{}, model.ErrInvalidArgument
	}
	selected := make([]model.Capture, 0, len(reader.captures))
	for _, capture := range reader.captures {
		if capture.ProjectID != projectID {
			continue
		}
		if filter.SnapshotSeq > 0 && reader.commitOf(capture) > filter.SnapshotSeq {
			continue
		}
		if filter.CaptureID != "" && capture.ID != filter.CaptureID {
			continue
		}
		if filter.Host != "" && hostOf(capture) != filter.Host {
			continue
		}
		if filter.Method != "" && capture.Request.Method != filter.Method {
			continue
		}
		if filter.Status != 0 && (capture.Response == nil || capture.Response.Status != filter.Status) {
			continue
		}
		if filter.AgentID != "" && capture.AgentID != filter.AgentID {
			continue
		}
		if filter.Since != nil && capture.StartedAt.Before(*filter.Since) {
			continue
		}
		if filter.Until != nil && !capture.StartedAt.Before(*filter.Until) {
			continue
		}
		selected = append(selected, capture)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].Sequence > selected[j].Sequence })
	start := 0
	if filter.Cursor != "" {
		parsed, err := strconv.Atoi(filter.Cursor)
		if err != nil || parsed < 0 || parsed > len(selected) {
			return model.CapturePage{}, model.ErrCursorInvalid
		}
		start = parsed
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = model.DefaultPageLimit
	}
	end := start + limit
	if end > len(selected) {
		end = len(selected)
	}
	page := model.CapturePage{Items: append([]model.Capture(nil), selected[start:end]...), Completeness: model.PageCompletenessComplete}
	var snapshot int64
	if filter.SnapshotSeq > 0 {
		snapshot = filter.SnapshotSeq
	} else {
		for _, capture := range reader.captures {
			if capture.ProjectID != projectID {
				continue
			}
			if commit := reader.commitOf(capture); commit > snapshot {
				snapshot = commit
			}
		}
	}
	page.SnapshotSeq = snapshot
	if end < len(selected) {
		page.NextCursor = strconv.Itoa(end)
	}
	return page, nil
}

func (reader *fakeReader) GetCapture(ctx stdcontext.Context, projectID, captureID string) (model.Capture, error) {
	if err := ctx.Err(); err != nil {
		return model.Capture{}, err
	}
	for _, capture := range reader.captures {
		if capture.ProjectID == projectID && capture.ID == captureID {
			return capture, nil
		}
	}
	return model.Capture{}, model.ErrNotFound
}

func (reader *fakeReader) OpenBody(ctx stdcontext.Context, projectID, captureID string, side model.BodySide) (io.ReadCloser, model.BodyRef, error) {
	if err := ctx.Err(); err != nil {
		return nil, model.BodyRef{}, err
	}
	capture, err := reader.GetCapture(ctx, projectID, captureID)
	if err != nil {
		return nil, model.BodyRef{}, err
	}
	var ref *model.BodyRef
	if side == model.BodySideResponse && capture.Response != nil {
		ref = capture.Response.Body
	}
	if side == model.BodySideRequest {
		ref = capture.Request.Body
	}
	if ref == nil {
		return nil, model.BodyRef{}, model.ErrNotFound
	}
	body, present := reader.bodies[captureID+"\x00"+string(side)]
	if !present {
		return nil, *ref, model.ErrBodyUnavailable
	}
	return io.NopCloser(bytes.NewReader(body)), *ref, nil
}

func (reader *fakeReader) ListWebSocket(ctx stdcontext.Context, projectID, captureID string, filter model.WebSocketFilter) (model.WebSocketPage, error) {
	if err := ctx.Err(); err != nil {
		return model.WebSocketPage{}, err
	}
	messages := reader.ws[captureID]
	start := 0
	if filter.Cursor != "" {
		parsed, err := strconv.Atoi(filter.Cursor)
		if err != nil {
			return model.WebSocketPage{}, model.ErrCursorInvalid
		}
		start = parsed
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = model.DefaultPageLimit
	}
	end := start + limit
	if end > len(messages) {
		end = len(messages)
	}
	page := model.WebSocketPage{Items: append([]model.WebSocketMessage(nil), messages[start:end]...), Completeness: model.PageCompletenessComplete}
	if end < len(messages) {
		page.NextCursor = strconv.Itoa(end)
	}
	if len(messages) > 0 {
		page.SnapshotSeq = messages[len(messages)-1].Sequence
	}
	return page, nil
}

func (reader *fakeReader) OpenWebSocketBody(ctx stdcontext.Context, projectID, captureID string, sequence int64) (io.ReadCloser, model.BodyRef, error) {
	if err := ctx.Err(); err != nil {
		return nil, model.BodyRef{}, err
	}
	return nil, model.BodyRef{}, model.ErrNotFound
}

func (reader *fakeReader) commitOf(capture model.Capture) int64 {
	if commit, present := reader.commits[capture.ID]; present {
		return commit
	}
	return capture.Sequence
}

func hostOf(capture model.Capture) string {
	trimmed := capture.Request.URL
	if index := strings.Index(trimmed, "://"); index >= 0 {
		trimmed = trimmed[index+3:]
	}
	if index := strings.IndexByte(trimmed, '/'); index >= 0 {
		trimmed = trimmed[:index]
	}
	return trimmed
}

func completeCapture(id string, sequence int64, method, rawURL string) model.Capture {
	started := time.Date(2026, 1, 2, 3, 4, int(sequence), 0, time.UTC)
	return model.Capture{
		ID: id, Sequence: sequence, ProjectID: "proj", AgentID: "agent",
		StartedAt: started, State: model.CaptureStateComplete, Protocol: model.ProtocolHTTPS,
		Destination: hostOf(model.Capture{Request: model.Request{URL: rawURL}}),
		Request: model.Request{
			Message: model.Message{Protocol: "HTTP/1.1"},
			Method:  method,
			URL:     rawURL,
		},
		Response: &model.Response{Message: model.Message{Protocol: "HTTP/1.1"}, Status: 200},
		Source:   model.Producer{Name: "test", Version: "1"},
	}
}

func buildPackForTest(t *testing.T, reader model.Reader, request model.ContextRequest) model.ContextPack {
	t.Helper()
	builder := NewBuilder(reader, WithDefaultMaxBytes(1<<20))
	pack, err := builder.BuildContext(stdcontext.Background(), "proj", request)
	if err != nil {
		t.Fatalf("BuildContext: %v", err)
	}
	return pack
}

func TestBuildGroupsNumericPathSegments(t *testing.T) {
	reader := newFakeReader()
	reader.captures = []model.Capture{
		completeCapture("c1", 1, "GET", "https://api.test/items/42"),
		completeCapture("c2", 2, "GET", "https://api.test/items/43"),
	}
	pack := buildPackForTest(t, reader, model.ContextRequest{MaxBytes: 1 << 20})
	if len(pack.Inventory) != 1 {
		t.Fatalf("inventory items = %d, want 1 (%#v)", len(pack.Inventory), pack.Inventory)
	}
	item := pack.Inventory[0]
	if item.Operation != "/items/{n}" || item.Count != 2 || item.Method != "GET" || item.Host != "api.test" {
		t.Fatalf("unexpected grouping: %#v", item)
	}
	if len(item.Refs) != 2 {
		t.Fatalf("refs = %v, want both captures", item.Refs)
	}
	if pack.Summary.Captures != 2 || pack.Summary.Operations != 1 {
		t.Fatalf("summary = %#v", pack.Summary)
	}
	if pack.SchemaVersion != model.ContextSchemaVersion || pack.Source.Name != SourceName {
		t.Fatalf("pack identity = %#v", pack)
	}
	if pack.Redaction != model.RedactionPolicyDefaultV1 {
		t.Fatalf("redaction policy = %q", pack.Redaction)
	}
	if pack.Budget.Bytes == 0 || pack.Budget.Bytes > pack.Budget.MaxBytes {
		t.Fatalf("budget = %#v", pack.Budget)
	}
	if pack.Budget.EstimatedTokens != (pack.Budget.Bytes+3)/4 {
		t.Fatalf("token estimate not derived from serialized bytes: %#v", pack.Budget)
	}
	if pack.Completeness != model.CompletenessComplete {
		t.Fatalf("completeness = %q, want complete", pack.Completeness)
	}
}

func TestBuildRedactsQueryAndJSONBodyBeforeOutput(t *testing.T) {
	reader := newFakeReader()
	capture := completeCapture("secret-1", 1, "POST",
		"https://api.test/login?token=supersecret&page=2&user%5Bpassword%5D=bracketsecret&SecretAccessKey=accessquerysecret")
	body := []byte(`{"user":"alice","password":"hunter2","redirect":"https://api.test/cb?token=bodysecret&state=1",` +
		`"SecretAccessKey":"bodyaccesssecret","password_confirmation":"bodyconfirmsecret",` +
		`"passphrase":"bodyphrasesecret","userSession":"bodysessionsecret"}`)
	capture.Request.Body = &model.BodyRef{StoredBytes: int64(len(body)), ObservedBytes: int64(len(body)), ContentType: "application/json"}
	capture.Request.Headers = []model.Header{{Name: "Authorization", Value: "Bearer topsecret"}}
	reader.captures = []model.Capture{capture}
	reader.bodies["secret-1\x00request"] = body

	pack := buildPackForTest(t, reader, model.ContextRequest{MaxBytes: 1 << 20})
	encoded, err := json.Marshal(pack)
	if err != nil {
		t.Fatalf("marshal pack: %v", err)
	}
	text := string(encoded)
	for _, secret := range []string{
		"supersecret", "hunter2", "topsecret", "bodysecret", "bracketsecret",
		"accessquerysecret", "bodyaccesssecret", "bodyconfirmsecret",
		"bodyphrasesecret", "bodysessionsecret",
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("secret %q leaked in pack: %s", secret, text)
		}
	}
	redirect := findField(t, pack.Fields, locationRequestJSON, "redirect")
	if len(redirect.Values) != 1 || strings.Contains(redirect.Values[0].Value, "bodysecret") || !strings.Contains(redirect.Values[0].Value, "state=1") {
		t.Fatalf("URL field value not sanitized: %#v", redirect)
	}
	password := findField(t, pack.Fields, locationRequestJSON, "password")
	if !password.ValuesTruncated || len(password.Values) != 0 {
		t.Fatalf("password distribution = %#v", password)
	}
	user := findField(t, pack.Fields, locationRequestJSON, "user")
	if len(user.Values) != 1 || user.Values[0].Value != "alice" {
		t.Fatalf("non-secret user value lost: %#v", user)
	}
	token := findField(t, pack.Fields, locationRequestQuery, "token")
	if !token.ValuesTruncated || len(token.Values) != 0 {
		t.Fatalf("query token distribution = %#v", token)
	}
	if !containsOmission(pack.Omissions, model.OmissionKindValues, model.OmissionReasonRedacted) {
		t.Fatalf("redacted omission missing: %#v", pack.Omissions)
	}
}

func findField(t *testing.T, fields []model.ContextFieldDistribution, location, name string) model.ContextFieldDistribution {
	t.Helper()
	for _, field := range fields {
		if field.Location == location && field.Name == name {
			return field
		}
	}
	t.Fatalf("field %s/%s not found in %#v", location, name, fields)
	return model.ContextFieldDistribution{}
}

func containsOmission(omissions []model.ContextOmission, kind, reason string) bool {
	for _, omission := range omissions {
		if omission.Kind == kind && omission.Reason == reason {
			return true
		}
	}
	return false
}

func TestBuildSnapshotCutoffIsExplicitAndDeterministic(t *testing.T) {
	reader := newFakeReader()
	for index := 1; index <= 300; index++ {
		rawURL := fmt.Sprintf("https://api.test/v1/items/%d?field_a=%d&field_b=%d&field_c=%d", index, index, index, index)
		reader.captures = append(reader.captures, completeCapture(fmt.Sprintf("c%03d", index), int64(index), "GET", rawURL))
	}
	request := model.ContextRequest{MaxBytes: 8192}
	builder := NewBuilder(reader)
	first, err := builder.BuildContext(stdcontext.Background(), "proj", request)
	if err != nil {
		t.Fatalf("first build: %v", err)
	}
	second, err := builder.BuildContext(stdcontext.Background(), "proj", request)
	if err != nil {
		t.Fatalf("second build: %v", err)
	}
	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("marshal first: %v", err)
	}
	secondJSON, err := json.Marshal(second)
	if err != nil {
		t.Fatalf("marshal second: %v", err)
	}
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("pack is not deterministic for the same snapshot/request")
	}
	if first.Budget.Bytes > first.Budget.MaxBytes {
		t.Fatalf("pack exceeds budget: %d > %d", first.Budget.Bytes, first.Budget.MaxBytes)
	}
	if !first.Budget.Exhausted {
		t.Fatalf("expected explicit budget exhaustion: %#v", first.Budget)
	}
	if len(first.Omissions) == 0 {
		t.Fatal("bounded pack must declare omissions")
	}
	if first.Completeness != model.CompletenessPartial {
		t.Fatalf("completeness = %q, want partial", first.Completeness)
	}
	if first.Summary.Captures != 300 {
		t.Fatalf("summary captures = %d, want full snapshot coverage", first.Summary.Captures)
	}
}

func TestBuildMaxCapturesCutoffIsDeclared(t *testing.T) {
	reader := newFakeReader()
	for index := 1; index <= 10; index++ {
		reader.captures = append(reader.captures, completeCapture(fmt.Sprintf("c%d", index), int64(index), "GET", fmt.Sprintf("https://api.test/x/%d", index)))
	}
	pack := buildPackForTest(t, reader, model.ContextRequest{MaxCaptures: 3, MaxBytes: 1 << 20})
	if pack.Summary.Captures != 3 {
		t.Fatalf("captures = %d, want bounded 3", pack.Summary.Captures)
	}
	found := false
	for _, omission := range pack.Omissions {
		if omission.Kind == model.OmissionKindCaptures && omission.Reason == model.OmissionReasonBudget {
			found = true
			if omission.Count != 0 {
				t.Fatalf("unknown cutoff count = %d, want 0 (unknown)", omission.Count)
			}
		}
	}
	if !found {
		t.Fatalf("capture cutoff omission missing: %#v", pack.Omissions)
	}
	if pack.Completeness != model.CompletenessPartial || !pack.Budget.Exhausted {
		t.Fatalf("cutoff pack must be partial/exhausted: %#v", pack.Budget)
	}
}

func TestBuildUnknownCutoffDominatesExactCounts(t *testing.T) {
	reader := newFakeReader()
	for index := 1; index <= 300; index++ {
		reader.captures = append(reader.captures, completeCapture(fmt.Sprintf("c%03d", index), int64(index), "GET", "https://api.test/x"))
	}
	pack := buildPackForTest(t, reader, model.ContextRequest{MaxCaptures: 200, MaxBytes: 1 << 20})
	if pack.Summary.Captures != 200 {
		t.Fatalf("captures = %d, want bounded 200", pack.Summary.Captures)
	}
	if len(pack.Refs) != 100 {
		t.Fatalf("top-level refs = %d, want the default bound", len(pack.Refs))
	}
	found := false
	for _, omission := range pack.Omissions {
		if omission.Kind == model.OmissionKindCaptures && omission.Reason == model.OmissionReasonBudget {
			found = true
			if omission.Count != 0 {
				t.Fatalf("unknown capture cutoff must publish Count 0, got %d", omission.Count)
			}
		}
	}
	if !found {
		t.Fatalf("capture omission missing: %#v", pack.Omissions)
	}
}

func TestBuildBoundsOperationRefsWithoutEmptyingViews(t *testing.T) {
	reader := newFakeReader()
	for index := 1; index <= 600; index++ {
		reader.captures = append(reader.captures, completeCapture(fmt.Sprintf("%032x", index), int64(index), "GET", "https://api.test/bulk"))
	}
	pack := buildPackForTest(t, reader, model.ContextRequest{MaxCaptures: 600, MaxBytes: 8192})
	if len(pack.Inventory) != 1 || len(pack.Inventory[0].Refs) == 0 {
		t.Fatalf("inventory collapsed by refs: %#v", pack.Inventory)
	}
	if len(pack.Operations) != 1 || len(pack.Operations[0].Refs) == 0 {
		t.Fatalf("operations collapsed by refs: %#v", pack.Operations)
	}
	if len(pack.Refs) == 0 {
		t.Fatalf("top-level refs collapsed: %#v", pack.Refs)
	}
	found := false
	for _, omission := range pack.Omissions {
		if omission.Kind == model.OmissionKindCaptures && omission.Reason == model.OmissionReasonBudget {
			found = true
			if omission.Count == 0 {
				t.Fatalf("expected exact ref omission count, got unknown: %#v", omission)
			}
		}
	}
	if !found {
		t.Fatalf("bounded refs omission missing: %#v", pack.Omissions)
	}
}

func TestBuildFailsClosedWhenBudgetCannotFitMinimumPack(t *testing.T) {
	reader := newFakeReader()
	reader.captures = []model.Capture{completeCapture("c1", 1, "GET", "https://api.test/a")}
	builder := NewBuilder(reader)
	_, err := builder.BuildContext(stdcontext.Background(), "proj", model.ContextRequest{MaxBytes: 1})
	if !errors.Is(err, ErrBudgetTooSmall) {
		t.Fatalf("err = %v, want ErrBudgetTooSmall", err)
	}
}

func TestBuildWebSocketTransitionsUseCaptureIdentity(t *testing.T) {
	reader := newFakeReader()
	first := completeCapture("ws-a", 1, "GET", "wss://api.test/socket")
	first.Protocol = model.ProtocolWSS
	second := completeCapture("ws-b", 2, "GET", "wss://api.test/socket")
	second.Protocol = model.ProtocolWSS
	reader.captures = []model.Capture{first, second}
	base := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	reader.ws["ws-a"] = []model.WebSocketMessage{
		{ID: "m1", CaptureID: "ws-a", Sequence: 1, Direction: model.DirectionClientToServer, Opcode: model.OpcodeText, Time: base, State: model.WSMessageComplete},
		{ID: "m2", CaptureID: "ws-a", Sequence: 2, Direction: model.DirectionServerToClient, Opcode: model.OpcodeText, Time: base.Add(time.Second), State: model.WSMessageComplete},
		{ID: "m3", CaptureID: "ws-a", Sequence: 3, Direction: model.DirectionClientToServer, Opcode: model.OpcodeText, Time: base.Add(2 * time.Second), State: model.WSMessageComplete},
	}
	reader.ws["ws-b"] = []model.WebSocketMessage{
		{ID: "n1", CaptureID: "ws-b", Sequence: 1, Direction: model.DirectionClientToServer, Opcode: model.OpcodeBinary, Time: base, State: model.WSMessageComplete},
		{ID: "n2", CaptureID: "ws-b", Sequence: 2, Direction: model.DirectionClientToServer, Opcode: model.OpcodeBinary, Time: base.Add(time.Second), State: model.WSMessageComplete},
		{ID: "n3", CaptureID: "ws-b", Sequence: 3, Direction: model.DirectionClientToServer, Opcode: model.OpcodeBinary, Time: base.Add(2 * time.Second), State: model.WSMessageComplete},
	}
	pack := buildPackForTest(t, reader, model.ContextRequest{MaxBytes: 1 << 20})
	if len(pack.WebSocket) != 2 {
		t.Fatalf("websocket transitions = %#v, want two capture identities", pack.WebSocket)
	}
	var firstTransition, secondTransition *model.ContextWebSocketTransition
	for index := range pack.WebSocket {
		switch pack.WebSocket[index].CaptureID {
		case "ws-a":
			firstTransition = &pack.WebSocket[index]
		case "ws-b":
			secondTransition = &pack.WebSocket[index]
		}
	}
	if firstTransition == nil || secondTransition == nil {
		t.Fatalf("capture identities not preserved: %#v", pack.WebSocket)
	}
	if firstTransition.LongestRun != 1 || len(firstTransition.Changes) != 3 {
		t.Fatalf("ws-a transition = %#v", firstTransition)
	}
	if secondTransition.LongestRun != 3 || len(secondTransition.Changes) != 1 {
		t.Fatalf("ws-b transition = %#v", secondTransition)
	}
	if pack.Summary.WebSocketMessages != 6 {
		t.Fatalf("websocket message count = %d", pack.Summary.WebSocketMessages)
	}
}

func TestBuildSingleCaptureIgnoresFilter(t *testing.T) {
	reader := newFakeReader()
	reader.captures = []model.Capture{
		completeCapture("a", 1, "GET", "https://other.test/x"),
		completeCapture("b", 2, "GET", "https://api.test/y"),
	}
	pack := buildPackForTest(t, reader, model.ContextRequest{
		CaptureID: "a",
		Filter:    model.CaptureQuery{Host: "api.test"},
		MaxBytes:  1 << 20,
	})
	if pack.Snapshot.Captures != 1 || pack.Summary.Captures != 1 {
		t.Fatalf("single capture snapshot = %#v / %#v", pack.Snapshot, pack.Summary)
	}
	if len(pack.Inventory) != 1 || pack.Inventory[0].Host != "other.test" {
		t.Fatalf("filter was applied to single capture request: %#v", pack.Inventory)
	}
}

func TestBuildSingleCaptureNotFoundAtSnapshot(t *testing.T) {
	reader := newFakeReader()
	reader.captures = []model.Capture{completeCapture("a", 1, "GET", "https://api.test/a")}
	builder := NewBuilder(reader)
	_, err := builder.BuildContext(stdcontext.Background(), "proj", model.ContextRequest{CaptureID: "missing", MaxBytes: 1 << 20})
	if !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestBuildWatermarkExcludesFutureMetadata(t *testing.T) {
	reader := newFakeReader()
	older := completeCapture("old", 1, "GET", "https://api.test/old")
	newer := completeCapture("future", 2, "GET", "https://api.test/future")
	reader.captures = []model.Capture{older, newer}
	reader.commits = map[string]int64{"old": 1, "future": 2}
	builder := NewBuilder(reader)

	// A capture whose commit is after the watermark does not exist in that
	// snapshot, not even when requested by ID.
	if _, err := builder.BuildContext(stdcontext.Background(), "proj", model.ContextRequest{
		CaptureID: "future", SnapshotSeq: 1, MaxBytes: 1 << 20,
	}); !errors.Is(err, model.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound for future capture at old watermark", err)
	}

	// The previous snapshot does not expose future metadata.
	pack, err := builder.BuildContext(stdcontext.Background(), "proj", model.ContextRequest{
		SnapshotSeq: 1, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("snapshot build: %v", err)
	}
	if pack.Snapshot.Seq != 1 || pack.Summary.Captures != 1 {
		t.Fatalf("snapshot = %#v / summary = %#v", pack.Snapshot, pack.Summary)
	}
	if len(pack.Inventory) != 1 || pack.Inventory[0].Operation != "/old" {
		t.Fatalf("future operation leaked into old snapshot: %#v", pack.Inventory)
	}
	for _, ref := range pack.Refs {
		if ref == model.CaptureRef("future") {
			t.Fatalf("future ref leaked into old snapshot: %v", pack.Refs)
		}
	}

	// At its commit watermark, the capture is present.
	present, err := builder.BuildContext(stdcontext.Background(), "proj", model.ContextRequest{
		CaptureID: "future", SnapshotSeq: 2, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("future capture at its watermark: %v", err)
	}
	if present.Snapshot.Seq != 2 || len(present.Inventory) != 1 || present.Inventory[0].Operation != "/future" {
		t.Fatalf("future capture missing at its watermark: %#v / %#v", present.Snapshot, present.Inventory)
	}
}

func TestBuildMissingOnlyCountsInspectedBodies(t *testing.T) {
	reader := newFakeReader()
	inspected := completeCapture("i1", 1, "POST", "https://api.test/submit")
	body := []byte(`{"user":"a"}`)
	inspected.Request.Body = &model.BodyRef{StoredBytes: int64(len(body)), ObservedBytes: int64(len(body)), ContentType: "application/json"}
	unsupported := completeCapture("i2", 2, "POST", "https://api.test/submit")
	unsupported.Request.Body = &model.BodyRef{StoredBytes: 10, ObservedBytes: 10, ContentType: "application/json", ContentEncoding: "gzip"}
	noBody := completeCapture("i3", 3, "POST", "https://api.test/submit")
	reader.captures = []model.Capture{inspected, unsupported, noBody}
	reader.bodies["i1\x00request"] = body

	pack := buildPackForTest(t, reader, model.ContextRequest{MaxBytes: 1 << 20})
	if !containsOmission(pack.Omissions, model.OmissionKindFields, model.OmissionReasonUnsupported) {
		t.Fatalf("unsupported body omission missing: %#v", pack.Omissions)
	}
	user := findField(t, pack.Fields, locationRequestJSON, "user")
	if user.Missing != 1 {
		t.Fatalf("missing = %d, want 1 (only uninspected gzip side must not count as absence): %#v", user.Missing, user)
	}
	if len(user.Values) != 1 || user.Values[0].Value != "a" {
		t.Fatalf("inspected value lost: %#v", user)
	}
}

func TestBuildMarksTruncatedBodyFieldsPartial(t *testing.T) {
	reader := newFakeReader()
	capture := completeCapture("t1", 1, "POST", "https://api.test/upload")
	capture.Request.Body = &model.BodyRef{StoredBytes: 4, ObservedBytes: 99, Truncated: true, ContentType: "application/json"}
	reader.captures = []model.Capture{capture}
	pack := buildPackForTest(t, reader, model.ContextRequest{MaxBytes: 1 << 20})
	if !containsOmission(pack.Omissions, model.OmissionKindFields, model.OmissionReasonTruncated) {
		t.Fatalf("truncation omission missing: %#v", pack.Omissions)
	}
	if pack.Completeness != model.CompletenessPartial {
		t.Fatalf("completeness = %q, want partial", pack.Completeness)
	}
}
