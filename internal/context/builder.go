package context

import (
	stdcontext "context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/packetloom/packetloom/internal/model"
)

const (
	// SourceName identifies the Context Pack producer in Producer.Name.
	SourceName = "packetloom-context"
	// Version is the derivation version declared in each pack.
	Version = "1"
	// DefaultMaxBytes is the budget used when ContextRequest.MaxBytes is zero.
	// It matches the limits.context_max_bytes default (64 KiB) and is always
	// clamped to model.MaxContextBytes.
	DefaultMaxBytes int64 = 64 << 10
)

// ErrBudgetTooSmall indicates that not even the minimal pack (summary,
// snapshot, redaction policy and omissions) fits the requested budget. Failing
// closed is preferable to returning a pack exceeding the limit or trimming the
// declared coverage.
var ErrBudgetTooSmall = errors.New("packetloom: context budget too small")

// Option adjusts a Builder without coupling it to internal/config.
type Option func(*Builder)

// WithDefaultMaxBytes sets the default budget for requests with MaxBytes
// zero. Values <= 0 use DefaultMaxBytes.
func WithDefaultMaxBytes(maxBytes int64) Option {
	return func(builder *Builder) {
		if maxBytes > 0 {
			builder.defaultMaxBytes = maxBytes
		}
	}
}

// WithVersion sets the version declared by the producer.
func WithVersion(version string) Option {
	return func(builder *Builder) {
		if strings.TrimSpace(version) != "" {
			builder.version = version
		}
	}
}

// Builder implements model.ContextBuilder. It reads exclusively through
// model.Reader, applies projectID on every call and never returns raw
// evidence: all structured values come out redacted.
type Builder struct {
	reader          model.Reader
	defaultMaxBytes int64
	version         string
	correlationKey  []byte
}

var _ model.ContextBuilder = (*Builder)(nil)

// NewBuilder builds a Builder over the given Reader.
func NewBuilder(reader model.Reader, options ...Option) *Builder {
	builder := &Builder{
		reader:          reader,
		defaultMaxBytes: DefaultMaxBytes,
		version:         Version,
	}
	for _, option := range options {
		if option != nil {
			option(builder)
		}
	}
	return builder
}

type collection struct {
	snapshot   model.ContextSnapshot
	captures   []model.Capture
	more       bool
	unknown    bool
	incomplete bool
}

// BuildContext implements model.ContextBuilder.
func (builder *Builder) BuildContext(ctx stdcontext.Context, projectID string, request model.ContextRequest) (model.ContextPack, error) {
	if builder == nil || builder.reader == nil || strings.TrimSpace(projectID) == "" {
		return model.ContextPack{}, fmt.Errorf("%w: builder requires reader and project", model.ErrInvalidArgument)
	}
	if request.MaxBytes < 0 || request.MaxCaptures < 0 || request.SnapshotSeq < 0 {
		return model.ContextPack{}, fmt.Errorf("%w: negative context limits", model.ErrInvalidArgument)
	}
	if err := validateCorrelationPolicies(request.Correlations); err != nil {
		return model.ContextPack{}, err
	}
	if len(request.Correlations) > 0 && len(builder.correlationKey) == 0 {
		return model.ContextPack{}, ErrCorrelationKeyMissing
	}
	maxBytes := request.MaxBytes
	if maxBytes == 0 {
		maxBytes = builder.defaultMaxBytes
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBytes > model.MaxContextBytes {
		maxBytes = model.MaxContextBytes
	}
	maxCaptures := request.MaxCaptures
	if maxCaptures == 0 {
		maxCaptures = model.DefaultContextCaptures
	}
	if maxCaptures > model.MaxContextCaptures {
		maxCaptures = model.MaxContextCaptures
	}

	collected, err := builder.collect(ctx, projectID, request, maxCaptures)
	if err != nil {
		return model.ContextPack{}, err
	}
	if err := ctx.Err(); err != nil {
		return model.ContextPack{}, err
	}

	accumulator := newAccumulator()
	scanner := &bodyScanner{
		ctx:       ctx,
		reader:    builder.reader,
		projectID: projectID,
		remaining: maxCapturedBodyScanBytes,
	}
	for _, capture := range collected.captures {
		if err := ctx.Err(); err != nil {
			return model.ContextPack{}, err
		}
		accumulator.addCapture(capture, scanner)
		if err := builder.addWebSocket(ctx, projectID, collected.snapshot.Seq, capture, accumulator); err != nil {
			return model.ContextPack{}, err
		}
	}
	if len(request.Correlations) > 0 {
		correlations, err := buildCorrelationAccumulators(ctx, builder.reader, projectID, builder.correlationKey, collected.captures, request.Correlations, accumulator.omissions)
		if err != nil {
			return model.ContextPack{}, err
		}
		accumulator.correlations = correlations
	}
	if err := ctx.Err(); err != nil {
		return model.ContextPack{}, err
	}
	if collected.more {
		// The exact number of remaining captures is unknown: the omission keeps
		// Count 0 even if another source contributes an exact count for the
		// same key.
		accumulator.omissions.addUnknown(model.OmissionKindCaptures, model.OmissionReasonBudget)
	}
	if collected.unknown {
		accumulator.unknown = true
	}
	if collected.incomplete {
		accumulator.incomplete = true
	}

	source := model.Producer{Name: SourceName, Version: builder.version}
	limits := defaultPackLimits()
	for {
		pack := buildPack(accumulator, collected.snapshot, source, limits, maxBytes)
		if _, err := stabilizeBudget(&pack); err != nil {
			return model.ContextPack{}, err
		}
		if pack.Budget.Bytes <= maxBytes {
			return pack, nil
		}
		if limits.zero() {
			return model.ContextPack{}, fmt.Errorf("%w: %d bytes exceed %d", ErrBudgetTooSmall, pack.Budget.Bytes, maxBytes)
		}
		limits = limits.reduce()
	}
}

func (builder *Builder) collect(ctx stdcontext.Context, projectID string, request model.ContextRequest, maxCaptures int) (collection, error) {
	if request.CaptureID != "" {
		// The metadata version must be the watermark's, not the current one:
		// ListCaptures with exact CaptureID and SnapshotSeq resolves both in a
		// single versioned read. A capture after the watermark does not appear
		// and ErrNotFound is returned.
		page, err := builder.reader.ListCaptures(ctx, projectID, model.CaptureFilter{
			CaptureQuery: model.CaptureQuery{CaptureID: request.CaptureID},
			Limit:        1,
			SnapshotSeq:  request.SnapshotSeq,
		})
		if err != nil {
			return collection{}, err
		}
		if len(page.Items) == 0 {
			return collection{}, fmt.Errorf("%w: capture %s", model.ErrNotFound, request.CaptureID)
		}
		capture := page.Items[0]
		if capture.ID != request.CaptureID || capture.ProjectID != projectID {
			return collection{}, fmt.Errorf("%w: capture %s", model.ErrNotFound, request.CaptureID)
		}
		incomplete := capture.State != model.CaptureStateComplete
		unknown := capture.State == model.CaptureStateCapturing
		switch page.Completeness {
		case model.PageCompletenessComplete:
		case model.PageCompletenessPartial:
			incomplete = true
		default:
			unknown = true
		}
		result := collection{
			snapshot: model.ContextSnapshot{
				ID:        snapshotID(projectID, page.SnapshotSeq),
				Seq:       page.SnapshotSeq,
				ProjectID: projectID,
				Captures:  1,
			},
			captures:   []model.Capture{capture},
			incomplete: incomplete,
			unknown:    unknown,
		}
		return result, nil
	}

	filter := model.CaptureFilter{
		CaptureQuery: request.Filter,
		Limit:        model.MaxPageLimit,
		SnapshotSeq:  request.SnapshotSeq,
	}
	result := collection{snapshot: model.ContextSnapshot{ProjectID: projectID}}
	for {
		page, err := builder.reader.ListCaptures(ctx, projectID, filter)
		if err != nil {
			return collection{}, err
		}
		if result.snapshot.ID == "" {
			result.snapshot.ID = snapshotID(projectID, page.SnapshotSeq)
			result.snapshot.Seq = page.SnapshotSeq
			// The rest of the pages are anchored to the returned watermark.
			filter.SnapshotSeq = page.SnapshotSeq
		} else if page.SnapshotSeq != result.snapshot.Seq {
			result.unknown = true
			result.more = true
			break
		}
		switch page.Completeness {
		case model.PageCompletenessComplete:
		case model.PageCompletenessPartial:
			result.incomplete = true
		default:
			result.unknown = true
		}
		for _, capture := range page.Items {
			if len(result.captures) >= maxCaptures {
				result.more = true
				break
			}
			result.captures = append(result.captures, capture)
		}
		if result.more || page.NextCursor == "" {
			break
		}
		filter.Cursor = page.NextCursor
	}
	result.snapshot.Captures = len(result.captures)
	return result, nil
}

func (builder *Builder) addWebSocket(ctx stdcontext.Context, projectID string, snapshotSeq int64, capture model.Capture, accumulator *accumulator) error {
	if capture.Protocol != model.ProtocolWS && capture.Protocol != model.ProtocolWSS {
		return nil
	}
	messages := make([]model.WebSocketMessage, 0)
	omitted := 0
	unknownOmitted := false
	incomplete := capture.State != model.CaptureStateComplete
	filter := model.WebSocketFilter{Limit: model.MaxPageLimit, SnapshotSeq: snapshotSeq}
	for {
		page, err := builder.reader.ListWebSocket(ctx, projectID, capture.ID, filter)
		if err != nil {
			if errors.Is(err, model.ErrNotFound) {
				accumulator.omissions.add(model.OmissionKindWebSocket, model.OmissionReasonMissing, 1, model.CaptureRef(capture.ID))
				accumulator.incomplete = true
				return nil
			}
			return err
		}
		switch page.Completeness {
		case model.PageCompletenessComplete:
		case model.PageCompletenessPartial:
			incomplete = true
		default:
			accumulator.unknown = true
		}
		for _, message := range page.Items {
			if len(messages) >= maxWSMessagesPerCapture {
				omitted++
				continue
			}
			messages = append(messages, message)
		}
		if page.NextCursor == "" {
			break
		}
		if len(messages) >= maxWSMessagesPerCapture {
			unknownOmitted = true
			break
		}
		filter.Cursor = page.NextCursor
	}
	if unknownOmitted {
		accumulator.omissions.addUnknown(model.OmissionKindWebSocket, model.OmissionReasonBudget, model.CaptureRef(capture.ID))
		incomplete = true
	}
	sort.SliceStable(messages, func(i, j int) bool {
		return messages[i].Sequence < messages[j].Sequence
	})
	if len(messages) == 0 && omitted == 0 {
		return nil
	}
	accumulator.addWebSocket(capture.ID, messages, omitted, incomplete)
	return nil
}

func snapshotID(projectID string, sequence int64) string {
	return fmt.Sprintf("%s/%d", projectID, sequence)
}
