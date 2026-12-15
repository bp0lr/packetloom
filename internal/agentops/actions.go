package agentops

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/bodytext"
	"github.com/packetloom/packetloom/internal/capture"
	"github.com/packetloom/packetloom/internal/config"
	pctx "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
)

// Idempotent action journal: validation/generation of operation_id,
// canonicalization and SHA-256 digest of commands and variants, redacted
// reconstruction of terminal results, and bounded wait for the final capture.

var operationIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// resolveOperationID validates client_operation_id or generates 32 random hex characters.
func resolveOperationID(raw string) (string, error) {
	if raw == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("agentops: generate operation_id: %w", err)
		}
		return hex.EncodeToString(b[:]), nil
	}
	if !operationIDRe.MatchString(raw) {
		return "", fmt.Errorf("%w: client_operation_id must match [A-Za-z0-9._:-]{1,64}", model.ErrInvalidArgument)
	}
	return raw, nil
}

func effectiveReplayTimeout(ms int) time.Duration {
	d := time.Duration(ms) * time.Millisecond
	if d <= 0 {
		return defaultReplayTimeout
	}
	if d > maxReplayTimeout {
		return maxReplayTimeout
	}
	return d
}

func effectiveReplayTimeoutMS(ms int) int {
	return int(effectiveReplayTimeout(ms) / time.Millisecond)
}

func effectiveReplayMaxBody(req model.ReplayRequest) int64 {
	maxBody := req.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultReplayBodyBytes
	}
	if maxBody > maxReplayBodyBytes {
		maxBody = maxReplayBodyBytes
	}
	return maxBody
}

func effectiveProbeMaxVariants(n int) int {
	if n <= 0 || n > maxProbeVariants {
		return maxProbeVariants
	}
	return n
}

func effectiveReplaySession(p config.Principal, orig model.Capture, requested string) string {
	session := config.NormalizeSession(requested)
	if session == "" {
		session = p.Session
	}
	if session == "" {
		session = orig.Session
	}
	return session
}

func normalizeReplayMutations(m model.ReplayMutations) model.ReplayMutations {
	out := m
	if out.Method != "" {
		out.Method = strings.ToUpper(out.Method)
	}
	if len(out.QuerySet) == 0 {
		out.QuerySet = nil
	}
	if len(out.HeadersSet) == 0 {
		out.HeadersSet = nil
	} else {
		keys := make([]string, 0, len(out.HeadersSet))
		for k := range out.HeadersSet {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		norm := make(map[string]string, len(out.HeadersSet))
		for _, k := range keys {
			if isHopHeader(k) {
				continue
			}
			norm[http.CanonicalHeaderKey(k)] = out.HeadersSet[k]
		}
		if len(norm) == 0 {
			out.HeadersSet = nil
		} else {
			out.HeadersSet = norm
		}
	}
	if len(out.JSONSet) == 0 {
		out.JSONSet = nil
	}
	if len(out.QueryDel) == 0 {
		out.QueryDel = nil
	} else {
		out.QueryDel = append([]string(nil), out.QueryDel...)
		sort.Strings(out.QueryDel)
	}
	if len(out.HeadersDel) == 0 {
		out.HeadersDel = nil
	} else {
		out.HeadersDel = make([]string, 0, len(out.HeadersDel))
		for _, name := range out.HeadersDel {
			out.HeadersDel = append(out.HeadersDel, http.CanonicalHeaderKey(name))
		}
		sort.Strings(out.HeadersDel)
	}
	if m.Body != nil {
		v := *m.Body
		out.Body = &v
	}
	if m.BodyBase64 != nil {
		v := *m.BodyBase64
		out.BodyBase64 = &v
	}
	return out
}

func normalizeParams(params []string) []string {
	if len(params) == 0 {
		return nil
	}
	out := append([]string(nil), params...)
	sort.Strings(out)
	return out
}

func canonicalDigest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%#v", v)))
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type replayDigestDoc struct {
	Action          string                `json:"action"`
	ProjectID       string                `json:"project_id"`
	AgentID         string                `json:"agent_id"`
	CaptureID       string                `json:"capture_id"`
	Mutations       model.ReplayMutations `json:"mutations"`
	Session         string                `json:"session"`
	FollowRedirects bool                  `json:"follow_redirects"`
	TimeoutMS       int                   `json:"timeout_ms"`
	MaxBodyBytes    int64                 `json:"max_body_bytes"`
}

func replayCommandDigest(projectID, agentID, captureID string, req model.ReplayRequest, session string) string {
	return canonicalDigest(replayDigestDoc{
		Action:          model.ActionKindReplay,
		ProjectID:       projectID,
		AgentID:         agentID,
		CaptureID:       captureID,
		Mutations:       normalizeReplayMutations(req.Mutations),
		Session:         session,
		FollowRedirects: req.FollowRedirects,
		TimeoutMS:       effectiveReplayTimeoutMS(req.TimeoutMS),
		MaxBodyBytes:    effectiveReplayMaxBody(req),
	})
}

type probeDigestDoc struct {
	Action      string   `json:"action"`
	ProjectID   string   `json:"project_id"`
	AgentID     string   `json:"agent_id"`
	CaptureID   string   `json:"capture_id"`
	Template    string   `json:"template"`
	Params      []string `json:"params"`
	MaxVariants int      `json:"max_variants"`
	TimeoutMS   int      `json:"timeout_ms"`
	Session     string   `json:"session"`
}

func probeCommandDigest(projectID, agentID, captureID string, req model.ProbeRequest, session string) string {
	return canonicalDigest(probeDigestDoc{
		Action:      model.ActionKindProbe,
		ProjectID:   projectID,
		AgentID:     agentID,
		CaptureID:   captureID,
		Template:    req.Template,
		Params:      normalizeParams(req.Params),
		MaxVariants: effectiveProbeMaxVariants(req.MaxVariants),
		TimeoutMS:   effectiveReplayTimeoutMS(req.TimeoutMS),
		Session:     session,
	})
}

type variantDigestDoc struct {
	Name      string                `json:"name"`
	Mutations model.ReplayMutations `json:"mutations"`
}

func variantDigest(name string, mut model.ReplayMutations) string {
	return canonicalDigest(variantDigestDoc{Name: name, Mutations: normalizeReplayMutations(mut)})
}

// actionHeaders travels as internal headers to the proxy to link the capture
// with the journal variant. The proxy validates and strips them.
type actionHeaders struct {
	id      string
	kind    string
	variant int
}

func journalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	base := context.Background()
	if ctx != nil {
		base = context.WithoutCancel(ctx)
	}
	return context.WithTimeout(base, 5*time.Second)
}

func actionErrorClassMessage(class string) string {
	switch class {
	case model.ActionErrorNotSent, model.ActionErrorPreSend:
		return "request was not sent to the upstream"
	case model.ActionErrorTimeout:
		return "upstream request timed out"
	case model.ActionErrorCanceled:
		return "operation was canceled"
	case model.ActionErrorRateLimited:
		return "active traffic rate limit exceeded"
	case model.ActionErrorCaptureWait:
		return "capture did not complete in time"
	case model.ActionErrorCaptureMiss:
		return "capture was not registered for the operation"
	case model.ActionErrorInvalidReq:
		return "request could not be built"
	case model.ActionErrorUnresolved:
		return "operation outcome is unresolved"
	case model.ActionErrorPostSend, model.ActionErrorUpstream:
		return "upstream request failed after dispatch"
	default:
		return "operation failed"
	}
}

func classifyPreSendError(err error) string {
	if err == nil {
		return model.ActionErrorNotSent
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return model.ActionErrorTimeout
	}
	if errors.Is(err, context.Canceled) {
		return model.ActionErrorCanceled
	}
	return model.ActionErrorPreSend
}

func classifyPostSendError(err error) string {
	if err == nil {
		return model.ActionErrorPostSend
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return model.ActionErrorTimeout
	}
	if errors.Is(err, context.Canceled) {
		return model.ActionErrorCanceled
	}
	return model.ActionErrorPostSend
}

func mapActionStateError(rec model.ActionRecord) error {
	switch rec.State {
	case model.ActionStateTerminal:
		return nil
	case model.ActionStateExpired:
		return fmt.Errorf("%w: operation evidence is no longer available", model.ErrOperationExpired)
	case model.ActionStateAbandoned:
		return fmt.Errorf("%w: operation was closed by an operator", model.ErrOperationAbandoned)
	case model.ActionStateUnresolved:
		return fmt.Errorf("%w: operation may have been sent; use a new operation_id", model.ErrOperationUnresolved)
	case model.ActionStateReserved, model.ActionStateDispatching:
		return fmt.Errorf("%w: operation is being dispatched", model.ErrOperationInProgress)
	default:
		return fmt.Errorf("%w: invalid action state", model.ErrOperationConflict)
	}
}

func actionDigestMismatch(rec model.ActionRecord, digest string) error {
	if rec.CommandSHA256 != digest {
		return fmt.Errorf("%w: operation_id was used with a different command", model.ErrOperationConflict)
	}
	return nil
}

// applyReplayRedaction applies the current caller's redaction/permission to
// the result, both on the normal path and on the reconstructed one: headers and
// URL are redacted without raw and the body is only returned with raw permission.
func actionMetadata(followRedirects bool) string {
	b, err := json.Marshal(struct {
		FollowRedirects bool `json:"follow_redirects"`
	}{FollowRedirects: followRedirects})
	if err != nil {
		return ""
	}
	return string(b)
}

func (a *Active) applyReplayRedaction(p config.Principal, res model.ReplayResult) model.ReplayResult {
	if !p.Permits(config.PermissionRaw) {
		res.Headers = redactHeaders(res.Headers)
		res.URL = pctx.RedactURL(res.URL)
		res.Body = ""
		res.BodyBase64 = ""
		res.Diff = nil
	}
	return res
}

func (a *Active) applyProbeRedaction(p config.Principal, res model.ProbeResult) model.ProbeResult {
	if p.Permits(config.PermissionRaw) {
		return res
	}
	for i := range res.Variants {
		res.Variants[i].LengthDelta = 0
		res.Variants[i].Similarity = 0
		res.Variants[i].Flags = nil
	}
	res.Summary = summarize(res)
	return res
}

func (a *Active) waitVariantTerminal(ctx context.Context, actionID string, variantIndex int, wantCaptureID string, timeout time.Duration) (string, bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		v, err := a.Store.ActionVariantStatus(ctx, actionID, variantIndex)
		if err != nil {
			return "", false, err
		}
		switch v.State {
		case model.ActionStateUnresolved, model.ActionStateAbandoned, model.ActionStateExpired:
			return v.State, true, nil
		case model.ActionStateTerminal:
			if wantCaptureID == "" || v.CaptureID == wantCaptureID {
				return v.State, true, nil
			}
		}
		if time.Now().After(deadline) {
			return v.State, false, nil
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", false, ctx.Err()
		case <-timer.C:
		}
	}
}

// settleVariantAfterSend translates the network result into the journal: pre-send
// error → terminal not_sent; later error or missing terminal capture
// within the deadline → unresolved; success with terminal capture → the variant is
// already terminal via FinalizeCapture.
func (a *Active) settleVariantAfterSend(ctx context.Context, actionID string, variantIndex int, res model.ReplayResult, wrote bool, transportErr error) error {
	jctx, cancel := journalContext(ctx)
	defer cancel()
	if res.Error != "" {
		if !wrote {
			err := a.Store.FinishActionVariantNotSent(jctx, actionID, variantIndex, classifyPreSendError(transportErr))
			if errors.Is(err, model.ErrOperationAbandoned) || errors.Is(err, model.ErrOperationExpired) {
				return nil
			}
			return err
		}
		err := a.Store.MarkActionVariantUnresolved(jctx, actionID, variantIndex, classifyPostSendError(transportErr))
		if errors.Is(err, model.ErrOperationAbandoned) || errors.Is(err, model.ErrOperationExpired) {
			return nil
		}
		return err
	}
	if res.CaptureID == "" {
		err := a.Store.MarkActionVariantUnresolved(jctx, actionID, variantIndex, model.ActionErrorCaptureMiss)
		if errors.Is(err, model.ErrOperationAbandoned) || errors.Is(err, model.ErrOperationExpired) {
			return nil
		}
		return err
	}
	state, matched, err := a.waitVariantTerminal(jctx, actionID, variantIndex, res.CaptureID, 4*time.Second)
	if err != nil {
		return a.markVariantUnresolvedFresh(ctx, actionID, variantIndex, model.ActionErrorCaptureWait)
	}
	if !matched || state != model.ActionStateTerminal {
		return a.markVariantUnresolvedFresh(ctx, actionID, variantIndex, model.ActionErrorCaptureWait)
	}
	return nil
}

func (a *Active) markVariantUnresolvedFresh(ctx context.Context, actionID string, variantIndex int, class string) error {
	jctx, cancel := journalContext(ctx)
	defer cancel()
	err := a.Store.MarkActionVariantUnresolved(jctx, actionID, variantIndex, class)
	if errors.Is(err, model.ErrOperationAbandoned) || errors.Is(err, model.ErrOperationExpired) {
		return nil
	}
	return err
}

func diffFromCapture(orig, final model.Capture, decoded []byte, origText string, bodyBytes int64) *model.ResponseDiff {
	synthetic := &httpResponseShim{status: 0, header: map[string][]string{}}
	if final.Response != nil {
		synthetic.status = final.Response.Status
		for _, h := range final.Response.Headers {
			key := strings.ToLower(h.Name)
			synthetic.header[key] = append(synthetic.header[key], h.Value)
		}
	}
	return diffResponseCapture(orig, synthetic, decoded, origText, bodyBytes)
}

// reconstructResponseBody reproduces the send path's body window from
// the persisted final capture. If the capture was purged or its body
// is unavailable, ErrOperationExpired is returned (never a partial result).
func (a *Active) reconstructResponseBody(ctx context.Context, projectID string, cap model.Capture, maxBody int64) (body, bodyBase64 string, bodyBytes int64, truncated bool, cmp []byte, err error) {
	if cap.Response == nil || cap.Response.Body == nil || cap.Response.Body.StoredBytes == 0 {
		if cap.Response != nil && cap.Response.Body != nil {
			bodyBytes = cap.Response.Body.ObservedBytes
		}
		return "", "", bodyBytes, false, nil, nil
	}
	ref := cap.Response.Body
	rc, opened, err := a.Store.OpenBody(ctx, projectID, cap.ID, model.BodySideResponse)
	if err != nil {
		if errors.Is(err, model.ErrNotFound) || errors.Is(err, model.ErrBodyUnavailable) {
			return "", "", 0, false, nil, fmt.Errorf("%w: response body unavailable", model.ErrOperationExpired)
		}
		return "", "", 0, false, nil, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxReplayBodyBytes))
	if err != nil {
		return "", "", 0, false, nil, fmt.Errorf("agentops: read captured body: %w", err)
	}
	bodyBytes = opened.ObservedBytes
	if bodyBytes == 0 {
		bodyBytes = ref.ObservedBytes
	}
	if bodyBytes == 0 {
		bodyBytes = int64(len(raw))
	}
	truncated = opened.Truncated || ref.Truncated || ref.ObservedBytes > int64(len(raw))
	enc := headerValue(cap.Response.Headers, "Content-Encoding")
	if enc == "" {
		enc = opened.ContentEncoding
	}
	window := maxBody
	if window < diffWindowBytes {
		window = diffWindowBytes
	}
	decoded, ok := bodytext.Decode(bytes.NewReader(raw), enc, window)
	if !ok {
		decoded = raw
	}
	shown := decoded
	if int64(len(shown)) > maxBody {
		shown = shown[:maxBody]
		truncated = true
	}
	if bodytext.IsText(shown) {
		body = string(shown)
	} else if len(shown) > 0 {
		bodyBase64 = base64.StdEncoding.EncodeToString(shown)
	}
	cmp = decoded
	if int64(len(cmp)) > diffWindowBytes {
		cmp = cmp[:diffWindowBytes]
	}
	return body, bodyBase64, bodyBytes, truncated, cmp, nil
}

func (a *Active) reconstructReplay(ctx context.Context, p config.Principal, orig model.Capture, req model.ReplayRequest, httpReq *http.Request, opID string, rec model.ActionRecord) (model.ReplayResult, error) {
	if err := mapActionStateError(rec); err != nil {
		return model.ReplayResult{}, err
	}
	var variant *model.ActionVariantRecord
	for i := range rec.Variants {
		if rec.Variants[i].VariantIndex == 0 {
			variant = &rec.Variants[i]
			break
		}
	}
	res := model.ReplayResult{
		OperationID: opID,
		ReplayOf:    orig.ID,
		Method:      httpReq.Method,
		URL:         httpReq.URL.String(),
	}
	if variant == nil {
		return model.ReplayResult{}, fmt.Errorf("%w: replay variant missing", model.ErrOperationExpired)
	}
	if variant.State == model.ActionStateExpired {
		return model.ReplayResult{}, fmt.Errorf("%w: replay evidence expired", model.ErrOperationExpired)
	}
	if variant.CaptureID == "" {
		if variant.ErrorClass != "" {
			res.Error = actionErrorClassMessage(variant.ErrorClass)
		}
		return a.applyReplayRedaction(p, res), nil
	}
	finalCap, err := a.Store.GetCapture(ctx, p.ProjectID, variant.CaptureID)
	if err != nil {
		if errors.Is(err, model.ErrNotFound) {
			return model.ReplayResult{}, fmt.Errorf("%w: replay capture was purged", model.ErrOperationExpired)
		}
		return model.ReplayResult{}, err
	}
	if finalCap.State != model.CaptureStateComplete {
		return model.ReplayResult{}, fmt.Errorf("%w: replay capture is not complete", model.ErrOperationUnresolved)
	}
	res.CaptureID = finalCap.ID
	if finalCap.Response != nil {
		res.Status = finalCap.Response.Status
		res.Headers = append([]model.Header(nil), finalCap.Response.Headers...)
	}
	if finalCap.CompletedAt != nil && !finalCap.StartedAt.IsZero() {
		res.DurationMS = finalCap.CompletedAt.Sub(finalCap.StartedAt).Milliseconds()
	}
	if finalCap.Error != nil && finalCap.Response == nil {
		class := variant.ErrorClass
		if class == "" {
			class = model.ActionErrorUpstream
		}
		res.Error = actionErrorClassMessage(class)
		return a.applyReplayRedaction(p, res), nil
	}
	maxBody := effectiveReplayMaxBody(req)
	body, bodyB64, bodyBytes, truncated, cmp, err := a.reconstructResponseBody(ctx, p.ProjectID, finalCap, maxBody)
	if err != nil {
		return model.ReplayResult{}, err
	}
	res.Body = body
	res.BodyBase64 = bodyB64
	res.BodyBytes = bodyBytes
	res.BodyTruncated = truncated
	res.Diff = diffFromCapture(orig, finalCap, cmp, a.originalBodyText(ctx, orig), bodyBytes)
	return a.applyReplayRedaction(p, res), nil
}

func (a *Active) reconstructProbe(ctx context.Context, p config.Principal, orig model.Capture, req model.ProbeRequest, variants []variant, opID string, rec model.ActionRecord) (model.ProbeResult, error) {
	if err := mapActionStateError(rec); err != nil {
		return model.ProbeResult{}, err
	}
	out := model.ProbeResult{
		OperationID: opID,
		Template:    req.Template,
		ReplayOf:    orig.ID,
		Variants:    make([]model.ProbeVariant, len(variants)),
	}
	if orig.Response != nil {
		out.OriginalStatus = orig.Response.Status
	}
	byIndex := make(map[int]model.ActionVariantRecord, len(rec.Variants))
	for _, v := range rec.Variants {
		byIndex[v.VariantIndex] = v
	}
	origText := a.originalBodyText(ctx, orig)
	for i, v := range variants {
		pv := model.ProbeVariant{Variant: v.name}
		vrec, ok := byIndex[i]
		if !ok {
			return model.ProbeResult{}, fmt.Errorf("%w: probe variant record missing", model.ErrOperationExpired)
		}
		if vrec.State == model.ActionStateExpired {
			return model.ProbeResult{}, fmt.Errorf("%w: probe evidence expired", model.ErrOperationExpired)
		}
		if vrec.CaptureID == "" {
			if vrec.ErrorClass != "" {
				pv.Error = actionErrorClassMessage(vrec.ErrorClass)
			}
			out.Variants[i] = pv
			continue
		}
		finalCap, err := a.Store.GetCapture(ctx, p.ProjectID, vrec.CaptureID)
		if err != nil {
			if errors.Is(err, model.ErrNotFound) {
				return model.ProbeResult{}, fmt.Errorf("%w: probe capture was purged", model.ErrOperationExpired)
			}
			return model.ProbeResult{}, err
		}
		if finalCap.State != model.CaptureStateComplete {
			return model.ProbeResult{}, fmt.Errorf("%w: probe capture is not complete", model.ErrOperationUnresolved)
		}
		pv.CaptureID = finalCap.ID
		if finalCap.Response != nil {
			pv.Status = finalCap.Response.Status
		}
		if finalCap.Error != nil && finalCap.Response == nil {
			class := vrec.ErrorClass
			if class == "" {
				class = model.ActionErrorUpstream
			}
			pv.Error = actionErrorClassMessage(class)
			out.Variants[i] = pv
			continue
		}
		_, _, bodyBytes, _, cmp, err := a.reconstructResponseBody(ctx, p.ProjectID, finalCap, diffWindowBytes)
		if err != nil {
			return model.ProbeResult{}, err
		}
		diff := diffFromCapture(orig, finalCap, cmp, origText, bodyBytes)
		replayRes := model.ReplayResult{Status: pv.Status, BodyBytes: bodyBytes, Diff: diff, CaptureID: finalCap.ID}
		if diff != nil {
			pv.LengthDelta = diff.LengthDelta
			pv.Similarity = diff.Similarity
		}
		pv.Flags = flagsFor(req.Template, v, replayRes, orig)
		out.Variants[i] = pv
	}
	out.Summary = summarize(out)
	return a.applyProbeRedaction(p, out), nil
}

// httpResponseShim is the minimal view of a persisted response used to
// reconstruct the same diff as the normal path.
type httpResponseShim struct {
	status int
	header map[string][]string
}

// diffResponseCapture replicates diffResponse over a capture's metadata.
func diffResponseCapture(orig model.Capture, resp *httpResponseShim, decoded []byte, origText string, bodyBytes int64) *model.ResponseDiff {
	d := &model.ResponseDiff{}
	if orig.Response == nil {
		d.StatusChanged = true
		return d
	}
	d.OriginalStatus = orig.Response.Status
	d.StatusChanged = resp.status != orig.Response.Status
	var origObserved int64
	if orig.Response.Body != nil {
		origObserved = orig.Response.Body.ObservedBytes
	}
	d.LengthDelta = bodyBytes - origObserved
	d.BodyEqual = origText == string(decoded)
	d.Similarity = similarity(origText, string(decoded))
	origHeaders := map[string]string{}
	for _, h := range orig.Response.Headers {
		origHeaders[strings.ToLower(h.Name)] = h.Value
	}
	seen := map[string]bool{}
	for name, values := range resp.header {
		ln := strings.ToLower(name)
		seen[ln] = true
		first := ""
		if len(values) > 0 {
			first = values[0]
		}
		ov, ok := origHeaders[ln]
		switch {
		case !ok:
			d.HeadersAdded = append(d.HeadersAdded, ln)
		case ov != first && !volatileHeader(ln):
			d.HeadersChanged = append(d.HeadersChanged, ln)
		}
	}
	for ln := range origHeaders {
		if !seen[ln] && ln != strings.ToLower(capture.CaptureIDHeader) {
			d.HeadersRemoved = append(d.HeadersRemoved, ln)
		}
	}
	sortStrings(d.HeadersAdded, d.HeadersChanged, d.HeadersRemoved)
	return d
}
