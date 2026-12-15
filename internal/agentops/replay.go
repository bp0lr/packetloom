package agentops

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/packetloom/packetloom/internal/bodytext"
	"github.com/packetloom/packetloom/internal/capture"
	"github.com/packetloom/packetloom/internal/config"
	pctx "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/store"
)

// Active runs replay and probes. Every request leaves through the proxy itself with
// an internal project principal, so it is captured (with replay_of,
// requester agent and session) and goes through the same destination rules.
// The destination is always the original capture's host:port.

const (
	defaultReplayTimeout   = 20 * time.Second
	maxReplayTimeout       = 120 * time.Second
	defaultReplayBodyBytes = int64(64 << 10)
	// maxReplayBodyBytes fits comfortably within the REST/MCP response cap even in
	// base64 (+33%) or with JSON escapes: a larger body would yield payload_too_large.
	maxReplayBodyBytes = int64(512 << 10)
	diffWindowBytes    = int64(64 << 10)
	maxProbeVariants   = 60
	probeConcurrency   = 4
	// maxDecodedRequestBytes bounds the decompressed original body to
	// apply json_set to a request with Content-Encoding.
	maxDecodedRequestBytes = int64(8 << 20)
	// maxReplayRequestBytes bounds how much of an original request body is
	// loaded in memory for replay/probe. Larger bodies require mutations.body
	// or body_base64 instead of a full original-body replay.
	maxReplayRequestBytes = int64(8 << 20)
	// limiterPruneAt is the limiter map size at which entries equivalent to a
	// new one are discarded (no in-flight requests and full bucket).
	// Prevents ephemeral sessions from growing without bound.
	limiterPruneAt = 1024
)

// ErrRateLimited indicates the agent exceeded its replay quota. It wraps
// model.ErrRateLimited (the API responds 429).
var ErrRateLimited = fmt.Errorf("%w: replay quota exceeded for this agent and session", model.ErrRateLimited)

// Active is the replay/probe engine.
type Active struct {
	Store *store.Store
	Auth  *config.Authenticator
	CA    interface {
		CAPEM(context.Context) ([]byte, error)
	}
	ProxyAddr   string
	RPS         int
	Burst       int
	Concurrency int
	// Unlimited disables policy rate/concurrency limits for replay/probe.
	Unlimited bool
	Logger    *slog.Logger
	Backend   *Backend
	// ProxyTLSCAPEM/ProxyTLSHost enable HTTPS-proxy mode for internal replay
	// when the proxy listener has TLS enabled.
	ProxyTLSCAPEM []byte
	ProxyTLSHost  string

	mu       sync.Mutex // guards limiters
	limiters map[string]*limiterEntry

	tmu        sync.Mutex // guards transports (separate: creating one does I/O)
	transports map[string]*http.Transport
}

type limiterEntry struct {
	tokens   float64
	last     time.Time
	inflight chan struct{}
}

// Replay resends a capture with mutations. Identity (project, agent,
// operation_id) and the command digest make the retry idempotent: a
// terminal retry reconstructs the result from captures without going back to the
// network or consuming rate limit.
func (a *Active) Replay(ctx context.Context, p config.Principal, captureID string, req model.ReplayRequest) (model.ReplayResult, error) {
	if !p.Permits(config.PermissionRead | config.PermissionActive) {
		return model.ReplayResult{}, model.ErrPermissionDenied
	}
	opID, err := resolveOperationID(req.ClientOperationID)
	if err != nil {
		return model.ReplayResult{}, err
	}
	if pre, ok, err := a.Store.GetAction(ctx, p.ProjectID, model.ActionKindReplay, opID); err != nil {
		return model.ReplayResult{}, err
	} else if ok && pre.State == model.ActionStateExpired {
		return model.ReplayResult{}, fmt.Errorf("%w: replay evidence was purged", model.ErrOperationExpired)
	}
	orig, reqBody, err := a.loadOriginal(ctx, p.ProjectID, captureID)
	if err != nil {
		return model.ReplayResult{}, err
	}
	// Invalid mutations are a request error (400), not a result.
	httpReq, err := buildRequest(ctx, orig, reqBody, req.Mutations)
	if err != nil {
		return model.ReplayResult{}, err
	}
	session := effectiveReplaySession(p, orig, req.Session)
	digest := replayCommandDigest(p.ProjectID, p.AgentID, orig.ID, req, session)

	rec, ok, err := a.Store.GetAction(ctx, p.ProjectID, model.ActionKindReplay, opID)
	if err != nil {
		return model.ReplayResult{}, err
	}
	if ok {
		if err := actionDigestMismatch(rec, digest); err != nil {
			return model.ReplayResult{}, err
		}
		return a.reconstructReplay(ctx, p, orig, req, httpReq, opID, rec)
	}

	release, err := a.acquire(p, req.Session)
	if err != nil {
		return model.ReplayResult{}, err
	}
	defer release()
	resv, err := a.Store.ReserveAction(ctx, model.ActionReservation{
		ProjectID:     p.ProjectID,
		Action:        model.ActionKindReplay,
		OperationID:   opID,
		CommandSHA256: digest,
		AgentID:       p.AgentID,
		Session:       session,
		CaptureID:     orig.ID,
		OutcomeJSON:   actionMetadata(req.FollowRedirects),
		Variants: []model.ActionVariantReservation{
			{VariantIndex: 0, VariantSHA256: variantDigest("replay", req.Mutations)},
		},
	})
	if err != nil {
		return model.ReplayResult{}, err
	}
	if !resv.Created {
		return a.reconstructReplay(ctx, p, orig, req, httpReq, opID, resv.Action)
	}
	actionID := resv.Action.ID
	if err := a.Store.BeginActionVariant(ctx, actionID, 0); err != nil {
		jctx, cancel := journalContext(ctx)
		_ = a.Store.FinishActionVariantNotSent(jctx, actionID, 0, model.ActionErrorCanceled)
		cancel()
		return model.ReplayResult{}, err
	}
	origText := a.originalBodyText(ctx, orig)
	res, wrote, transportErr := a.sendTracked(ctx, p, orig, httpReq, origText, req, actionHeaders{
		id: opID, kind: model.ActionKindReplay, variant: 0,
	})
	res.OperationID = opID
	if a.Backend != nil {
		a.Backend.replays.Add(1)
	}
	if err := a.settleVariantAfterSend(ctx, actionID, 0, res, wrote, transportErr); err != nil {
		return model.ReplayResult{}, err
	}
	return a.applyReplayRedaction(p, res), nil
}

// Probe runs a template of variants over a capture. It reserves all
// variants in a single transaction before any sends, so a
// second concurrent caller with the same operation_id receives 409 without sending.
func (a *Active) Probe(ctx context.Context, p config.Principal, captureID string, req model.ProbeRequest) (model.ProbeResult, error) {
	if !p.Permits(config.PermissionRead | config.PermissionActive) {
		return model.ProbeResult{}, model.ErrPermissionDenied
	}
	opID, err := resolveOperationID(req.ClientOperationID)
	if err != nil {
		return model.ProbeResult{}, err
	}
	if pre, ok, err := a.Store.GetAction(ctx, p.ProjectID, model.ActionKindProbe, opID); err != nil {
		return model.ProbeResult{}, err
	} else if ok && pre.State == model.ActionStateExpired {
		return model.ProbeResult{}, fmt.Errorf("%w: probe evidence was purged", model.ErrOperationExpired)
	}
	orig, reqBody, err := a.loadOriginal(ctx, p.ProjectID, captureID)
	if err != nil {
		return model.ProbeResult{}, err
	}
	variants, err := buildVariantsFor(req.Template, orig, reqBody, req.Params, opID)
	if err != nil {
		return model.ProbeResult{}, err
	}
	max := effectiveProbeMaxVariants(req.MaxVariants)
	if len(variants) > max {
		variants = variants[:max]
	}
	session := effectiveReplaySession(p, orig, req.Session)
	digest := probeCommandDigest(p.ProjectID, p.AgentID, orig.ID, req, session)

	rec, ok, err := a.Store.GetAction(ctx, p.ProjectID, model.ActionKindProbe, opID)
	if err != nil {
		return model.ProbeResult{}, err
	}
	if ok {
		if err := actionDigestMismatch(rec, digest); err != nil {
			return model.ProbeResult{}, err
		}
		return a.reconstructProbe(ctx, p, orig, req, variants, opID, rec)
	}

	reservations := make([]model.ActionVariantReservation, 0, len(variants))
	for i, v := range variants {
		reservations = append(reservations, model.ActionVariantReservation{
			VariantIndex:  i,
			VariantSHA256: variantDigest(v.name, v.mut),
		})
	}
	resv, err := a.Store.ReserveAction(ctx, model.ActionReservation{
		ProjectID:     p.ProjectID,
		Action:        model.ActionKindProbe,
		OperationID:   opID,
		CommandSHA256: digest,
		AgentID:       p.AgentID,
		Session:       session,
		CaptureID:     orig.ID,
		OutcomeJSON:   actionMetadata(false),
		Variants:      reservations,
	})
	if err != nil {
		return model.ProbeResult{}, err
	}
	if !resv.Created {
		return a.reconstructProbe(ctx, p, orig, req, variants, opID, resv.Action)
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
	if len(variants) == 0 {
		out.Summary = summarize(out)
		return a.applyProbeRedaction(p, out), nil
	}
	actionID := resv.Action.ID
	origText := a.originalBodyText(ctx, orig)
	sem := make(chan struct{}, probeConcurrency)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	setErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}
	for i, v := range variants {
		wg.Add(1)
		go func(i int, v variant) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// Each goroutine writes only its own index: no race on the slice.
			pv := model.ProbeVariant{Variant: v.name}
			httpReq, err := buildRequest(ctx, orig, reqBody, v.mut)
			if err != nil {
				jctx, cancel := journalContext(ctx)
				_ = a.Store.FinishActionVariantNotSent(jctx, actionID, i, model.ActionErrorInvalidReq)
				cancel()
				pv.Error = err.Error()
				out.Variants[i] = pv
				return
			}
			if err := a.Store.BeginActionVariant(ctx, actionID, i); err != nil {
				jctx, cancel := journalContext(ctx)
				_ = a.Store.FinishActionVariantNotSent(jctx, actionID, i, model.ActionErrorCanceled)
				cancel()
				pv.Error = actionErrorClassMessage(model.ActionErrorCanceled)
				out.Variants[i] = pv
				setErr(err)
				return
			}
			release, err := a.acquireWait(ctx, p, req.Session)
			if err != nil {
				jctx, cancel := journalContext(ctx)
				class := model.ActionErrorCanceled
				if errors.Is(err, model.ErrRateLimited) {
					class = model.ActionErrorRateLimited
				}
				if ferr := a.Store.FinishActionVariantNotSent(jctx, actionID, i, class); ferr != nil {
					setErr(ferr)
				}
				cancel()
				pv.Error = err.Error()
				out.Variants[i] = pv
				return
			}
			res, wrote, transportErr := a.sendTracked(ctx, p, orig, httpReq, origText, model.ReplayRequest{
				Session: req.Session, TimeoutMS: req.TimeoutMS, MaxBodyBytes: diffWindowBytes,
			}, actionHeaders{id: opID, kind: model.ActionKindProbe, variant: i})
			release()
			if err := a.settleVariantAfterSend(ctx, actionID, i, res, wrote, transportErr); err != nil {
				setErr(err)
			}
			pv.CaptureID, pv.Status, pv.Error = res.CaptureID, res.Status, res.Error
			if res.Diff != nil {
				pv.LengthDelta, pv.Similarity = res.Diff.LengthDelta, res.Diff.Similarity
			}
			pv.Flags = flagsFor(req.Template, v, res, orig)
			out.Variants[i] = pv
		}(i, v)
	}
	wg.Wait()
	if firstErr != nil {
		return model.ProbeResult{}, firstErr
	}
	if a.Backend != nil {
		a.Backend.probes.Add(1)
	}
	out.Summary = summarize(out)
	return a.applyProbeRedaction(p, out), nil
}

func validateReplayRequestRef(ref *model.BodyRef) error {
	if ref == nil {
		return nil
	}
	if ref.Truncated {
		return fmt.Errorf("%w: request body was truncated at capture time; provide mutations.body", model.ErrInvalidArgument)
	}
	if ref.StoredBytes > maxReplayRequestBytes {
		return fmt.Errorf("%w: request body exceeds replay memory limit (%d bytes); provide mutations.body or body_base64", model.ErrInvalidArgument, maxReplayRequestBytes)
	}
	return nil
}

func (a *Active) loadOriginal(ctx context.Context, projectID, captureID string) (model.Capture, []byte, error) {
	orig, err := a.Store.GetCapture(ctx, projectID, captureID)
	if err != nil {
		return model.Capture{}, nil, err
	}
	if orig.Protocol == model.ProtocolWS || orig.Protocol == model.ProtocolWSS {
		return model.Capture{}, nil, fmt.Errorf("%w: WebSocket captures cannot be replayed", model.ErrInvalidArgument)
	}
	var body []byte
	if ref := orig.Request.Body; ref != nil && ref.StoredBytes > 0 {
		if err := validateReplayRequestRef(ref); err != nil {
			return model.Capture{}, nil, err
		}
		rc, _, err := a.Store.OpenBody(ctx, projectID, captureID, model.BodySideRequest)
		if err != nil {
			return model.Capture{}, nil, err
		}
		body, err = io.ReadAll(io.LimitReader(rc, maxReplayRequestBytes+1))
		rc.Close()
		if err != nil {
			return model.Capture{}, nil, fmt.Errorf("%w: read original body: %v", model.ErrBodyUnavailable, err)
		}
		if int64(len(body)) > maxReplayRequestBytes {
			return model.Capture{}, nil, fmt.Errorf("%w: request body exceeds replay memory limit (%d bytes); provide mutations.body or body_base64", model.ErrInvalidArgument, maxReplayRequestBytes)
		}
	}
	return orig, body, nil
}

// hopHeaders are not copied from the original request.
var hopHeaders = map[string]bool{
	"connection": true, "proxy-connection": true, "keep-alive": true, "transfer-encoding": true,
	"te": true, "trailer": true, "upgrade": true, "proxy-authorization": true, "content-length": true,
	"host": true, "x-packetloom-replay-of": true, "x-packetloom-agent": true, "x-packetloom-session": true,
	"x-packetloom-action-id": true, "x-packetloom-action-kind": true, "x-packetloom-action-variant-index": true,
}

// isHopHeader covers hop-by-hop and any X-Packetloom-* header (internal or not).
func isHopHeader(name string) bool {
	lower := strings.ToLower(name)
	return hopHeaders[lower] || strings.HasPrefix(lower, "x-packetloom-")
}

// send executes a request already built by buildRequest and assembles the result
// with the diff against the original response (origText: its decoded text,
// computed once per replay/probe).
func (a *Active) send(ctx context.Context, p config.Principal, orig model.Capture, httpReq *http.Request, origText string, req model.ReplayRequest) model.ReplayResult {
	res, _, _ := a.sendTracked(ctx, p, orig, httpReq, origText, req, actionHeaders{})
	return res
}

// sendTracked executes the request and reports whether a write to the upstream was attempted
// (httptrace) to classify pre-send vs post-send errors in the journal.
func (a *Active) sendTracked(ctx context.Context, p config.Principal, orig model.Capture, httpReq *http.Request, origText string, req model.ReplayRequest, meta actionHeaders) (model.ReplayResult, bool, error) {
	res := model.ReplayResult{ReplayOf: orig.ID}
	res.Method, res.URL = httpReq.Method, httpReq.URL.String()
	session := effectiveReplaySession(p, orig, req.Session)
	httpReq.Header.Set(capture.HeaderReplayOf, orig.ID)
	httpReq.Header.Set(capture.HeaderReplayAgent, p.AgentID)
	if session != "" {
		httpReq.Header.Set(capture.HeaderReplaySession, session)
	}
	if meta.id != "" {
		httpReq.Header.Set(capture.HeaderActionID, meta.id)
		httpReq.Header.Set(capture.HeaderActionKind, meta.kind)
		httpReq.Header.Set(capture.HeaderActionVariantIndex, strconv.Itoa(meta.variant))
	}
	var wrote atomic.Bool
	trace := &httptrace.ClientTrace{
		WroteHeaders: func() { wrote.Store(true) },
		WroteRequest: func(info httptrace.WroteRequestInfo) { wrote.Store(true) },
	}
	httpReq = httpReq.WithContext(httptrace.WithClientTrace(httpReq.Context(), trace))
	client, err := a.client(ctx, p.ProjectID, req, orig.Request.URL)
	if err != nil {
		res.Error = err.Error()
		return res, false, err
	}
	start := time.Now()
	resp, err := client.Do(httpReq) // #nosec G704 -- replay targets the original capture host validated by capture scope
	res.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		// *url.Error repeats the full URL (with the original query) in the
		// message: the agent already has it in res.URL (redacted if it lacks
		// raw), so only the cause is reported.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		res.Error = err.Error()
		return res, wrote.Load(), err
	}
	defer resp.Body.Close()
	res.Status = resp.StatusCode
	res.CaptureID = resp.Header.Get(capture.CaptureIDHeader)
	resp.Header.Del(capture.CaptureIDHeader)
	for _, name := range sortedHeaderNames(resp.Header) {
		for _, v := range resp.Header.Values(name) {
			res.Headers = append(res.Headers, model.Header{Name: name, Value: v})
		}
	}
	maxBody := effectiveReplayMaxBody(req)
	window := maxBody
	if window < diffWindowBytes {
		window = diffWindowBytes
	}
	// Never retain more than maxReplayBodyBytes; the rest is only counted.
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplayBodyBytes))
	n, discardErr := io.Copy(io.Discard, resp.Body)
	res.BodyBytes = int64(len(raw)) + n
	if readErr != nil || discardErr != nil {
		res.BodyTruncated = true
	}
	decoded, ok := bodytext.Decode(bytes.NewReader(raw), resp.Header.Get("Content-Encoding"), window)
	if !ok {
		decoded = raw
	}
	shown := decoded
	if int64(len(shown)) > maxBody {
		shown = shown[:maxBody]
		res.BodyTruncated = true
	}
	if bodytext.IsText(shown) {
		res.Body = string(shown)
	} else if len(shown) > 0 {
		res.BodyBase64 = base64.StdEncoding.EncodeToString(shown)
	}
	cmp := decoded
	if int64(len(cmp)) > diffWindowBytes {
		cmp = cmp[:diffWindowBytes] // same window as originalBodyText
	}
	res.Diff = diffResponse(orig, resp, cmp, origText, res.BodyBytes)
	return res, wrote.Load(), nil
}

// buildRequest builds the replay request from the original capture and
// the mutations. Every error wraps model.ErrInvalidArgument.
func buildRequest(ctx context.Context, orig model.Capture, origBody []byte, m model.ReplayMutations) (*http.Request, error) {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{model.ErrInvalidArgument}, args...)...)
	}
	u, err := url.Parse(orig.Request.URL)
	if err != nil || u.Host == "" {
		return nil, invalid("original capture URL cannot be replayed")
	}
	u.Fragment, u.RawFragment = "", ""
	if m.Path != "" {
		if !strings.HasPrefix(m.Path, "/") {
			return nil, invalid("mutations.path must start with /")
		}
		pu, err := url.Parse(m.Path)
		if err != nil {
			return nil, invalid("mutations.path is not a valid path")
		}
		// Only path and query: the capture host never changes ("//other/x"
		// parses as host, which is ignored).
		u.Path, u.RawPath = pu.Path, pu.RawPath
		if pu.RawQuery != "" {
			u.RawQuery = pu.RawQuery
		}
	}
	if len(m.QuerySet) > 0 || len(m.QueryDel) > 0 {
		q := u.Query()
		for _, k := range m.QueryDel {
			q.Del(k)
		}
		for _, k := range sortedKeys(m.QuerySet) {
			q.Set(k, m.QuerySet[k])
		}
		u.RawQuery = q.Encode()
	}
	method := orig.Request.Method
	if m.Method != "" {
		method = strings.ToUpper(m.Method)
	}
	body := origBody
	replaced := m.Body != nil || m.BodyBase64 != nil
	switch {
	case m.BodyBase64 != nil:
		b, err := base64.StdEncoding.DecodeString(*m.BodyBase64)
		if err != nil {
			return nil, invalid("mutations.body_base64 is not valid base64")
		}
		body = b
	case m.Body != nil:
		body = []byte(*m.Body)
	}
	if len(m.JSONSet) > 0 {
		// The original body is stored as it traveled: if it was compressed,
		// json_set operates on the decompressed JSON.
		if enc := headerValue(orig.Request.Headers, "Content-Encoding"); !replaced && len(body) > 0 && !identityEncoding(enc) {
			decoded, ok := bodytext.Decode(bytes.NewReader(body), enc, maxDecodedRequestBytes+1)
			if !ok {
				return nil, invalid("mutations.json_set: original body Content-Encoding %q is not supported; provide mutations.body", enc)
			}
			if int64(len(decoded)) > maxDecodedRequestBytes {
				return nil, invalid("mutations.json_set: decoded original body exceeds %d bytes", maxDecodedRequestBytes)
			}
			body = decoded
		}
		patched, err := jsonSet(body, m.JSONSet)
		if err != nil {
			return nil, invalid("%v", err)
		}
		body = patched
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, invalid("cannot build request (check mutations.method)")
	}
	for _, h := range orig.Request.Headers {
		if isHopHeader(h.Name) {
			continue
		}
		req.Header.Add(h.Name, h.Value)
	}
	// The original body may be compressed according to Content-Encoding: it is
	// forwarded as is. If the agent replaced or patched it, it no longer applies;
	// it is deleted BEFORE headers_set to honor an explicit agent
	// Content-Encoding (e.g. body_base64 already compressed).
	if replaced || len(m.JSONSet) > 0 {
		req.Header.Del("Content-Encoding")
	}
	for _, k := range m.HeadersDel {
		req.Header.Del(k)
	}
	for _, k := range sortedKeys(m.HeadersSet) {
		if isHopHeader(k) {
			continue
		}
		req.Header.Set(k, m.HeadersSet[k])
	}
	req.ContentLength = int64(len(body))
	return req, nil
}

func headerValue(headers []model.Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func identityEncoding(enc string) bool {
	enc = strings.ToLower(strings.TrimSpace(enc))
	return enc == "" || enc == "identity"
}

func (a *Active) client(ctx context.Context, projectID string, req model.ReplayRequest, originalURL string) (*http.Client, error) {
	tr, err := a.transport(ctx, projectID)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultReplayTimeout
	}
	if timeout > maxReplayTimeout {
		timeout = maxReplayTimeout
	}
	originalOrigin := originOfURL(originalURL)
	c := &http.Client{Transport: tr, Timeout: timeout}
	c.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if !req.FollowRedirects {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if originOfURL(next.URL.String()) != originalOrigin {
			return errors.New("redirect target leaves original capture origin")
		}
		return nil
	}
	return c, nil
}

func originOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			port = "0"
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

func (a *Active) transport(ctx context.Context, projectID string) (*http.Transport, error) {
	a.tmu.Lock()
	defer a.tmu.Unlock()
	if a.transports == nil {
		a.transports = map[string]*http.Transport{}
	}
	if tr, ok := a.transports[projectID]; ok {
		return tr, nil
	}
	pemBytes, err := a.CA.CAPEM(ctx)
	if err != nil {
		return nil, fmt.Errorf("CA unavailable: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("invalid CA PEM")
	}
	host, port, err := net.SplitHostPort(a.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy_addr: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	scheme := "http"
	proxyHost := host
	if len(a.ProxyTLSCAPEM) > 0 {
		if !pool.AppendCertsFromPEM(a.ProxyTLSCAPEM) {
			return nil, fmt.Errorf("invalid proxy TLS certificate PEM")
		}
		scheme = "https"
		if a.ProxyTLSHost != "" {
			proxyHost = a.ProxyTLSHost
		}
	}
	// The internal token is registered at the end: if anything earlier fails no
	// orphaned credential remains per retry.
	token, err := a.Auth.RegisterInternal(projectID)
	if err != nil {
		return nil, err
	}
	proxyURL := &url.URL{Scheme: scheme, Host: net.JoinHostPort(proxyHost, port), User: url.UserPassword("packetloom-replay", token)}
	proxyDialAddr := net.JoinHostPort(host, port)
	baseDialer := &net.Dialer{}
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if scheme == "https" && strings.EqualFold(addr, proxyURL.Host) {
				addr = proxyDialAddr
			}
			return baseDialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
	}
	a.transports[projectID] = tr
	return tr, nil
}

// acquire applies per-(agent, session) rate limiting: token bucket + concurrency
// cap. Returns ErrRateLimited without waiting (simple replay).
func (a *Active) acquire(p config.Principal, session string) (func(), error) {
	return a.take(p, session, false, nil)
}

// acquireWait waits for a turn (probes: many variants of the same request).
func (a *Active) acquireWait(ctx context.Context, p config.Principal, session string) (func(), error) {
	return a.take(p, session, true, ctx)
}

func (a *Active) take(p config.Principal, session string, wait bool, ctx context.Context) (func(), error) {
	if a.Unlimited {
		return func() {}, nil
	}
	rps, burst, conc := a.RPS, a.Burst, a.Concurrency
	if rps <= 0 {
		rps = config.DefaultActiveRPS
	}
	if burst <= 0 {
		burst = config.DefaultActiveBurst
	}
	if conc <= 0 {
		conc = config.DefaultActiveConcurrency
	}
	key := p.ProjectID + "|" + p.AgentID
	if p.TokenID != "" {
		key += "|" + p.TokenID
	}
	for {
		a.mu.Lock()
		if a.limiters == nil {
			a.limiters = map[string]*limiterEntry{}
		}
		now := time.Now()
		e := a.limiters[key]
		if e == nil {
			if len(a.limiters) >= limiterPruneAt {
				a.pruneLimitersLocked(now, float64(rps), float64(burst))
			}
			e = &limiterEntry{tokens: float64(burst), last: now, inflight: make(chan struct{}, conc)}
			a.limiters[key] = e
		}
		e.tokens += now.Sub(e.last).Seconds() * float64(rps)
		if e.tokens > float64(burst) {
			e.tokens = float64(burst)
		}
		e.last = now
		if e.tokens >= 1 {
			select {
			case e.inflight <- struct{}{}:
				e.tokens--
				a.mu.Unlock()
				return func() { <-e.inflight }, nil
			default:
			}
		}
		a.mu.Unlock()
		if !wait {
			return nil, ErrRateLimited
		}
		timer := time.NewTimer(time.Second / time.Duration(rps))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// pruneLimitersLocked discards entries indistinguishable from a new one: no
// requests in flight and bucket already refilled. Requires a.mu.
func (a *Active) pruneLimitersLocked(now time.Time, rps, burst float64) {
	for k, e := range a.limiters {
		if len(e.inflight) == 0 && e.tokens+now.Sub(e.last).Seconds()*rps >= burst {
			delete(a.limiters, k)
		}
	}
}

// originalBodyText decodes up to diffWindowBytes of the original response.
func (a *Active) originalBodyText(ctx context.Context, orig model.Capture) string {
	if orig.Response == nil || orig.Response.Body == nil || orig.Response.Body.StoredBytes == 0 {
		return ""
	}
	rc, _, err := a.Store.OpenBody(ctx, orig.ProjectID, orig.ID, model.BodySideResponse)
	if err != nil {
		return ""
	}
	defer rc.Close()
	text, ok := bodytext.Decode(rc, orig.Response.Body.ContentEncoding, diffWindowBytes)
	if !ok {
		return ""
	}
	return string(text)
}

// diffResponse compares the replay response with the original. decoded and
// origText must cover the same window (diffWindowBytes).
func diffResponse(orig model.Capture, resp *http.Response, decoded []byte, origText string, bodyBytes int64) *model.ResponseDiff {
	d := &model.ResponseDiff{}
	if orig.Response == nil {
		d.StatusChanged = true
		return d
	}
	d.OriginalStatus = orig.Response.Status
	d.StatusChanged = resp.StatusCode != orig.Response.Status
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
	for name := range resp.Header {
		ln := strings.ToLower(name)
		seen[ln] = true
		ov, ok := origHeaders[ln]
		switch {
		case !ok:
			d.HeadersAdded = append(d.HeadersAdded, ln)
		case ov != resp.Header.Get(name) && !volatileHeader(ln):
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

func volatileHeader(name string) bool {
	switch name {
	case "date", "expires", "last-modified", "etag", "age", "set-cookie", "x-request-id", "cf-ray", "x-amz-cf-id", "content-length":
		return true
	}
	return false
}

// similarity is Jaccard of alphanumeric tokens (0..1).
func similarity(a, b string) float64 {
	if a == b {
		return 1
	}
	ta, tb := tokenSet(a), tokenSet(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 1
	}
	inter := 0
	for t := range ta {
		if tb[t] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 1
	}
	v := float64(inter) / float64(union)
	return float64(int(v*1000)) / 1000
}

func tokenSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	}) {
		out[f] = true
	}
	return out
}

// jsonSet sets values by dot path in a JSON body.
func jsonSet(body []byte, set map[string]any) ([]byte, error) {
	var doc any
	if len(bytes.TrimSpace(body)) == 0 {
		doc = map[string]any{}
	} else {
		// UseNumber preserves integers > 2^53 (IDs) in untouched fields.
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, fmt.Errorf("mutations.json_set requires a JSON body")
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("mutations.json_set requires a single JSON value")
		}
	}
	for _, path := range sortedAnyKeys(set) {
		var err error
		doc, err = setPath(doc, strings.Split(path, "."), set[path])
		if err != nil {
			return nil, fmt.Errorf("json_set %q: %v", path, err)
		}
	}
	// No HTML escaping: <, >, and & travel as-is, like in the original.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("json_set: %v", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func setPath(node any, parts []string, value any) (any, error) {
	if len(parts) == 0 {
		return value, nil
	}
	key := parts[0]
	switch n := node.(type) {
	case map[string]any:
		child, err := setPath(n[key], parts[1:], value)
		if err != nil {
			return nil, err
		}
		n[key] = child
		return n, nil
	case []any:
		i, err := strconv.Atoi(key)
		if err != nil || i < 0 || i >= len(n) {
			return nil, fmt.Errorf("index %q out of range", key)
		}
		child, err := setPath(n[i], parts[1:], value)
		if err != nil {
			return nil, err
		}
		n[i] = child
		return n, nil
	case nil:
		child, err := setPath(nil, parts[1:], value)
		if err != nil {
			return nil, err
		}
		return map[string]any{key: child}, nil
	default:
		return nil, fmt.Errorf("cannot descend into %T", node)
	}
}

func redactHeaders(h []model.Header) []model.Header {
	out := make([]model.Header, 0, len(h))
	for _, x := range h {
		name, value := pctx.RedactHeader(x.Name, x.Value)
		out = append(out, model.Header{Name: name, Value: value})
	}
	return out
}

func sortedHeaderNames(h http.Header) []string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sortStrings(names)
	return names
}

func sortedAnyKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortStrings(keys)
	return keys
}
