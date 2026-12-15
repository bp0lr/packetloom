package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	uuid "github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
)

// flowState is the state of an in-progress capture. All mutable fields are
// protected by mu; the engine may invoke body hooks from different goroutines
// (request and response).
type flowState struct {
	mu sync.Mutex
	// updateMu serializes UpdateCapture so the persisted metadata of an open
	// capture never reverts to an older version.
	updateMu sync.Mutex

	flowID    uuid.UUID
	projectID string

	capture model.Capture
	started bool

	reqWriter  model.BodyWriter
	respWriter model.BodyWriter
	reqRef     *model.BodyRef
	respRef    *model.BodyRef

	// bodyErr is the terminal body streaming error (if any).
	bodyErr error
	// persistErr is the first persistence failure (BodyWriter/AppendWS).
	persistErr error

	ws        *wsState
	finalized bool
	// released indicates the admission reservation and active were already
	// returned (see Manager.releaseFlow).
	released bool

	// longTimer persists metadata of captures still open after
	// longFlowFirstPersist (long downloads), so they are queryable in flight
	// without paying an extra commit on every short request.
	longTimer *time.Timer
	// persisted is the last confirmed metadata (JSON): persistUpdate does not
	// pay a commit (or a version in capture_versions) if nothing changed, e.g.
	// on each longTimer tick of a long WS without changes.
	persisted []byte
}

const (
	longFlowFirstPersist = 2 * time.Second
	longFlowRepersist    = 5 * time.Second
	// CaptureIDHeader is the header the proxy adds to the response toward the
	// client with the capture ID. It is not persisted.
	CaptureIDHeader = "X-Packetloom-Capture-Id"
)

type wsState struct {
	capBytes     int64
	storedBytes  int64
	appendFailed bool
}

// captureAddon translates engine hooks into durable captures.
type captureAddon struct {
	proxy.BaseAddon
	m *Manager
}

// ClientConnected registers the connection so it can be closed on shutdown.
func (a *captureAddon) ClientConnected(conn *proxy.ClientConn) {
	a.m.registerConn(conn)
}

// ClientDisconnected releases the connection registration.
func (a *captureAddon) ClientDisconnected(conn *proxy.ClientConn) {
	a.m.unregisterConn(conn)
}

// Requestheaders decides authorization/scope and opens the HTTP capture before
// any dial. On CONNECT no capture is created: the destination is only validated
// and the tunnel authority is set in connState.
func (a *captureAddon) Requestheaders(f *proxy.Flow) {
	if f == nil || f.Request == nil {
		return
	}
	// Proxy credentials are not forwarded or left in evidence.
	stripProxyHeaders(f.Request.Header)
	// EVERY X-Packetloom-* header is ALWAYS removed (for any principal) before
	// building the capture and forwarding upstream. Values are only honored if
	// the connection's authenticated principal is Internal.
	rawMeta := extractInternalHeaders(f.Request.Header)

	st := a.m.connStateFor(f.ConnContext)
	if st == nil {
		rejectFlow(f, http.StatusProxyAuthRequired, "proxy authentication required")
		return
	}
	if a.m.isDraining() {
		rejectFlow(f, http.StatusServiceUnavailable, "capture is shutting down")
		return
	}
	if f.Request.Method == http.MethodConnect {
		a.handleConnect(f, st)
		return
	}
	meta := internalMeta{}
	if st.principal.Internal {
		meta = parseInternalMeta(rawMeta)
	}
	a.handleRequest(f, st, meta)
}

func (a *captureAddon) handleConnect(f *proxy.Flow, st *connState) {
	authority, err := connectAuthority(f)
	if err != nil {
		rejectFlow(f, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	host, portStr, err := SplitAuthority(authority)
	if err != nil {
		rejectFlow(f, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	port, err := parsePort(portStr)
	if err != nil {
		rejectFlow(f, http.StatusBadRequest, "invalid CONNECT target")
		return
	}
	if err := a.m.scope.HostAllowed(st.principal.ProjectID, host, port); err != nil {
		a.m.log.Debug("connect rejected by scope", "project_id", st.principal.ProjectID, "host", host, "port", port)
		rejectFlow(f, http.StatusForbidden, "destination outside project scope")
		return
	}
	// Private destinations in ALLOW ALL projects without allow_private: 403
	// before opening the tunnel (once per tunnel; free when it does not apply).
	if err := a.m.scope.EarlyPrivateCheck(requestContext(f), st.principal.ProjectID, host); err != nil {
		a.m.warnLimited("scope_private", "connect rejected: private destination", "project_id", st.principal.ProjectID, "host", host)
		rejectFlow(f, http.StatusForbidden, "private destination not allowed in this project (allow_private=false)")
		return
	}
	// HostAllowed only applies the project's opt-in limits (allowed_hosts and
	// host/port validity); without lists it does not restrict the destination.
	// The actual dial revalidates resolution and IPs; here only the inner
	// authority that tunnel flows must respect is set.
	st.setTunnel(authority, "https")
}

func (a *captureAddon) handleRequest(f *proxy.Flow, st *connState, meta internalMeta) {
	target, err := requestTarget(f)
	if err != nil {
		status := http.StatusForbidden
		if errors.Is(err, ErrUnsupportedScheme) {
			status = http.StatusBadRequest
		}
		rejectFlow(f, status, "request target rejected")
		return
	}
	if tunnel, _ := st.tunnel(); tunnel != "" && !sameAuthority(target.authority, tunnel) {
		a.m.log.Debug("inner host mismatch", "project_id", st.principal.ProjectID, "dest", target.authority, "connect", tunnel)
		rejectFlow(f, http.StatusForbidden, "host/authority mismatch")
		return
	}
	if err := a.m.scope.HostAllowed(st.principal.ProjectID, target.host, target.port); err != nil {
		a.m.log.Debug("request rejected by scope", "project_id", st.principal.ProjectID, "host", target.host, "port", target.port)
		rejectFlow(f, http.StatusForbidden, "destination outside project scope")
		return
	}
	// Plain HTTP only: inner flows already passed the CONNECT check and are
	// bound to that authority.
	if tunnel, _ := st.tunnel(); tunnel == "" {
		if err := a.m.scope.EarlyPrivateCheck(requestContext(f), st.principal.ProjectID, target.host); err != nil {
			a.m.warnLimited("scope_private", "request rejected: private destination", "project_id", st.principal.ProjectID, "host", target.host)
			rejectFlow(f, http.StatusForbidden, "private destination not allowed in this project (allow_private=false)")
			return
		}
	}
	if a.m.isDraining() {
		rejectFlow(f, http.StatusServiceUnavailable, "capture is shutting down")
		return
	}

	protocol := protocolFor(f, target.scheme)
	capture := buildCapture(f, st, protocol, target.authority)
	if st.principal.Internal {
		meta.apply(&capture)
	}

	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	if _, err := a.m.beginCapture(ctx, f, capture); err != nil {
		switch {
		case errors.Is(err, model.ErrQuotaExceeded):
			a.m.log.Warn("capture admission rejected by store capacity", "project_id", st.principal.ProjectID)
			rejectFlow(f, http.StatusInsufficientStorage, "capture storage capacity exceeded")
		case errors.Is(err, ErrAdmissionFull):
			a.m.admissionRejected.Add(1)
			a.m.warnLimited("admission_full", "capture admission saturated", "project_id", st.principal.ProjectID)
			rejectFlow(f, http.StatusServiceUnavailable, "capture admission saturated")
		case errors.Is(err, ErrDraining), errors.Is(err, context.Canceled):
			rejectFlow(f, http.StatusServiceUnavailable, "capture is shutting down")
		default:
			a.m.degrade(fmt.Errorf("begin capture: %w", err))
			rejectFlow(f, http.StatusServiceUnavailable, "capture persistence unavailable")
		}
	}
}

// Responseheaders records the observed upstream status, headers and protocol.
func (a *captureAddon) Responseheaders(f *proxy.Flow) {
	if f == nil || f.Response == nil {
		return
	}
	st := a.m.flowState(f)
	if st == nil {
		return
	}
	internalRequest := false
	if cs := a.m.connStateFor(f.ConnContext); cs != nil && cs.principal.Internal {
		internalRequest = true
	}
	headers := orderedHeaders(f.Response.Header, "")
	st.mu.Lock()
	captureID := ""
	if st.started {
		st.capture.Response = &model.Response{
			Message: model.Message{
				Protocol:        f.Response.Proto,
				HeadersComplete: f.Response.Header != nil,
				Headers:         headers,
			},
			Status: f.Response.StatusCode,
		}
		captureID = st.capture.ID
	}
	st.mu.Unlock()
	// The header is added after copying the captured headers: it reaches the
	// client but not the corpus.
	// An upstream cannot forge the capture id: its like-named header is always
	// removed from what the client receives (it stays in the corpus as evidence).
	if f.Response.Header != nil {
		f.Response.Header.Del(CaptureIDHeader)
		if captureID != "" && (a.m.opts.CaptureIDHeader || internalRequest) {
			f.Response.Header.Set(CaptureIDHeader, captureID)
		}
	}
	// Only streams (SSE/WS) are persisted here to be queryable in flight;
	// normal HTTP is confirmed once in Finalize. Long downloads are covered by
	// longTimer.
	if isEventStream(f.Response.Header) || f.WebSocket != nil {
		a.persistUpdate(st)
	}
}

func isEventStream(h http.Header) bool {
	if h == nil {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(h.Get("Content-Type")))
	return strings.HasPrefix(ct, "text/event-stream")
}

// armLongTimer schedules deferred persistence of a capture still open. It is
// called once per admitted capture.
func (a *captureAddon) armLongTimer(st *flowState) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.finalized || st.longTimer != nil {
		return
	}
	var fire func()
	fire = func() {
		a.persistUpdate(st)
		st.mu.Lock()
		if !st.finalized && st.longTimer != nil {
			st.longTimer = time.AfterFunc(longFlowRepersist, fire)
		}
		st.mu.Unlock()
	}
	st.longTimer = time.AfterFunc(longFlowFirstPersist, fire)
}

// RequestBodyStart opens the request BodyWriter. An error aborts forwarding
// (the engine stops reading the body) instead of completing falsely.
func (a *captureAddon) RequestBodyStart(f *proxy.Flow) error {
	st := a.m.flowState(f)
	if st == nil {
		return nil
	}
	writer, err := a.newBodyWriter(st)
	if err != nil {
		return err
	}
	st.mu.Lock()
	if st.started && !st.finalized {
		st.reqWriter = writer
		writer = nil
	}
	st.mu.Unlock()
	if writer != nil {
		_ = writer.Abort()
	}
	return nil
}

// RequestBodyChunk persists the prefix and counts all observed bytes.
func (a *captureAddon) RequestBodyChunk(f *proxy.Flow, data []byte) error {
	return a.writeChunk(f, data, true)
}

// RequestBodyEnd closes the writer and attaches the BodyRef (even empty).
func (a *captureAddon) RequestBodyEnd(f *proxy.Flow, err error) {
	a.endBody(f, err, true)
}

// ResponseBodyStart opens the response BodyWriter.
func (a *captureAddon) ResponseBodyStart(f *proxy.Flow) error {
	st := a.m.flowState(f)
	if st == nil {
		return nil
	}
	writer, err := a.newBodyWriter(st)
	if err != nil {
		return err
	}
	st.mu.Lock()
	if st.started && !st.finalized {
		st.respWriter = writer
		writer = nil
	}
	st.mu.Unlock()
	if writer != nil {
		_ = writer.Abort()
	}
	return nil
}

// ResponseBodyChunk persists the response prefix.
func (a *captureAddon) ResponseBodyChunk(f *proxy.Flow, data []byte) error {
	return a.writeChunk(f, data, false)
}

// ResponseBodyEnd closes the response writer.
func (a *captureAddon) ResponseBodyEnd(f *proxy.Flow, err error) {
	a.endBody(f, err, false)
}

func (a *captureAddon) newBodyWriter(st *flowState) (model.BodyWriter, error) {
	// The BodyWriter retains this context and consults it in Write/Finish: it
	// cannot be canceled when returning from the hook. It must live until the
	// writer's finalize/Abort (baseCtx is canceled only when Shutdown ends).
	writer, err := a.m.store.NewBodyWriter(a.m.baseCtx, st.projectID, a.m.opts.Limits.MaxBodyBytes)
	if err != nil {
		st.mu.Lock()
		if st.persistErr == nil {
			st.persistErr = err
		}
		st.mu.Unlock()
		a.m.degrade(fmt.Errorf("body writer: %w", err))
		return nil, fmt.Errorf("packetloom/capture: body writer unavailable: %w", err)
	}
	return writer, nil
}

func (a *captureAddon) writeChunk(f *proxy.Flow, data []byte, request bool) error {
	st := a.m.flowState(f)
	if st == nil {
		return nil
	}
	st.mu.Lock()
	if st.finalized {
		st.mu.Unlock()
		return nil
	}
	writer := st.respWriter
	if request {
		writer = st.reqWriter
	}
	if writer == nil || st.persistErr != nil {
		err := st.persistErr
		st.mu.Unlock()
		if err != nil {
			return fmt.Errorf("packetloom/capture: body persistence failed: %w", err)
		}
		return nil
	}
	_, err := writer.Write(data)
	if err != nil {
		// Do not abort here: the writer keeps its pin until finalize, and the
		// final Abort (after FinalizeCapture) releases it. Aborting earlier
		// could discard a BodyRef still being attached.
		st.persistErr = err
		st.mu.Unlock()
		a.m.degrade(fmt.Errorf("body write: %w", err))
		return fmt.Errorf("packetloom/capture: body write failed: %w", err)
	}
	st.mu.Unlock()
	return nil
}

func (a *captureAddon) endBody(f *proxy.Flow, endErr error, request bool) {
	st := a.m.flowState(f)
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.finalized {
		st.mu.Unlock()
		return
	}
	writer := st.respWriter
	if request {
		writer = st.reqWriter
	}
	// The writer is kept (even after Finish) until finalize: its pin protects
	// the blob until FinalizeCapture finishes, and then it is aborted.
	if endErr != nil && st.bodyErr == nil {
		st.bodyErr = endErr
	}
	if writer != nil {
		ref, err := writer.Finish()
		if err != nil {
			if st.persistErr == nil {
				st.persistErr = err
			}
			a.m.degrade(fmt.Errorf("body finish: %w", err))
		} else {
			applyBodyMeta(&ref, bodyHeaders(f, request))
			if request {
				st.reqRef = &ref
				st.capture.Request.Body = &ref
			} else if st.capture.Response != nil {
				st.respRef = &ref
				st.capture.Response.Body = &ref
			}
		}
	}
	st.mu.Unlock()
	// The BodyRef stays in memory and is confirmed in Finalize (or in the next
	// deferred persist of a long capture): there is no commit per body.
}

// persistUpdate commits the current metadata of an open capture.
// updateMu prevents two concurrent updates from persisting an older version;
// a failure is recorded as failed persistence (never complete).
func (a *captureAddon) persistUpdate(st *flowState) {
	st.updateMu.Lock()
	defer st.updateMu.Unlock()

	st.mu.Lock()
	if st.finalized || !st.started || st.persistErr != nil {
		st.mu.Unlock()
		return
	}
	capture := st.capture
	snapshot, encErr := json.Marshal(capture)
	if encErr == nil && bytes.Equal(snapshot, st.persisted) {
		st.mu.Unlock()
		return
	}
	st.mu.Unlock()

	ctx, cancel := a.m.storeCtx()
	err := a.m.store.UpdateCapture(ctx, capture)
	cancel()
	if err != nil {
		// These updates only make the in-flight capture visible; the
		// authoritative confirmation is FinalizeCapture. A failure here (e.g.
		// momentarily slow writer) must not cut body forwarding or mark the
		// capture: it is logged and Finalize decides.
		a.m.warnLimited("update_failed", "in-flight capture update failed", "capture_id", capture.ID, "error", err)
		return
	}
	if encErr == nil {
		st.mu.Lock()
		st.persisted = snapshot
		st.mu.Unlock()
	}
}

// WebSocketStart frames the WS connection. For CONNECT tunnels (ws:// inside
// CONNECT) the capture is opened here, because the CONNECT flow is not captured.
func (a *captureAddon) WebSocketStart(f *proxy.Flow) {
	if f == nil || f.WebSocket == nil {
		return
	}
	st := a.m.flowState(f)
	if st == nil {
		st = a.beginTunnelWebSocket(f)
		if st == nil {
			return
		}
	}

	wss := f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Tls

	st.mu.Lock()
	if st.capture.Protocol != model.ProtocolWS && st.capture.Protocol != model.ProtocolWSS {
		if wss {
			st.capture.Protocol = model.ProtocolWSS
		} else {
			st.capture.Protocol = model.ProtocolWS
		}
	}
	applyHandshakeResponse(f, &st.capture)
	st.ws = &wsState{capBytes: a.m.opts.MaxWebSocketStoredBytesPerConnection}
	st.mu.Unlock()
	a.persistUpdate(st)
}

// beginTunnelWebSocket opens the capture of a WS observed inside a CONNECT
// tunnel. It returns nil if it cannot be admitted; in that case the connection
// is closed so traffic is not left uncaptured silently.
func (a *captureAddon) beginTunnelWebSocket(f *proxy.Flow) *flowState {
	connSt := a.m.connStateFor(f.ConnContext)
	if connSt == nil {
		a.m.log.Error("websocket without authenticated connection state")
		a.closeClient(f)
		return nil
	}
	if a.m.isDraining() {
		a.closeClient(f)
		return nil
	}
	if f.Request != nil {
		_ = sanitizeTunnelHeaders(f.Request.Header)
	}
	if f.WebSocket != nil && f.WebSocket.Handshake != nil {
		_ = sanitizeTunnelHeaders(f.WebSocket.Handshake.Header)
	}
	tunnel, _ := connSt.tunnel()
	authority := tunnel
	if authority == "" {
		target, err := requestTarget(f)
		if err != nil {
			a.closeClient(f)
			return nil
		}
		authority = target.authority
	}
	host, portStr, err := SplitAuthority(authority)
	if err != nil {
		a.closeClient(f)
		return nil
	}
	port, err := parsePort(portStr)
	if err != nil {
		a.closeClient(f)
		return nil
	}
	if err := a.m.scope.HostAllowed(connSt.principal.ProjectID, host, port); err != nil {
		a.closeClient(f)
		return nil
	}

	// The handshake Host (if available) cannot differ from the tunnel host.
	// The port is fixed by the CONNECT authority; the dial is already done on
	// that connection, so the header cannot redirect it.
	if hs := f.WebSocket.Handshake; hs != nil {
		// newUpgradeRequest copies the promoted Host into URL.Host; an explicit
		// Host header may also remain. Either must match the validated CONNECT
		// tunnel host.
		handshakeHosts := make([]string, 0, 2)
		if hs.URL != nil && hs.URL.Host != "" {
			handshakeHosts = append(handshakeHosts, hs.URL.Host)
		}
		if rawHost := hs.Header.Get("Host"); rawHost != "" {
			handshakeHosts = append(handshakeHosts, rawHost)
		}
		for _, rawHost := range handshakeHosts {
			handshakeHost, err := hostFromAuthority(rawHost)
			if err != nil || handshakeHost != host {
				a.m.log.Debug("websocket handshake host mismatch", "project_id", connSt.principal.ProjectID)
				a.closeClient(f)
				return nil
			}
		}
	}

	// This path is a CONNECT tunnel without TLS: the engine detected the
	// upgrade over plain HTTP, so the correct protocol is ws, not wss.
	protocol := model.ProtocolWS
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Tls {
		protocol = model.ProtocolWSS
	}
	capture := buildTunnelCapture(f, connSt, protocol, authority)
	// The CONNECT flow may precede the WS handshake: the WS capture is dated
	// when the upgrade is observed. The response is completed only with
	// observed data (WebSocketStart -> applyHandshakeResponse).
	capture.StartedAt = time.Now().UTC()

	ctx, cancel := context.WithTimeout(a.m.baseCtx, a.m.opts.StoreTimeout)
	defer cancel()
	if _, err := a.m.beginCapture(ctx, f, capture); err != nil {
		a.m.log.Error("websocket capture admission failed", "project_id", connSt.principal.ProjectID, "error", err)
		if !errors.Is(err, model.ErrQuotaExceeded) && !errors.Is(err, ErrAdmissionFull) && !errors.Is(err, ErrDraining) {
			a.m.degrade(fmt.Errorf("websocket begin capture: %w", err))
		}
		a.closeClient(f)
		return nil
	}
	return a.m.flowState(f)
}

// WebSocketMessageEvent persists each reassembled message incrementally.
// Messages are not accumulated in the Flow or in capture memory.
func (a *captureAddon) WebSocketMessageEvent(f *proxy.Flow, msg *proxy.WebSocketMessage) {
	if f == nil || msg == nil {
		return
	}
	st := a.m.flowState(f)
	if st == nil {
		return
	}

	direction, opcode := mapWebSocket(msg.Type, msg.FromClient)
	content := msg.Content

	st.mu.Lock()
	if !st.started || st.ws == nil {
		st.mu.Unlock()
		return
	}
	if st.persistErr != nil || st.ws.appendFailed {
		st.mu.Unlock()
		// Evidence is already unpersisted: forwarding does not continue blindly.
		a.closeClient(f)
		return
	}
	ws := st.ws
	remaining := ws.capBytes - ws.storedBytes
	if remaining < 0 {
		remaining = 0
	}
	maxStored := int64(len(content))
	if maxStored > remaining {
		maxStored = remaining
	}
	if limit := a.m.opts.Limits.MaxWSMessageBytes; limit > 0 && maxStored > limit {
		maxStored = limit
	}

	ref := model.BodyRef{ObservedBytes: int64(len(content))}
	if maxStored > 0 {
		// Same as HTTP: the writer retains the context; it must survive the hook.
		writer, err := a.m.store.NewBodyWriter(a.m.baseCtx, st.projectID, maxStored)
		if err != nil {
			st.persistErr = err
			ws.appendFailed = true
			st.mu.Unlock()
			a.m.degrade(fmt.Errorf("websocket body writer: %w", err))
			a.closeClient(f)
			return
		}
		// Per-writer pin: release only after Finish -> AppendWebSocket has
		// finished (success or error), never before attaching.
		defer writer.Abort()
		if _, err := writer.Write(content[:maxStored]); err != nil {
			st.persistErr = err
			ws.appendFailed = true
			st.mu.Unlock()
			a.m.degrade(fmt.Errorf("websocket body write: %w", err))
			a.closeClient(f)
			return
		}
		finished, err := writer.Finish()
		if err != nil {
			st.persistErr = err
			ws.appendFailed = true
			st.mu.Unlock()
			a.m.degrade(fmt.Errorf("websocket body finish: %w", err))
			a.closeClient(f)
			return
		}
		ref = finished
	}
	// BodyWriter only saw the written prefix; the observed message size is the
	// full reassembled content.
	ref.ObservedBytes = int64(len(content))
	if ref.ObservedBytes > ref.StoredBytes {
		ref.Truncated = true
		ref.Reason = wsConnectionBudgetReason
	}

	messageState := model.WSMessageComplete
	if ref.Truncated {
		messageState = model.WSMessageTruncated
	}

	ctx, cancel := a.m.storeCtx()
	_, err := a.m.store.AppendWebSocket(ctx, model.WebSocketMessage{
		CaptureID: st.capture.ID,
		ProjectID: st.projectID,
		Direction: direction,
		Opcode:    opcode,
		Time:      msg.Timestamp,
		Body:      ref,
		State:     messageState,
	})
	cancel()
	if err != nil {
		st.persistErr = err
		ws.appendFailed = true
		st.mu.Unlock()
		a.m.degrade(fmt.Errorf("append websocket message: %w", err))
		a.closeClient(f)
		return
	}
	ws.storedBytes += ref.StoredBytes
	st.mu.Unlock()
}

// WebSocketEnd persists nothing extra: the close (CloseCode/Err) is evaluated
// in FlowEnd so a cut connection is not reported complete.
func (a *captureAddon) WebSocketEnd(*proxy.Flow) {}

// SSEMessageEvent does not accumulate events: the SSE body is kept via
// streaming and the engine has retention disabled.
func (a *captureAddon) SSEMessageEvent(*proxy.Flow, *proxy.SSEEvent) {}

// RequestError only lets the engine hold the error; classify and FlowEnd
// decide the state.
func (a *captureAddon) RequestError(f *proxy.Flow, err error) {
	if f == nil || err == nil {
		return
	}
	st := a.m.flowState(f)
	if st == nil {
		// A plain ws:// handshake inside CONNECT fails before WebSocketStart.
		// If the engine exposed the handshake (Handshake != nil), an explicit
		// capture is opened so observed status/headers are not lost; FlowEnd
		// closes it with the real error.
		if f.Request != nil && f.Request.Method == http.MethodConnect && f.WebSocket != nil && f.WebSocket.Handshake != nil {
			a.beginTunnelWebSocket(f)
		}
		return
	}
	a.m.log.Debug("request error", "project_id", st.projectID, "kind", errorKind(err))
}

// HTTPConnectError closes the observation of a failed CONNECT (no capture).
func (a *captureAddon) HTTPConnectError(f *proxy.Flow, err error) {
	if f == nil || err == nil {
		return
	}
	a.m.log.Debug("connect error", "kind", errorKind(err))
}

// FlowEnd finalizes the flow's capture exactly once.
func (a *captureAddon) FlowEnd(f *proxy.Flow) {
	if f == nil {
		return
	}
	st := a.m.flowState(f)
	if st == nil {
		return
	}
	a.m.finalize(st, f, "")
}

func (a *captureAddon) closeClient(f *proxy.Flow) {
	if f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	if conn := f.ConnContext.ClientConn.Conn; conn != nil {
		_ = conn.Close()
	}
}

// ---- construction helpers ----

type requestTargetInfo struct {
	scheme    string
	host      string
	port      int
	authority string
}

// requestTarget validates the target shape and URL/Host coherence.
func requestTarget(f *proxy.Flow) (requestTargetInfo, error) {
	var out requestTargetInfo
	u := f.Request.URL
	if u == nil {
		return out, fmt.Errorf("%w: request without URL", ErrScopeDenied)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	}
	if scheme == "" {
		scheme = "http"
		if f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Tls {
			scheme = "https"
		}
	}
	if scheme != "http" && scheme != "https" {
		return out, fmt.Errorf("%w: %q", ErrUnsupportedScheme, u.Scheme)
	}

	rawHost := ""
	if raw := f.Request.Raw(); raw != nil {
		rawHost = raw.Host
	}
	if rawHost == "" {
		rawHost = f.Request.Header.Get("Host")
	}
	host := u.Hostname()
	portRaw := u.Port()
	if host == "" {
		if rawHost == "" {
			return out, fmt.Errorf("%w: request without target host", ErrScopeDenied)
		}
		h, p, err := net.SplitHostPort(rawHost)
		if err != nil {
			h, p = rawHost, ""
		}
		host, portRaw = h, p
	}
	authority, err := CanonicalAuthority(scheme, host, portRaw)
	if err != nil {
		return out, err
	}
	// Host header must match the effective URL (A07).
	if rawHost != "" && host != "" {
		hostAuthority, err := authorityFromHostHeader(scheme, rawHost)
		if err == nil && !sameAuthority(hostAuthority, authority) {
			return out, fmt.Errorf("%w: Host header %q vs URL %q", ErrHostMismatch, rawHost, authority)
		}
	}
	host, portStr, err := SplitAuthority(authority)
	if err != nil {
		return out, err
	}
	port, err := parsePort(portStr)
	if err != nil {
		return out, err
	}
	out = requestTargetInfo{scheme: scheme, host: host, port: port, authority: authority}
	return out, nil
}

func connectAuthority(f *proxy.Flow) (string, error) {
	raw := ""
	if f.Request.URL != nil {
		raw = f.Request.URL.Host
	}
	if raw == "" && f.Request.Raw() != nil {
		raw = f.Request.Raw().Host
	}
	if raw == "" {
		return "", fmt.Errorf("%w: CONNECT without authority", ErrScopeDenied)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host, port = raw, ""
	}
	return CanonicalAuthority("https", host, port)
}

// hostFromAuthority returns the canonical host of "host[:port]" without
// requiring a port. It is used to compare the handshake Host with the CONNECT
// authority, whose port was already validated and cannot change via a header.
func hostFromAuthority(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: empty host", ErrScopeDenied)
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	canon, _, err := canonicalHost(host)
	return canon, err
}

func authorityFromHostHeader(scheme, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: empty Host header", ErrScopeDenied)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host, port = raw, ""
	}
	return CanonicalAuthority(scheme, host, port)
}

func protocolFor(f *proxy.Flow, scheme string) model.Protocol {
	if isWebSocketUpgrade(f.Request.Header) {
		if scheme == "https" || (f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Tls) {
			return model.ProtocolWSS
		}
		return model.ProtocolWS
	}
	if scheme == "https" {
		return model.ProtocolHTTPS
	}
	return model.ProtocolHTTP
}

// isWebSocketUpgrade mirrors the condition the engine uses to divert the
// upgrade to the WS handler; so capture does not label a request as WS when
// the engine treats it as normal HTTP.
func isWebSocketUpgrade(h http.Header) bool {
	return strings.EqualFold(strings.TrimSpace(h.Get("Connection")), "upgrade") &&
		strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket")
}

// serverAddon verifies at compile time that the addon satisfies the optional
// extensions the engine detects by type assertion.
var (
	_ proxy.BodyStreamAddon       = (*captureAddon)(nil)
	_ proxy.FlowLifecycleAddon    = (*captureAddon)(nil)
	_ proxy.WebSocketMessageAddon = (*captureAddon)(nil)
	_ proxy.SSEEventAddon         = (*captureAddon)(nil)
)

func buildCapture(f *proxy.Flow, st *connState, protocol model.Protocol, authority string) model.Capture {
	req := f.Request
	headers := orderedHeaders(req.Header, hostHeader(req))
	capture := model.Capture{
		ProjectID:   st.principal.ProjectID,
		AgentID:     st.principal.AgentID,
		StartedAt:   flowStart(f),
		State:       model.CaptureStateCapturing,
		Protocol:    protocol,
		Destination: authority,
		Request: model.Request{
			Message: model.Message{Protocol: req.Proto, HeadersComplete: req.Header != nil, Headers: headers},
			Method:  req.Method,
			URL:     urlString(req),
		},
		Source: model.Producer{Name: model.SourcePacketloomCapture, Version: captureVersion},
	}
	if st.principal.Identity != "" {
		capture.Identity = &model.Identity{Value: st.principal.Identity, Source: model.IdentitySourceCredential}
	}
	capture.Session = st.principal.Session
	return capture
}

func buildTunnelCapture(f *proxy.Flow, st *connState, protocol model.Protocol, authority string) model.Capture {
	req := f.Request
	if f.WebSocket != nil && f.WebSocket.Handshake != nil {
		req = f.WebSocket.Handshake
	}
	capture := model.Capture{
		ProjectID:   st.principal.ProjectID,
		AgentID:     st.principal.AgentID,
		StartedAt:   flowStart(f),
		State:       model.CaptureStateCapturing,
		Protocol:    protocol,
		Destination: authority,
		Request: model.Request{
			Message: model.Message{Protocol: req.Proto, HeadersComplete: req.Header != nil, Headers: orderedHeaders(req.Header, hostHeader(req))},
			Method:  req.Method,
			URL:     urlString(req),
		},
		Source: model.Producer{Name: model.SourcePacketloomCapture, Version: captureVersion},
	}
	if st.principal.Identity != "" {
		capture.Identity = &model.Identity{Value: st.principal.Identity, Source: model.IdentitySourceCredential}
	}
	capture.Session = st.principal.Session
	return capture
}

// applyHandshakeResponse completes the WS handshake response with data
// observed by the engine.
//
// Priority: WebSocket.HandshakeResponse (status, multi-valued headers and
// original Proto returned by the dialer) and then Flow.Response. If there is no
// response object but an observed status exists, only the status is recorded
// with Headers nil (not observed); empty headers are never fabricated as if
// they were a complete response.
func applyHandshakeResponse(f *proxy.Flow, capture *model.Capture) {
	if f == nil || capture == nil {
		return
	}
	// The handshake-specific response is the most faithful source for WS.
	if f.WebSocket != nil && f.WebSocket.HandshakeResponse != nil {
		resp := f.WebSocket.HandshakeResponse
		var body *model.BodyRef
		if capture.Response != nil {
			body = capture.Response.Body
		}
		capture.Response = &model.Response{
			Message: model.Message{
				Protocol:        resp.Proto,
				HeadersComplete: resp.Header != nil,
				Headers:         orderedHeaders(resp.Header, ""),
				Body:            body,
			},
			Status: resp.StatusCode,
		}
		return
	}
	// Do not overwrite an already observed response (and its BodyRef) in HTTP
	// flows.
	if capture.Response != nil {
		return
	}
	// In a CONNECT tunnel flow, Flow.Response is the CONNECT 200, not the WS
	// handshake response: it must not be used as the upgrade response.
	connectTunnel := f.Request != nil && f.Request.Method == http.MethodConnect
	if !connectTunnel && f.Response != nil && f.Response.StatusCode != 0 {
		capture.Response = &model.Response{
			Message: model.Message{
				Protocol:        f.Response.Proto,
				HeadersComplete: f.Response.Header != nil,
				Headers:         orderedHeaders(f.Response.Header, ""),
			},
			Status: f.Response.StatusCode,
		}
		return
	}
	status := 0
	if f.WebSocket != nil {
		status = f.WebSocket.HandshakeStatus
	}
	if status != 0 {
		// Observed status without headers: Headers nil declares "not observed".
		capture.Response = &model.Response{Status: status}
	}
}

func flowStart(f *proxy.Flow) time.Time {
	if f.StartTime.IsZero() {
		return time.Now().UTC()
	}
	return f.StartTime.UTC()
}

func urlString(req *proxy.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return req.URL.String()
}

func hostHeader(req *proxy.Request) string {
	if req == nil {
		return ""
	}
	if req.URL != nil && req.URL.Host != "" {
		return req.URL.Host
	}
	if raw := req.Raw(); raw != nil && raw.Host != "" {
		return raw.Host
	}
	if req.Header != nil {
		return req.Header.Get("Host")
	}
	return ""
}

// orderedHeaders converts http.Header into the contract's ordered multi-valued
// list. Go loses the original order across names; it sorts by ascending name
// and preserves value order. Host is added if Go separated it.
func orderedHeaders(h http.Header, hostValue string) []model.Header {
	if h == nil && hostValue == "" {
		// nil declares "not observed"; an empty slice would declare "observed
		// without headers", which is a different claim.
		return nil
	}
	out := make([]model.Header, 0, len(h)+1)
	if hostValue != "" && h.Get("Host") == "" {
		out = append(out, model.Header{Name: "Host", Value: hostValue})
	}
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range h[name] {
			out = append(out, model.Header{Name: name, Value: value})
		}
	}
	return out
}

func stripProxyHeaders(h http.Header) {
	h.Del("Proxy-Authorization")
	h.Del("Proxy-Connection")
}

func sanitizeTunnelHeaders(h http.Header) rawInternalHeaders {
	stripProxyHeaders(h)
	return extractInternalHeaders(h)
}

// Internal headers that replay/probe uses to attribute the capture to the
// requesting agent and link it to the action journal. They never reach the
// upstream or the corpus of non-internal clients.
const (
	HeaderReplayOf           = "X-Packetloom-Replay-Of"
	HeaderReplayAgent        = "X-Packetloom-Agent"
	HeaderReplaySession      = "X-Packetloom-Session"
	HeaderActionID           = "X-Packetloom-Action-Id"
	HeaderActionKind         = "X-Packetloom-Action-Kind"
	HeaderActionVariantIndex = "X-Packetloom-Action-Variant-Index"
)

type internalMeta struct {
	replayOf, agent, session string
	actionOperationID        string
	actionKind               string
	actionVariantIndex       int
}

type rawInternalHeaders struct {
	replayOf, agent, session      string
	actionID, actionKind, variant string
}

// extractInternalHeaders reads the internal headers and removes EVERY
// X-Packetloom-* header (known or not) from the request before capturing or
// forwarding it.
func extractInternalHeaders(h http.Header) rawInternalHeaders {
	if h == nil {
		return rawInternalHeaders{}
	}
	agent := strings.TrimSpace(h.Get(HeaderReplayAgent))
	if agent == "" {
		agent = strings.TrimSpace(h.Get("X-Packetloom-Replay-Agent"))
	}
	session := strings.TrimSpace(h.Get(HeaderReplaySession))
	if session == "" {
		session = strings.TrimSpace(h.Get("X-Packetloom-Replay-Session"))
	}
	raw := rawInternalHeaders{
		replayOf:   strings.TrimSpace(h.Get(HeaderReplayOf)),
		agent:      agent,
		session:    session,
		actionID:   strings.TrimSpace(h.Get(HeaderActionID)),
		actionKind: strings.TrimSpace(h.Get(HeaderActionKind)),
		variant:    strings.TrimSpace(h.Get(HeaderActionVariantIndex)),
	}
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "x-packetloom-") {
			delete(h, name)
		}
	}
	return raw
}

func validInternalOperationID(v string) bool {
	if len(v) == 0 || len(v) > 64 {
		return false
	}
	for i := range len(v) {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func parseActionVariantIndex(v string) (int, bool) {
	if v == "" || len(v) > 2 {
		return 0, false
	}
	for i := range len(v) {
		if v[i] < '0' || v[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 59 {
		return 0, false
	}
	return n, true
}

// parseInternalMeta validates the internal headers' charset. Any invalid value
// is ignored entirely for the action fields.
func parseInternalMeta(raw rawInternalHeaders) internalMeta {
	m := internalMeta{
		replayOf: raw.replayOf,
		agent:    raw.agent,
		session:  raw.session,
	}
	if validInternalOperationID(raw.actionID) &&
		(raw.actionKind == model.ActionKindReplay || raw.actionKind == model.ActionKindProbe) {
		if idx, ok := parseActionVariantIndex(raw.variant); ok {
			m.actionOperationID = raw.actionID
			m.actionKind = raw.actionKind
			m.actionVariantIndex = idx
		}
	}
	return m
}

func (m internalMeta) apply(c *model.Capture) {
	if m.agent != "" && len(m.agent) <= 128 {
		c.AgentID = m.agent
	}
	c.Session = config.NormalizeSession(m.session)
	if strings.HasPrefix(m.replayOf, "cap_") && len(m.replayOf) <= 128 {
		c.ReplayOf = m.replayOf
	}
	if m.actionOperationID != "" {
		c.ActionOperationID = m.actionOperationID
		c.ActionKind = m.actionKind
		c.ActionVariantIndex = m.actionVariantIndex
	}
}

func requestContext(f *proxy.Flow) context.Context {
	if f != nil && f.Request != nil {
		if raw := f.Request.Raw(); raw != nil {
			return raw.Context()
		}
	}
	return context.Background()
}

func bodyHeaders(f *proxy.Flow, request bool) http.Header {
	if f == nil {
		return nil
	}
	if request {
		if f.Request != nil {
			return f.Request.Header
		}
		return nil
	}
	if f.Response != nil {
		return f.Response.Header
	}
	return nil
}

func applyBodyMeta(ref *model.BodyRef, h http.Header) {
	if ref == nil || h == nil {
		return
	}
	ref.ContentType = h.Get("Content-Type")
	ref.ContentEncoding = h.Get("Content-Encoding")
}

func mapWebSocket(msgType int, fromClient bool) (model.Direction, model.Opcode) {
	direction := model.DirectionServerToClient
	if fromClient {
		direction = model.DirectionClientToServer
	}
	// Control opcodes are 0x8..0xA; text/binary are 1/2.
	opcode := model.OpcodeBinary
	switch msgType {
	case 1:
		opcode = model.OpcodeText
	case 2:
		opcode = model.OpcodeBinary
	case 8:
		opcode = model.OpcodeClose
	case 9:
		opcode = model.OpcodePing
	case 10:
		opcode = model.OpcodePong
	}
	return direction, opcode
}

func rejectFlow(f *proxy.Flow, status int, message string) {
	if f == nil {
		return
	}
	f.Response = &proxy.Response{
		StatusCode: status,
		Proto:      "HTTP/1.1",
		Header: http.Header{
			"Content-Type": {"text/plain; charset=utf-8"},
			"Connection":   {"close"},
		},
		Body: []byte(message + "\n"),
	}
}
