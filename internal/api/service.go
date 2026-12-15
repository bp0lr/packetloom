package api

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
	pctx "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
)

// service contains the read operations shared by REST and MCP.
//
// Both transports call exactly these methods, which apply the same credential
// projectID, the same permissions, the same redaction, and the same limits.
// There are no alternative paths or direct SQL access.
type service struct {
	reader   model.Reader
	contexts model.ContextBuilder
	ca       model.CAProvider
}

// errServiceUnavailable indicates that an optional dependency (CA) is not
// configured. It maps to 503 without exposing details.
var errServiceUnavailable = errors.New("api: service unavailable")

// listCaptures returns a redacted page from the credential's project.
func (s *service) listCaptures(ctx context.Context, principal cfgpkg.Principal, filter model.CaptureFilter) (model.CapturePage, error) {
	if err := requireRead(principal); err != nil {
		return model.CapturePage{}, err
	}
	if err := requireFilterAccess(principal, filter.CaptureQuery); err != nil {
		return model.CapturePage{}, err
	}
	page, err := s.reader.ListCaptures(ctx, principal.ProjectID, filter)
	if err != nil {
		return model.CapturePage{}, err
	}
	return redactCapturePage(normalizeCapturePage(page)), nil
}

// getCapture returns metadata for a capture in the project.
//
// includeRaw=false (API default) redacts URL and headers reusing
// internal/context. includeRaw=true returns the original metadata and requires
// raw permission; bodies remain BodyRef and are only served through the /body
// endpoints.
func (s *service) getCapture(ctx context.Context, principal cfgpkg.Principal, captureID string, includeRaw bool) (model.Capture, error) {
	if err := requireRead(principal); err != nil {
		return model.Capture{}, err
	}
	if includeRaw && !principal.Permits(cfgpkg.PermissionRaw) {
		return model.Capture{}, model.ErrPermissionDenied
	}
	capture, err := s.reader.GetCapture(ctx, principal.ProjectID, captureID)
	if err != nil {
		return model.Capture{}, err
	}
	capture = normalizeCapture(capture)
	if includeRaw {
		return capture, nil
	}
	return redactCapture(capture), nil
}

// openBody returns the retained raw evidence. It requires raw permission; the
// caller closes the reader. Bytes are never redacted: they are evidence.
func (s *service) openBody(ctx context.Context, principal cfgpkg.Principal, captureID string, side model.BodySide) (io.ReadCloser, model.BodyRef, error) {
	if err := requireRead(principal); err != nil {
		return nil, model.BodyRef{}, err
	}
	if !principal.Permits(cfgpkg.PermissionRaw) {
		return nil, model.BodyRef{}, model.ErrPermissionDenied
	}
	return s.reader.OpenBody(ctx, principal.ProjectID, captureID, side)
}

// listWebSocket returns paginated WS/WSS messages from the project. Only
// metadata and BodyRef are exposed: WS content is served through the raw route
// .../websocket/{sequence}/body or through MCP with include_payload.
func (s *service) listWebSocket(ctx context.Context, principal cfgpkg.Principal, captureID string, filter model.WebSocketFilter) (model.WebSocketPage, error) {
	if err := requireRead(principal); err != nil {
		return model.WebSocketPage{}, err
	}
	page, err := s.reader.ListWebSocket(ctx, principal.ProjectID, captureID, filter)
	if err != nil {
		return model.WebSocketPage{}, err
	}
	return normalizeWebSocketPage(page), nil
}

// openWebSocketBody returns the retained raw payload of a WS/WSS message.
// It requires raw permission; the caller closes the reader.
func (s *service) openWebSocketBody(ctx context.Context, principal cfgpkg.Principal, captureID string, sequence int64) (io.ReadCloser, model.BodyRef, error) {
	if err := requireRead(principal); err != nil {
		return nil, model.BodyRef{}, err
	}
	if !principal.Permits(cfgpkg.PermissionRaw) {
		return nil, model.BodyRef{}, model.ErrPermissionDenied
	}
	return s.reader.OpenWebSocketBody(ctx, principal.ProjectID, captureID, sequence)
}

// buildContext builds and validates a redacted Context Pack for the project.
func (s *service) buildContext(ctx context.Context, principal cfgpkg.Principal, request model.ContextRequest) (model.ContextPack, error) {
	if err := requireRead(principal); err != nil {
		return model.ContextPack{}, err
	}
	if len(request.Correlations) > 0 && !principal.Permits(cfgpkg.PermissionRaw) {
		return model.ContextPack{}, model.ErrPermissionDenied
	}
	if err := requireFilterAccess(principal, request.Filter); err != nil {
		return model.ContextPack{}, err
	}
	if s.contexts == nil {
		return model.ContextPack{}, errFeatureDisabled
	}
	pack, err := s.contexts.BuildContext(ctx, principal.ProjectID, request)
	if err != nil {
		return model.ContextPack{}, err
	}
	pack = normalizeContextPack(pack)
	if err := validateContextPack(pack, principal.ProjectID); err != nil {
		return model.ContextPack{}, err
	}
	return pack, nil
}

// caPEM returns Packetloom's public CA certificate.
func (s *service) caPEM(ctx context.Context) ([]byte, error) {
	if s.ca == nil {
		return nil, errServiceUnavailable
	}
	pemBytes, err := s.ca.CAPEM(ctx)
	if err != nil {
		return nil, err
	}
	return pemBytes, nil
}

// requireRead requires a credential with a project and read permission. An
// empty project is never treated as "all projects".
func requireRead(principal cfgpkg.Principal) error {
	if principal.ProjectID == "" {
		return model.ErrUnauthenticated
	}
	if !principal.Permits(cfgpkg.PermissionRead) {
		return model.ErrPermissionDenied
	}
	return nil
}

var mediaTypePrefixPattern = regexp.MustCompile(`^[A-Za-z0-9!#$&^_.+-]+/(?:[A-Za-z0-9!#$&^_.+-]*)?$`)

// requireFilterAccess prevents filters from acting as an oracle for values
// hidden by the redaction policy. When redaction is disabled the default view is
// already raw metadata, so filters add no oracle. With raw permission there is
// nothing to protect.
func requireFilterAccess(principal cfgpkg.Principal, query model.CaptureQuery) error {
	if principal.Permits(cfgpkg.PermissionRaw) || pctx.RedactionDisabled() {
		return nil
	}
	if query.URLContains != "" {
		return invalidParam("url_contains", "requires the raw permission when redaction is enabled; use path_prefix")
	}
	if strings.Contains(query.Header, ":") {
		return invalidParam("header", "value matching requires the raw permission when redaction is enabled; filter by name only")
	}
	if ct := strings.TrimSpace(query.ContentType); ct != "" && !mediaTypePrefixPattern.MatchString(ct) {
		return invalidParam("content_type", "must be a plain media-type prefix when redaction is enabled; matching arbitrary values requires the raw permission")
	}
	return nil
}
