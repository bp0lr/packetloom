package capture

import "errors"

// Capture-specific sentinel errors. Errors crossing modules use model.Err*
// (see internal/model/errors.go); these describe internal engine failures and
// are wrapped with fmt.Errorf("%w: detail", ...).
var (
	// ErrNotStarted indicates the Manager was used before Start.
	ErrNotStarted = errors.New("packetloom/capture: not started")
	// ErrDraining indicates the instance is closing admissions.
	ErrDraining = errors.New("packetloom/capture: shutting down")
	// ErrAdmissionFull indicates the capture admission queue is saturated; the
	// capture is rejected before forwarding (backpressure).
	ErrAdmissionFull = errors.New("packetloom/capture: capture admission full")
	// ErrScopeDenied indicates a destination outside the project scope.
	ErrScopeDenied = errors.New("packetloom/capture: destination outside project scope")
	// ErrHostMismatch indicates the inner Host/authority does not match the
	// CONNECT tunnel authority or the observed absolute URL.
	ErrHostMismatch = errors.New("packetloom/capture: host/authority mismatch")
	// ErrUntrustedDestination indicates a destination could not be authorized:
	// DNS resolution failed or was empty, or no address (literal or resolved)
	// falls within the CIDRs explicitly declared by the project.
	ErrUntrustedDestination = errors.New("packetloom/capture: untrusted destination address")
	// ErrPrivateDestination indicates a loopback/link-local/private destination
	// in a project without lists and without allow_private. It always travels
	// together with ErrUntrustedDestination.
	ErrPrivateDestination = errors.New("packetloom/capture: private destination not allowed (set allow_private)")
	// ErrNoPrincipal indicates a request arrived without a Principal associated
	// with the connection; it is rejected before any dial.
	ErrNoPrincipal = errors.New("packetloom/capture: no authenticated principal")
	// ErrCAInconsistent indicates persisted CA material is incomplete or
	// corrupt. Identity is never regenerated silently.
	ErrCAInconsistent = errors.New("packetloom/capture: persisted CA is inconsistent")
	// ErrUpstreamCAInvalid indicates the custom upstream CA file could not be
	// read or contains invalid PEM, or system roots could not be loaded to
	// combine with it.
	ErrUpstreamCAInvalid = errors.New("packetloom/capture: invalid upstream CA file")
	// ErrWebSocketMessageTooLarge indicates a WS message exceeds the
	// operational maximum; it is persisted truncated and the connection is
	// closed explicitly, never discarded silently.
	ErrWebSocketMessageTooLarge = errors.New("packetloom/capture: websocket message exceeds limit")
	// ErrUnsupportedScheme indicates an uncapturable scheme (only http, https,
	// ws and wss).
	ErrUnsupportedScheme = errors.New("packetloom/capture: unsupported URL scheme")
)
