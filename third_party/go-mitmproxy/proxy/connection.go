package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"sync/atomic"

	uuid "github.com/google/uuid"
)

// client connection
type ClientConn struct {
	Id                 uuid.UUID
	Conn               net.Conn
	Tls                bool
	NegotiatedProtocol string
	UpstreamCert       bool // Connect to upstream server to look up certificate details. Default: True
	clientHello        *tls.ClientHelloInfo
}

func newClientConn(c net.Conn) *ClientConn {
	return &ClientConn{
		Id:           uuid.New(),
		Conn:         c,
		Tls:          false,
		UpstreamCert: true,
	}
}

func (c *ClientConn) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{})
	m["id"] = c.Id
	m["tls"] = c.Tls
	m["address"] = c.Conn.RemoteAddr().String()
	return json.Marshal(m)
}

// server connection
type ServerConn struct {
	Id      uuid.UUID
	Address string
	// scheme is the absolute-form scheme that established this connection; it
	// is empty for connections created by CONNECT/TLS paths.
	scheme string
	Conn   net.Conn

	// NegotiatedProtocol is the ALPN protocol negotiated with the upstream
	// server ("" for plain TCP or when unknown).
	NegotiatedProtocol string

	client   *http.Client
	tlsConn  *tls.Conn
	tlsState *tls.ConnectionState
}

func newServerConn() *ServerConn {
	return &ServerConn{
		Id: uuid.New(),
	}
}

func (c *ServerConn) MarshalJSON() ([]byte, error) {
	m := make(map[string]interface{})
	m["id"] = c.Id
	m["address"] = c.Address
	peername := ""
	if c.Conn != nil {
		peername = c.Conn.RemoteAddr().String()
	}
	m["peername"] = peername
	return json.Marshal(m)
}

func (c *ServerConn) TlsState() *tls.ConnectionState {
	return c.tlsState
}

// connection context ctx key
var connContextKey = new(struct{})

// connection context
type ConnContext struct {
	ClientConn *ClientConn   `json:"clientConn"`
	ServerConn *ServerConn   `json:"serverConn"`
	Intercept  bool          `json:"intercept"` // Indicates whether to parse HTTPS
	FlowCount  atomic.Uint32 `json:"-"`         // Number of HTTP requests made on the same connection

	// UserData is caller-owned metadata attached to this connection (for
	// example the authenticated principal). The engine never reads or writes
	// it. Set it from an auth callback or hook before the requests it applies
	// to are served; the engine does not synchronize concurrent access.
	UserData any

	proxy              *Proxy
	closeAfterResponse bool                        // after http response, http server will close the connection
	dialFn             func(context.Context) error // when begin request, if there no ServerConn, use this func to dial
}

func newConnContext(c net.Conn, proxy *Proxy) *ConnContext {
	clientConn := newClientConn(c)
	return &ConnContext{
		ClientConn: clientConn,
		proxy:      proxy,
	}
}

func (connCtx *ConnContext) Id() uuid.UUID {
	return connCtx.ClientConn.Id
}

// ConnContextFromRequest returns the ConnContext associated with a client
// request, or nil when the request did not come through this proxy. It works in
// auth callbacks and Addon hooks.
func ConnContextFromRequest(req *http.Request) *ConnContext {
	if req == nil {
		return nil
	}
	return ConnContextFromContext(req.Context())
}

// ConnContextFromContext returns the ConnContext carried by ctx, or nil. The
// context passed to SetUpstreamDial carries it, which lets the dialer authorize
// the destination for the originating connection.
func ConnContextFromContext(ctx context.Context) *ConnContext {
	if ctx == nil {
		return nil
	}
	connCtx, _ := ctx.Value(connContextKey).(*ConnContext)
	return connCtx
}
