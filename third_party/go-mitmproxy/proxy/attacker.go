package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
)

type attackerListener struct {
	connChan chan net.Conn
}

func (l *attackerListener) accept(conn net.Conn) {
	l.connChan <- conn
}

func (l *attackerListener) Accept() (net.Conn, error) {
	c := <-l.connChan
	return c, nil
}
func (l *attackerListener) Close() error   { return nil }
func (l *attackerListener) Addr() net.Addr { return nil }

type attackerConn struct {
	net.Conn
	connCtx *ConnContext
}

type attacker struct {
	proxy    *Proxy
	ca       cert.CA
	server   *http.Server
	h2Server *http2.Server
	client   *http.Client
	listener *attackerListener
}

func newAttacker(proxy *Proxy) (*attacker, error) {
	ca, err := newCa(proxy.Opts)
	if err != nil {
		return nil, err
	}

	a := &attacker{
		proxy: proxy,
		ca:    ca,
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:              proxy.upstreamProxyForTransport(),
				ForceAttemptHTTP2:  true,
				DisableCompression: true, // To get the original response from the server, set Transport.DisableCompression to true.
				TLSClientConfig:    proxy.upstreamTLSConfig(),
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return proxy.dialUpstream(ctx, network, addr)
				},
				// Per-destination TLS: host ServerName and private IP rule (LAN).
				DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					raw, err := proxy.dialUpstream(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					cfg := proxy.upstreamTLSConfigFor(addr, raw.RemoteAddr())
					cfg.NextProtos = []string{"h2", "http/1.1"}
					conn := tls.Client(raw, cfg)
					if err := conn.HandshakeContext(ctx); err != nil {
						_ = raw.Close()
						return nil, err
					}
					return conn, nil
				},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// 禁止自动重定向
				return http.ErrUseLastResponse
			},
		},
		listener: &attackerListener{
			connChan: make(chan net.Conn),
		},
	}

	a.server = &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 30 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connContextKey, c.(*attackerConn).connCtx)
		},
	}

	a.h2Server = &http2.Server{
		MaxConcurrentStreams: 100, // todo: wait for remote server setting
	}

	return a, nil
}

func newCa(opts *Options) (cert.CA, error) {
	newCaFunc := opts.NewCaFunc
	if newCaFunc != nil {
		return newCaFunc()
	}
	return cert.NewSelfSignCA(opts.CaRootPath)
}

func (a *attacker) start() error {
	return a.server.Serve(a.listener)
}

func (a *attacker) serveConn(clientTlsConn *tls.Conn, connCtx *ConnContext) {
	connCtx.ClientConn.NegotiatedProtocol = clientTlsConn.ConnectionState().NegotiatedProtocol

	if connCtx.ClientConn.NegotiatedProtocol == "h2" && connCtx.ServerConn != nil {
		connCtx.ServerConn.client = &http.Client{
			Transport: &http2.Transport{
				DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
					return connCtx.ServerConn.tlsConn, nil
				},
				DisableCompression: true,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// 禁止自动重定向
				return http.ErrUseLastResponse
			},
		}

		ctx := context.WithValue(context.Background(), connContextKey, connCtx)
		ctx, cancel := context.WithCancel(ctx)
		go func() {
			<-connCtx.ClientConn.Conn.(*wrapClientConn).closeChan
			cancel()
		}()
		go func() {
			a.h2Server.ServeConn(clientTlsConn, &http2.ServeConnOpts{
				Context:    ctx,
				Handler:    a,
				BaseConfig: a.server,
			})
		}()
		return
	}

	a.listener.accept(&attackerConn{
		Conn:    clientTlsConn,
		connCtx: connCtx,
	})
}

func (a *attacker) ServeHTTP(res http.ResponseWriter, req *http.Request) {
	if req.URL.Scheme == "" {
		req.URL.Scheme = "https"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}

	if strings.EqualFold(req.Header.Get("Connection"), "Upgrade") && strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		f := newFlow()
		f.Request = newRequest(req)
		f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)
		f.ConnContext.FlowCount.Add(1)
		defer f.finish()
		defer a.proxy.flowEnd(f)

		for _, addon := range a.proxy.Addons {
			addon.Requestheaders(f)
			if f.Response != nil {
				if f.Response.Header != nil {
					for key, vals := range f.Response.Header {
						for _, v := range vals {
							res.Header().Add(key, v)
						}
					}
				}
				res.WriteHeader(f.Response.StatusCode)
				if len(f.Response.Body) > 0 {
					_, _ = res.Write(f.Response.Body)
				}
				return
			}
		}

		// The same flow spans the handshake and the WebSocket connection:
		// Requestheaders -> WebSocketStart -> messages -> WebSocketEnd -> FlowEnd.
		if err := a.proxy.webSocketHandler.handleWSS(res, req, f); err != nil {
			f.setErr(err)
			if f.WebSocket == nil || !f.WebSocket.hadStarted() {
				// Failed before the upgrade: no WebSocketStart happened.
				for _, addon := range a.proxy.Addons {
					addon.RequestError(f, err)
				}
			}
			log.Errorf("handleWSS error: %v", safeLogError(err))
		}
		return
	}

	a.attack(res, req)
}

func (a *attacker) initHttpDialFn(req *http.Request) {
	connCtx := req.Context().Value(connContextKey).(*ConnContext)
	connCtx.dialFn = func(ctx context.Context) error {
		addr := helper.CanonicalAddr(req.URL)
		c, err := a.proxy.getUpstreamConn(ctx, req)
		if err != nil {
			return err
		}
		proxy := a.proxy
		cw := &wrapServerConn{
			Conn:    c,
			proxy:   proxy,
			connCtx: connCtx,
		}

		serverConn := newServerConn()
		serverConn.Conn = cw
		serverConn.Address = addr
		serverConn.scheme = req.URL.Scheme
		serverConn.client = &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return cw, nil
				},
				ForceAttemptHTTP2:  false, // disable http2
				DisableCompression: true,  // To get the original response from the server, set Transport.DisableCompression to true.
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// 禁止自动重定向
				return http.ErrUseLastResponse
			},
		}

		connCtx.ServerConn = serverConn
		for _, addon := range proxy.Addons {
			addon.ServerConnected(connCtx)
		}

		return nil
	}
}

// send clientHello to server, server handshake
func (a *attacker) serverTlsHandshake(ctx context.Context, connCtx *ConnContext) error {
	proxy := a.proxy
	clientHello := connCtx.ClientConn.clientHello
	serverConn := connCtx.ServerConn

	serverTlsConfig := proxy.upstreamTLSConfig()
	// Without SNI (literal IP destination), the destination host is used: Go
	// requires ServerName or InsecureSkipVerify, and IP verification uses its SANs.
	serverTlsConfig.ServerName = sniOrHost(clientHello.ServerName, serverConn.Address)
	if proxy.Opts.InsecurePrivateUpstream && privateTarget(serverConn) {
		serverTlsConfig.InsecureSkipVerify = true // #nosec G402 -- explicit upstream_insecure_private setting
	}
	serverTlsConfig.NextProtos = clientHello.SupportedProtos
	// CurvePreferences:   clientHello.SupportedCurves, // todo: 如果打开会出错
	serverTlsConfig.CipherSuites = clientHello.CipherSuites
	if len(clientHello.SupportedVersions) > 0 {
		minVersion, maxVersion := uint16(0xffff), uint16(0)
		for _, v := range clientHello.SupportedVersions {
			if v&0x0F0F == 0x0A0A && v&0xff == v>>8 { // skip GREASE
				continue
			}
			if v < minVersion {
				minVersion = v
			}
			if v > maxVersion {
				maxVersion = v
			}
		}
		if minVersion != 0xffff {
			serverTlsConfig.MinVersion = minVersion
			serverTlsConfig.MaxVersion = maxVersion
		}
	}
	serverTlsConn := tls.Client(serverConn.Conn, serverTlsConfig)
	serverConn.tlsConn = serverTlsConn
	if err := serverTlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	serverTlsState := serverTlsConn.ConnectionState()
	serverConn.tlsState = &serverTlsState
	serverConn.NegotiatedProtocol = serverTlsState.NegotiatedProtocol
	for _, addon := range proxy.Addons {
		addon.TlsEstablishedServer(connCtx)
	}

	serverConn.client = &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return serverTlsConn, nil
			},
			ForceAttemptHTTP2:  true,
			DisableCompression: true, // To get the original response from the server, set Transport.DisableCompression to true.
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// 禁止自动重定向
			return http.ErrUseLastResponse
		},
	}

	return nil
}

func (a *attacker) initHttpsDialFn(req *http.Request) {
	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	connCtx.dialFn = func(ctx context.Context) error {
		_, err := a.httpsDial(ctx, req)
		if err != nil {
			return err
		}
		if err := a.serverTlsHandshake(ctx, connCtx); err != nil {
			return err
		}
		return nil
	}
}

func (a *attacker) httpsDial(ctx context.Context, req *http.Request) (net.Conn, error) {
	proxy := a.proxy
	connCtx := req.Context().Value(connContextKey).(*ConnContext)

	plainConn, err := proxy.getUpstreamConn(ctx, req)
	if err != nil {
		return nil, err
	}

	serverConn := newServerConn()
	serverConn.Address = req.Host
	serverConn.Conn = &wrapServerConn{
		Conn:    plainConn,
		proxy:   proxy,
		connCtx: connCtx,
	}
	connCtx.ServerConn = serverConn
	for _, addon := range connCtx.proxy.Addons {
		addon.ServerConnected(connCtx)
	}

	return serverConn.Conn, nil
}

func (a *attacker) httpsTlsDial(ctx context.Context, cconn net.Conn, conn net.Conn) error {
	connCtx := cconn.(*wrapClientConn).connCtx
	log := log.WithFields(log.Fields{
		"in":   "Proxy.attacker.httpsTlsDial",
		"host": connCtx.ClientConn.Conn.RemoteAddr().String(),
	})

	var clientHello *tls.ClientHelloInfo
	clientHelloChan := make(chan *tls.ClientHelloInfo)
	serverTlsStateChan := make(chan *tls.ConnectionState)
	errChan1 := make(chan error, 1)
	errChan2 := make(chan error, 1)
	clientHandshakeDoneChan := make(chan struct{})

	clientTlsConn := tls.Server(cconn, &tls.Config{
		SessionTicketsDisabled: true, // 设置此值为 true ，确保每次都会调用下面的 GetConfigForClient 方法
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			clientHelloChan <- chi
			nextProtos := make([]string, 0)

			// wait server handshake finish
			select {
			case err := <-errChan2:
				return nil, err
			case serverTlsState := <-serverTlsStateChan:
				if serverTlsState.NegotiatedProtocol != "" {
					nextProtos = append([]string{serverTlsState.NegotiatedProtocol}, nextProtos...)
				}
			}

			c, err := a.ca.GetCert(sniOrHost(chi.ServerName, serverAddress(connCtx)))
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				SessionTicketsDisabled: true,
				Certificates:           []tls.Certificate{*c},
				NextProtos:             nextProtos,
			}, nil

		},
	})
	go func() {
		if err := clientTlsConn.HandshakeContext(ctx); err != nil {
			errChan1 <- err
			return
		}
		close(clientHandshakeDoneChan)
	}()

	// get clientHello from client
	select {
	case err := <-errChan1:
		cconn.Close()
		conn.Close()
		log.Error(safeLogError(err))
		return err
	case clientHello = <-clientHelloChan:
	}
	connCtx.ClientConn.clientHello = clientHello

	if err := a.serverTlsHandshake(ctx, connCtx); err != nil {
		cconn.Close()
		conn.Close()
		errChan2 <- err
		log.Error(safeLogError(err))
		return err
	}
	serverTlsStateChan <- connCtx.ServerConn.tlsState

	// wait client handshake finish
	select {
	case err := <-errChan1:
		cconn.Close()
		conn.Close()
		log.Error(safeLogError(err))
		return err
	case <-clientHandshakeDoneChan:
	}

	// will go to attacker.ServeHTTP
	a.serveConn(clientTlsConn, connCtx)
	return nil
}

func (a *attacker) httpsLazyAttack(ctx context.Context, cconn net.Conn, req *http.Request) error {
	connCtx := cconn.(*wrapClientConn).connCtx
	log := log.WithFields(log.Fields{
		"in":   "Proxy.attacker.httpsLazyAttack",
		"host": connCtx.ClientConn.Conn.RemoteAddr().String(),
	})

	clientTlsConn := tls.Server(cconn, &tls.Config{
		SessionTicketsDisabled: true, // 设置此值为 true ，确保每次都会调用下面的 GetConfigForClient 方法
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			connCtx.ClientConn.clientHello = chi
			c, err := a.ca.GetCert(sniOrHost(chi.ServerName, serverAddress(connCtx)))
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				SessionTicketsDisabled: true,
				Certificates:           []tls.Certificate{*c},
				NextProtos:             []string{"http/1.1"}, // only support http/1.1
			}, nil
		},
	})
	if err := clientTlsConn.HandshakeContext(ctx); err != nil {
		cconn.Close()
		log.Error(safeLogError(err))
		return err
	}

	// will go to attacker.ServeHTTP
	a.initHttpsDialFn(req)
	a.serveConn(clientTlsConn, connCtx)
	return nil
}

func (a *attacker) attack(res http.ResponseWriter, req *http.Request) {
	proxy := a.proxy

	log := log.WithFields(log.Fields{
		"in":     "Proxy.attacker.attack",
		"url":    safeLogURL(req.URL),
		"method": req.Method,
	})

	reply := func(response *Response, body io.Reader, stream *bodyStream) error {
		if response.Header != nil {
			for key, value := range response.Header {
				for _, v := range value {
					res.Header().Add(key, v)
				}
			}
		}
		if response.close {
			res.Header().Set("Connection", "close")
		}
		res.WriteHeader(response.StatusCode)

		flusher, _ := res.(http.Flusher)

		// writeBody reports the bytes actually forwarded and aborts the copy
		// when a BodyStreamAddon chunk hook fails (persistence error).
		writeBody := func(data []byte) error {
			if len(data) == 0 {
				return nil
			}
			if stream != nil {
				if err := stream.chunk(data); err != nil {
					return err
				}
			}
			if _, err := res.Write(data); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
			return nil
		}

		copyStream := func(r io.Reader) error {
			if r == nil {
				return nil
			}

			buf := make([]byte, 32*1024)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					if werr := writeBody(buf[:n]); werr != nil {
						return werr
					}
				}
				if err != nil {
					if err == io.EOF {
						return nil
					}
					return err
				}
			}
		}

		var writeErr error
		if body != nil {
			writeErr = copyStream(body)
		}
		if writeErr == nil && response.BodyReader != nil {
			writeErr = copyStream(response.BodyReader)
		}
		if writeErr == nil && len(response.Body) > 0 {
			writeErr = writeBody(response.Body)
		}
		if stream != nil {
			stream.end(writeErr)
		}
		if writeErr != nil {
			logErr(log, writeErr)
		}
		return writeErr
	}

	// when addons panic
	defer func() {
		if recovered := recover(); recovered != nil {
			if recovered == http.ErrAbortHandler {
				// Preserve net/http's connection-abort semantics: a capture
				// failure must not look like a clean, complete response.
				panic(recovered)
			}
			if recoveredErr, ok := recovered.(error); ok {
				log.Warnf("Recovered: %v\n", safeLogError(recoveredErr))
			} else {
				// Non-error panic values may contain traffic or secrets; keep the
				// diagnostic class (type) without printing arbitrary content.
				log.Warnf("Recovered panic (%T)\n", recovered)
			}
		}
	}()

	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)
	if proxy.Opts.StreamAllBodies {
		f.Stream = true
	}
	log = log.WithField("flow_id", f.Id.String())
	reqStream := newBodyStream(proxy, f, false)
	resStream := newBodyStream(proxy, f, true)
	defer f.finish()
	defer proxy.flowEnd(f)
	defer resStream.end(ErrBodyAborted)
	defer reqStream.end(ErrBodyAborted)

	f.ConnContext.FlowCount.Add(1)

	failForward := func(status int, err error) {
		f.setErr(err)
		reqStream.end(err)
		for _, addon := range proxy.Addons {
			addon.RequestError(f, err)
		}
		res.WriteHeader(status)
	}

	rawReqUrlHost := f.Request.URL.Host
	rawReqUrlScheme := f.Request.URL.Scheme

	// trigger addon event Requestheaders
	for _, addon := range proxy.Addons {
		addon.Requestheaders(f)
		if f.Response != nil {
			if err := reply(f.Response, nil, nil); err != nil {
				f.setErr(err)
			}
			return
		}
	}

	// Read request body
	var reqBody io.Reader = req.Body
	if !f.Stream {
		reqBuf, r, err := helper.ReaderToBuffer(req.Body, proxy.Opts.StreamLargeBodies)
		reqBody = r
		if err != nil {
			failForward(http.StatusBadGateway, err)
			return
		}

		if reqBuf == nil {
			log.Warnf("request body size >= %v\n", proxy.Opts.StreamLargeBodies)
			f.Stream = true
		} else {
			f.Request.Body = reqBuf

			// trigger addon event Request
			for _, addon := range proxy.Addons {
				addon.Request(f)
				if f.Response != nil {
					if err := reply(f.Response, nil, nil); err != nil {
						f.setErr(err)
					}
					return
				}
			}
			reqBody = bytes.NewReader(f.Request.Body)
		}
	}

	for _, addon := range proxy.Addons {
		reqBody = addon.StreamRequestModifier(f, reqBody)
	}

	// BodyStreamAddon observes exactly the bytes handed to the transport, in
	// both buffered and streaming modes. A hook error aborts the request.
	if err := reqStream.start(); err != nil {
		failForward(http.StatusBadGateway, err)
		return
	}
	reqBody = reqStream.observe(reqBody)

	proxyReqCtx := context.WithValue(req.Context(), proxyReqCtxKey, req)
	proxyReq, err := http.NewRequestWithContext(proxyReqCtx, f.Request.Method, f.Request.URL.String(), reqBody)
	if err != nil {
		failForward(http.StatusBadGateway, err)
		return
	}

	for key, value := range f.Request.Header {
		// Proxy credentials are for this proxy only; never forward them.
		if strings.EqualFold(key, "Proxy-Authorization") || strings.EqualFold(key, "Proxy-Connection") {
			continue
		}
		for _, v := range value {
			proxyReq.Header.Add(key, v)
		}
	}

	useSeparateClient := f.UseSeparateClient
	if !useSeparateClient {
		if rawReqUrlHost != f.Request.URL.Host || rawReqUrlScheme != f.Request.URL.Scheme {
			useSeparateClient = true
		}
	}

	if !useSeparateClient && !f.ConnContext.ClientConn.Tls {
		// An absolute-form HTTP proxy keep-alive client connection may request
		// different schemes/authorities in successive requests. The ServerConn
		// belongs to the previous destination: discard it by closing only the
		// upstream side, so this request's dial resolves and pins its own
		// destination instead of reusing an unrelated connection. Scheme and
		// authority are compared separately (without building a combined key).
		if sc := f.ConnContext.ServerConn; sc != nil &&
			(sc.scheme != f.Request.URL.Scheme ||
				!strings.EqualFold(sc.Address, helper.CanonicalAddr(f.Request.URL))) {
			if wrapped, ok := sc.Conn.(*wrapServerConn); ok {
				_ = wrapped.closeUpstreamOnly()
			} else if sc.Conn != nil {
				_ = sc.Conn.Close()
			}
			f.ConnContext.ServerConn = nil
		}
	}

	var proxyRes *http.Response
	if useSeparateClient {
		proxyRes, err = a.client.Do(proxyReq)
	} else {
		if f.ConnContext.ServerConn == nil && f.ConnContext.dialFn != nil {
			if err := f.ConnContext.dialFn(req.Context()); err != nil {
				f.setErr(err)
				reqStream.end(err)
				for _, addon := range proxy.Addons {
					addon.RequestError(f, err)
				}
				// Check for authentication failure
				if strings.Contains(err.Error(), "Proxy Authentication Required") {
					httpError(res, "", http.StatusProxyAuthRequired)
					return
				}
				res.WriteHeader(502)
				return
			}
		}
		proxyRes, err = f.ConnContext.ServerConn.client.Do(proxyReq)
	}
	if err != nil {
		logErr(log, err)
		failForward(http.StatusBadGateway, err)
		return
	}

	if proxyRes.Close {
		f.ConnContext.closeAfterResponse = true
	}

	defer proxyRes.Body.Close()

	f.Response = &Response{
		StatusCode: proxyRes.StatusCode,
		Header:     proxyRes.Header,
		Proto:      proxyRes.Proto,
		close:      proxyRes.Close,
	}

	// trigger addon event Responseheaders
	for _, addon := range proxy.Addons {
		addon.Responseheaders(f)
		if f.Response.Body != nil {
			if err := reply(f.Response, nil, nil); err != nil {
				f.setErr(err)
			}
			return
		}
	}

	// 检测是否为 SSE 响应，如果是则强制使用流式模式
	isSSE := strings.Contains(f.Response.Header.Get("Content-Type"), "text/event-stream")
	if isSSE {
		f.Stream = true
		f.SSE = newSSEData(!proxy.Opts.DisableSSEEventRetention, proxy.Opts.MaxRetainedSSEEvents, proxy.Opts.MaxRetainedSSEBytes)

		// 触发 SSEStart hook
		for _, addon := range proxy.Addons {
			addon.SSEStart(f)
		}

		log.Debugf("SSE stream detected for %s", safeLogURL(f.Request.URL))
	}

	// Read response body
	var resBody io.Reader = proxyRes.Body
	if !f.Stream {
		resBuf, r, err := helper.ReaderToBuffer(proxyRes.Body, proxy.Opts.StreamLargeBodies)
		resBody = r
		if err != nil {
			failForward(http.StatusBadGateway, err)
			return
		}
		if resBuf == nil {
			log.Warnf("response body size >= %v\n", proxy.Opts.StreamLargeBodies)
			f.Stream = true
		} else {
			f.Response.Body = resBuf

			// trigger addon event Response
			for _, addon := range proxy.Addons {
				addon.Response(f)
			}
		}
	}

	// 如果是 SSE，包装 reader 以实时解析事件
	if isSSE {
		resBody = newSSEReader(f, resBody)
	}

	for _, addon := range proxy.Addons {
		resBody = addon.StreamResponseModifier(f, resBody)
	}

	if err := resStream.start(); err != nil {
		failForward(http.StatusBadGateway, err)
		return
	}
	if err := reply(f.Response, resBody, resStream); err != nil {
		f.setErr(err)
		// Headers were already written; abort the connection instead of
		// terminating the response as if it were complete.
		panic(http.ErrAbortHandler)
	}
}

// sniOrHost returns the client SNI or, if missing (literal IP destination),
// the host from the destination address.
func sniOrHost(serverName, address string) string {
	if serverName != "" || address == "" {
		return serverName
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

func serverAddress(connCtx *ConnContext) string {
	if connCtx == nil || connCtx.ServerConn == nil {
		return ""
	}
	return connCtx.ServerConn.Address
}

// privateTarget reports whether the effective destination (literal IP or
// connected IP) is private, loopback or link-local.
func privateTarget(serverConn *ServerConn) bool {
	if serverConn == nil {
		return false
	}
	var remote net.Addr
	if serverConn.Conn != nil {
		remote = serverConn.Conn.RemoteAddr()
	}
	return privateAddress(serverConn.Address, remote)
}

// privateAddress evaluates the requested address and, if present, the connected IP.
func privateAddress(address string, remote net.Addr) bool {
	candidates := []string{sniOrHost("", address)}
	if remote != nil {
		candidates = append(candidates, sniOrHost("", remote.String()))
	}
	for _, candidate := range candidates {
		if ip := net.ParseIP(candidate); ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			return true
		}
	}
	return false
}
