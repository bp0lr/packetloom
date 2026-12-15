package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	log "github.com/sirupsen/logrus"
)

var normalErrMsgs []string = []string{
	"read: connection reset by peer",
	"write: broken pipe",
	"i/o timeout",
	"net/http: TLS handshake timeout",
	"io: read/write on closed pipe",
	"connect: connection refused",
	"connect: connection reset by peer",
	"use of closed network connection",
}

// 仅打印预料之外的错误信息
func logErr(log *log.Entry, err error) (loged bool) {
	msg := err.Error()

	for _, str := range normalErrMsgs {
		if strings.Contains(msg, str) {
			log.Debug(safeLogError(err))
			return
		}
	}

	log.Error(safeLogError(err))
	loged = true
	return
}

// 转发流量
func transfer(log *log.Entry, server, client io.ReadWriteCloser) {
	done := make(chan struct{})
	defer close(done)

	errChan := make(chan error)
	go func() {
		_, err := io.Copy(server, client)
		log.Debugln("client copy end", safeLogError(err))
		client.Close()
		select {
		case <-done:
			return
		case errChan <- err:
			return
		}
	}()
	go func() {
		_, err := io.Copy(client, server)
		log.Debugln("server copy end", safeLogError(err))
		server.Close()

		if clientConn, ok := client.(*wrapClientConn); ok {
			if !closeRead(clientConn) {
				// TLS connections (outer HTTPS-proxy or MITM) do not implement
				// CloseRead; closing the connection unblocks the reverse copy.
				_ = client.Close()
			}
			log.Debugln("wrapClientConn closed", safeLogError(nil))
		}

		select {
		case <-done:
			return
		case errChan <- err:
			return
		}
	}()

	for i := 0; i < 2; i++ {
		if err := <-errChan; err != nil {
			logErr(log, err)
			return // 如果有错误，直接返回
		}
	}
}

// closeRead half-closes a plain TCP client connection when supported. TLS
// connections (outer proxy TLS or MITM TLS) do not implement CloseRead and are
// left to normal Close by the caller.
func closeRead(conn net.Conn) bool {
	if wrapped, ok := conn.(*wrapClientConn); ok {
		conn = wrapped.Conn
	}
	if cr, ok := conn.(interface{ CloseRead() error }); ok {
		_ = cr.CloseRead()
		return true
	}
	return false
}

func httpError(w http.ResponseWriter, error string, code int) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`) // Indicates that the proxy server requires client credentials
	w.WriteHeader(code)
	fmt.Fprintln(w, error)
}
