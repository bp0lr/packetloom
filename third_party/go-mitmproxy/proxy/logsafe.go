package proxy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/gorilla/websocket"
)

// safeLogDestination renders only scheme://host[:port] for logs. It never
// includes userinfo, path, query or fragment: reset tokens and other secrets
// can live in any of those components. The scheme and host are expected to be
// fixed fields, not attacker-controlled free text.
func safeLogDestination(scheme, host string) string {
	scheme = strings.TrimSpace(scheme)
	host = strings.TrimSpace(host)
	switch {
	case host == "":
		return scheme
	case scheme == "":
		return host
	default:
		return scheme + "://" + host
	}
}

// safeLogURL formats a URL for logs without mutating it and without exposing
// userinfo, path, query or fragment.
func safeLogURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	return safeLogDestination(u.Scheme, u.Host)
}

// safeLogURLString parses raw only to keep its scheme/destination. A malformed
// URL is rendered as empty rather than leaking the raw value.
func safeLogURLString(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return ""
	}
	return safeLogURL(u)
}

// safeLogError renders an error for logs while preserving its diagnostic class,
// operation and safe IO cause. Typed *url.Error values (also wrapped with %w)
// keep only their op and destination; *websocket.CloseError keeps the code but
// drops Text because it can carry traffic. Other errors are returned as-is:
// their active paths (net, TLS, IO, file) do not include request URLs.
func safeLogError(err error) string {
	return safeLogErrorDepth(err, 0)
}

func safeLogErrorDepth(err error, depth int) string {
	if err == nil {
		return ""
	}
	if depth > 8 {
		return "error"
	}

	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		destination := safeLogURLString(urlErr.URL)
		cause := safeLogErrorDepth(urlErr.Err, depth+1)
		if destination == "" {
			if cause == "" {
				return urlErr.Op
			}
			return fmt.Sprintf("%s: %s", urlErr.Op, cause)
		}
		if cause == "" {
			return fmt.Sprintf("%s %s", urlErr.Op, destination)
		}
		return fmt.Sprintf("%s %s: %s", urlErr.Op, destination, cause)
	}

	var closeErr *websocket.CloseError
	if errors.As(err, &closeErr) {
		return fmt.Sprintf("websocket close %d", closeErr.Code)
	}

	return err.Error()
}
