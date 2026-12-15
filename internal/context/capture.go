package context

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/packetloom/packetloom/internal/model"
)

var captureErrorURLRe = regexp.MustCompile(`https?://[^\s"']+`)

func sanitizeCaptureError(msg string) string {
	if msg == "" {
		return msg
	}
	msg = captureErrorURLRe.ReplaceAllStringFunc(msg, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return "[url]"
		}
		return u.Scheme + "://" + u.Host
	})
	if len(msg) > 256 {
		msg = strings.ToValidUTF8(msg[:256], "")
	}
	return msg
}

// RedactCapture returns a copy of a capture's metadata with the effective URL
// and request/response headers redacted. It does not read or include bodies:
// BodyRef stays intact and raw content is only served through the bodies
// endpoint with raw permission. It serves as the default API/MCP view and
// avoids a second redaction convention.
func RedactCapture(capture model.Capture) model.Capture {
	redacted := capture
	redacted.Request = capture.Request
	redacted.Request.URL = RedactURL(capture.Request.URL)
	redacted.Request.Headers = RedactHeaders(capture.Request.Headers)
	if capture.Request.Body != nil {
		body := *capture.Request.Body
		body.ContentType = RedactHeaderValue("Content-Type", body.ContentType)
		body.ContentEncoding = RedactHeaderValue("Content-Encoding", body.ContentEncoding)
		redacted.Request.Body = &body
	}
	if capture.Response != nil {
		response := *capture.Response
		response.Headers = RedactHeaders(capture.Response.Headers)
		if capture.Response.Body != nil {
			body := *capture.Response.Body
			body.ContentType = RedactHeaderValue("Content-Type", body.ContentType)
			body.ContentEncoding = RedactHeaderValue("Content-Encoding", body.ContentEncoding)
			response.Body = &body
		}
		redacted.Response = &response
	}
	if capture.Identity != nil {
		identity := *capture.Identity
		redacted.Identity = &identity
	}
	if capture.Error != nil {
		captureErr := *capture.Error
		captureErr.Message = sanitizeCaptureError(captureErr.Message)
		redacted.Error = &captureErr
	}
	return redacted
}
