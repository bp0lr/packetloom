package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	log "github.com/sirupsen/logrus"
)

var errEncodingNotSupport = errors.New("content-encoding not support")

var textContentTypes = []string{
	"text",
	"javascript",
	"json",
}

func (r *Response) IsTextContentType() bool {
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		return false
	}
	for _, substr := range textContentTypes {
		if strings.Contains(contentType, substr) {
			return true
		}
	}
	return false
}

func (req *Request) DecodedBody() ([]byte, error) {
	if len(req.Body) == 0 {
		return req.Body, nil
	}

	enc := req.Header.Get("Content-Encoding")
	if enc == "" || enc == "identity" {
		return req.Body, nil
	}

	decodedBody, decodedErr := decode(enc, req.Body)
	if decodedErr != nil {
		log.Error(decodedErr)
		return nil, decodedErr
	}

	return decodedBody, nil
}

func (r *Response) DecodedBody() ([]byte, error) {
	if len(r.Body) == 0 {
		return r.Body, nil
	}

	enc := r.Header.Get("Content-Encoding")
	if enc == "" || enc == "identity" {
		return r.Body, nil
	}

	decodedBody, decodedErr := decode(enc, r.Body)
	if decodedErr != nil {
		log.Error(decodedErr)
		return nil, decodedErr
	}

	return decodedBody, nil
}

func (r *Response) ReplaceToDecodedBody() {
	body, err := r.DecodedBody()
	if err != nil {
		return
	}

	r.Body = body
	r.Header.Del("Content-Encoding")
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.Header.Del("Transfer-Encoding")
}

const maxDecodedEncodingBytes int64 = 64 << 20

func decodeLimited(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, maxDecodedEncodingBytes+1))
	if err != nil {
		return nil, err
	}
	if n > maxDecodedEncodingBytes {
		return nil, errors.New("decoded content-encoding exceeds limit")
	}
	return buf.Bytes(), nil
}

func decode(enc string, body []byte) ([]byte, error) {
	switch enc {
	case "gzip":
		dreader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		out, copyErr := decodeLimited(dreader)
		closeErr := dreader.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return out, nil
	case "br":
		return decodeLimited(brotli.NewReader(bytes.NewReader(body)))
	case "deflate":
		dreader := flate.NewReader(bytes.NewReader(body))
		defer dreader.Close()
		return decodeLimited(dreader)
	case "zstd":
		dreader, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer dreader.Close()
		return decodeLimited(dreader)
	default:
		return nil, errEncodingNotSupport
	}
}
