package proxy

import (
	"errors"
	"io"
	"sync"
)

// ErrBodyAborted is reported to BodyStreamAddon.End when the flow ended before
// the body was fully forwarded (client disconnect, canceled context, addon
// short-circuit after the body started, or a persistence error raised from the
// chunk hooks).
var ErrBodyAborted = errors.New("proxy: body forwarding aborted before completion")

// bodyStream is the per-flow bridge between the forwarding pipeline and the
// optional BodyStreamAddon hooks. It never buffers body bytes: chunks are
// handed to the addons and dropped when the callback returns. Callbacks are
// serialized, and no chunk is dispatched after End.
type bodyStream struct {
	proxy    *Proxy
	flow     *Flow
	response bool

	mu      sync.Mutex
	started bool
	ended   bool
	err     error
}

func newBodyStream(proxy *Proxy, flow *Flow, response bool) *bodyStream {
	return &bodyStream{proxy: proxy, flow: flow, response: response}
}

// start dispatches the Start hook at most once. A non-nil error aborts the body.
func (s *bodyStream) start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return s.err
	}
	s.started = true

	var err error
	for _, addon := range s.proxy.Addons {
		hooks, ok := addon.(BodyStreamAddon)
		if !ok {
			continue
		}
		if s.response {
			err = hooks.ResponseBodyStart(s.flow)
		} else {
			err = hooks.RequestBodyStart(s.flow)
		}
		if err != nil {
			break
		}
	}
	if err != nil {
		s.err = err
		s.flow.setErr(err)
	}
	return err
}

// chunk dispatches one forwarded chunk. A non-nil error aborts the body.
func (s *bodyStream) chunk(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started || s.ended {
		return s.err
	}

	var err error
	for _, addon := range s.proxy.Addons {
		hooks, ok := addon.(BodyStreamAddon)
		if !ok {
			continue
		}
		if s.response {
			err = hooks.ResponseBodyChunk(s.flow, data)
		} else {
			err = hooks.RequestBodyChunk(s.flow, data)
		}
		if err != nil {
			break
		}
	}
	if err != nil {
		if s.err == nil {
			s.err = err
		}
		s.flow.setErr(err)
	}
	return err
}

// end dispatches the End hook exactly once, propagating the first failure.
func (s *bodyStream) end(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started || s.ended {
		return
	}
	s.ended = true
	if s.err != nil {
		err = s.err
	}
	if err != nil {
		s.err = err
		s.flow.setErr(err)
	}

	for _, addon := range s.proxy.Addons {
		hooks, ok := addon.(BodyStreamAddon)
		if !ok {
			continue
		}
		if s.response {
			hooks.ResponseBodyEnd(s.flow, err)
		} else {
			hooks.RequestBodyEnd(s.flow, err)
		}
	}
}

// observe wraps an upstream request-body reader so every byte handed to the
// transport is reported. A hook error is returned from Read, which aborts the
// upstream request instead of continuing with a falsely complete capture.
// Response bodies are observed on the write side (see attack.reply) because
// buffered responses are written from Response.Body.
func (s *bodyStream) observe(r io.Reader) io.Reader {
	if r == nil {
		return nil
	}
	return &bodyStreamReader{src: r, stream: s}
}

type bodyStreamReader struct {
	src    io.Reader
	stream *bodyStream
	done   bool
}

func (r *bodyStreamReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		if cerr := r.stream.chunk(p[:n]); cerr != nil {
			r.finish(cerr)
			return 0, cerr
		}
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			r.finish(nil)
		} else {
			r.finish(err)
		}
	}
	return n, err
}

func (r *bodyStreamReader) finish(err error) {
	if r.done {
		return
	}
	r.done = true
	r.stream.end(err)
}
