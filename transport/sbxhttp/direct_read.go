package sbxhttp

import (
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/pipe"
)

type directChunk struct {
	data []byte
	err  error
}

// Only one read can be outstanding. Caller buffers never escape to the
// worker. A deadline can interrupt a pending read without closing the H2
// stream or losing the result when the caller clears the deadline.
type directRead struct {
	mu       sync.Mutex
	deadline pipe.Deadline
	done     chan struct{}
	request  chan struct{}
	result   chan directChunk
	waiting  bool
	pending  directChunk
}

// Read on demand only. Small streams start with a small buffer. A full
// read increases the next request, without waiting for data to fill it.
// The next request also acknowledges that the buffer can be reused.
func (r *directRead) run(body io.Reader) {
	b := make([]byte, 4096)
	grow := false
	for {
		select {
		case <-r.done:
			return
		case <-r.request:
		}
		if grow {
			b = make([]byte, 32<<10)
		}
		n, err := body.Read(b)
		grow = n == len(b) && len(b) < 32<<10
		select {
		case <-r.done:
			return
		case r.result <- directChunk{b[:n], err}:
		}
		if err != nil {
			return
		}
	}
}

func (c *clientConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r := &c.read
	r.mu.Lock()
	defer r.mu.Unlock()
	deadline := r.deadline.Wait()
	select {
	case <-deadline:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-c.ready:
	case <-deadline:
		return 0, os.ErrDeadlineExceeded
	}
	if c.err != nil {
		return 0, c.err
	}
	if c.closed.Load() || c.reader == nil {
		return 0, c.closedError()
	}
	if len(r.pending.data) == 0 {
		if r.request == nil {
			r.request = make(chan struct{}, 1)
			r.result = make(chan directChunk)
			go r.run(c.reader)
		}
		if !r.waiting {
			r.waiting = true
			r.request <- struct{}{}
		}
		select {
		case r.pending = <-r.result:
			r.waiting = false
		case <-r.done:
			return 0, c.closedError()
		case <-deadline:
			return 0, os.ErrDeadlineExceeded
		}
	}
	n := copy(p, r.pending.data)
	c.sample.received(n)
	r.pending.data = r.pending.data[n:]
	if len(r.pending.data) == 0 && r.pending.err != nil {
		err := r.pending.err
		_ = c.Close()
		return n, err
	}
	return n, nil
}

func (c *clientConn) closedError() error {
	if c.stalled.Load() {
		return os.ErrDeadlineExceeded
	}
	return net.ErrClosed
}

func (c *clientConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return c.closedError()
	}
	c.read.deadline.Set(t)
	return nil
}
func (c *clientConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		return c.closedError()
	}
	if w, ok := c.write.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return w.SetWriteDeadline(t)
	}
	return os.ErrInvalid
}
func (c *clientConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (*clientConn) NeedAdditionalReadDeadline() bool { return false }

// The request and response have separate lifetimes. EOF on this pipe
// sends END_STREAM on upload and leaves the response body available.
func (c *clientConn) CloseWrite() error { return c.write.Close() }
