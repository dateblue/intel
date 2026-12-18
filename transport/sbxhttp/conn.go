package sbxhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func cleanPath(value string) (string, error) {
	if value == "" {
		return "/sbxhttp", nil
	}
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#%") || strings.Contains(value, "..") {
		return "", errors.New("sbxhttp: path must be an absolute clean URL path without query, fragment or '..'")
	}
	return value, nil
}

// clientConn is an early-write net.Conn backed by a bidirectional H2 request.
// Close never waits for a blocked Write/Flush, preventing a second deadlock.
type clientConn struct {
	write     *io.PipeWriter
	cancel    context.CancelFunc
	remove    func(*clientConn)
	ready     chan struct{}
	once      sync.Once
	closeOnce sync.Once
	mu        sync.Mutex
	reader    io.ReadCloser
	physical  net.Conn
	err       error
	closed    atomic.Bool
}

func newClientConn(pw *io.PipeWriter, cancel context.CancelFunc, remove func(*clientConn)) *clientConn {
	return &clientConn{write: pw, cancel: cancel, remove: remove, ready: make(chan struct{})}
}
func (c *clientConn) setPhysical(raw net.Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return false
	}
	c.physical = raw
	return true
}
func (c *clientConn) publish(reader io.ReadCloser, err error) bool {
	accepted := false
	c.once.Do(func() {
		// Immutable after ready closes. Close also joins this sync.Once.
		c.reader = reader
		c.err = err
		accepted = true
		close(c.ready)
	})
	if !accepted && reader != nil {
		_ = reader.Close()
	}
	return accepted
}
func (c *clientConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	<-c.ready
	if c.err != nil {
		return 0, c.err
	}
	if c.reader == nil {
		return 0, net.ErrClosed
	}
	n, err := c.reader.Read(p)
	if err != nil {
		_ = c.Close()
	}
	return n, err
}
func (c *clientConn) Write(p []byte) (int, error) {
	if len(p) == 0 && !c.closed.Load() {
		return 0, nil
	}
	var n int
	var err error = net.ErrClosed
	if !c.closed.Load() {
		n, err = c.write.Write(p)
	}
	if err != nil {
		// Preserve the reason for a failed early write without delaying
		// the first payload until response headers arrive.
		select {
		case <-c.ready:
			if c.err != nil {
				return n, c.err
			}
		default:
		}
	}
	return n, err
}
func (c *clientConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.publish(nil, net.ErrClosed)
		c.cancel()
		_ = c.write.CloseWithError(net.ErrClosed)
		c.mu.Lock()
		reader, physical := c.reader, c.physical
		c.mu.Unlock()
		// Release the physical socket before a response body whose Close
		// may wait for the transport to finish a blocked read/write.
		if physical != nil {
			_ = physical.Close()
		}
		if reader != nil {
			_ = reader.Close()
		}
		if c.remove != nil {
			c.remove(c)
		}
	})
	return nil
}
func (c *clientConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.physical != nil {
		return c.physical.LocalAddr()
	}
	return &net.TCPAddr{}
}
func (c *clientConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.physical != nil {
		return c.physical.RemoteAddr()
	}
	return &net.TCPAddr{}
}
func (c *clientConn) SetDeadline(t time.Time) error      { return os.ErrInvalid }
func (c *clientConn) SetReadDeadline(t time.Time) error  { return os.ErrInvalid }
func (c *clientConn) SetWriteDeadline(t time.Time) error { return os.ErrInvalid }

// The upstream reader may be a streaming HTTP response without a native
// deadline. sing-box should use its additional read-deadline mechanism.
func (c *clientConn) NeedAdditionalReadDeadline() bool { return true }

// serverConn passes request bytes to VLESS and VLESS writes back to H2.
// Serializing writes keeps http.ResponseWriter safe. Close signals cancellation
// and interrupts an active HTTP/2 write before the handler joins that writer.
type serverConn struct {
	reader           io.ReadCloser
	writer           io.Writer
	flush            func() error
	closeFn          context.CancelFunc
	setWriteDeadline func(time.Time) error
	closeOnce        sync.Once
	closeErr         error
	writeMu          sync.Mutex
	closed           atomic.Bool
	bytesIn          atomic.Int64
	bytesOut         atomic.Int64
	report           func(stage string, duration time.Duration, transferred int)
}

func (c *serverConn) flushHeaders() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.flush()
}

func (c *serverConn) Read(b []byte) (int, error) {
	n, err := c.reader.Read(b)
	c.bytesIn.Add(int64(n))
	// An upload EOF may be a half-close. Leave the response writable.
	if err != nil && !errors.Is(err, io.EOF) {
		_ = c.Close()
	}
	return n, err
}

func (c *serverConn) Write(b []byte) (n int, err error) {
	c.writeMu.Lock()
	defer func() {
		c.writeMu.Unlock()
		if err != nil {
			_ = c.Close()
		}
	}()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	start := time.Now()
	n, err = c.writer.Write(b)
	c.bytesOut.Add(int64(n))
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = c.flush()
	}
	if c.report != nil {
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			c.report("write+flush", elapsed, n)
		}
	}
	return n, err
}

// interruptResponseWrite is called only after the logical connection is
// closed. Do not set an expired deadline on an idle writer: that would reset
// a normally completed HTTP/2 response instead of allowing END_STREAM.
func interruptResponseWrite(mu *sync.Mutex, setDeadline func(time.Time) error) error {
	if mu.TryLock() {
		mu.Unlock()
		return nil
	}
	if setDeadline == nil {
		return nil
	}
	return setDeadline(time.Now())
}

// finishResponseWrite is called by the owner of the HTTP handler, not by a
// writer. After Close has signalled and interrupted an active write, join it
// before returning from ServeHTTP; the ResponseWriter is invalid afterwards.
// Production H2 supports ResponseController.SetWriteDeadline. Do not wait
// forever on an unsupported writer (e.g. an external test writer).
func finishResponseWrite(mu *sync.Mutex, setDeadline func(time.Time) error, closeErr error) {
	if setDeadline != nil && closeErr == nil {
		mu.Lock()
		mu.Unlock()
	}
}

func (c *serverConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.closeFn()
		c.closeErr = interruptResponseWrite(&c.writeMu, c.setWriteDeadline)
		// Canceling the child context does not interrupt r.Body.Read.
		// Release blocked readers even when the H2 peer stays connected.
		if c.reader != nil {
			_ = c.reader.Close()
		}
	})
	return c.closeErr
}

func (c *serverConn) finishResponse() error {
	err := c.Close()
	finishResponseWrite(&c.writeMu, c.setWriteDeadline, err)
	return err
}
func (c *serverConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *serverConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *serverConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *serverConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *serverConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (c *serverConn) NeedAdditionalReadDeadline() bool { return true }

// Allow the ENC layer to submit several complete records together to
// these byte-stream carriers. Replay and split CDN keep their own framing.
func (*clientConn) DirectRecordBatching() {}
func (*serverConn) DirectRecordBatching() {}

var _ net.Conn = (*clientConn)(nil)
var _ net.Conn = (*serverConn)(nil)
