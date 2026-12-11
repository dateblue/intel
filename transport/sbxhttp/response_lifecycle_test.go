package sbxhttp

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A closing logical connection must interrupt a blocked H2 writer before
// its HTTP handler returns, including when multiple goroutines call Close.
func TestResponseLifecycleBlockedWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, release, wrote := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var deadlines atomic.Int32
	c := &serverConn{
		closeFn: cancel,
		writer: lifecycleWriter(func(p []byte) (int, error) {
			close(started)
			<-release
			return 0, net.ErrClosed
		}),
		flush: func() error { return nil },
		setWriteDeadline: func(time.Time) error {
			if ctx.Err() == nil {
				t.Error("deadline before cancellation")
			}
			deadlines.Add(1)
			close(release)
			return nil
		},
	}
	go func() { defer close(wrote); _, _ = c.Write([]byte("data")) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("write never started")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = c.Close() }()
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = c.finishResponse(); wg.Wait() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("close stalled")
	}
	select {
	case <-wrote:
	case <-time.After(time.Second):
		t.Fatal("write remained blocked")
	}
	if deadlines.Load() != 1 {
		t.Fatalf("deadline calls = %d", deadlines.Load())
	}
	if _, err := c.Write([]byte("late")); err != net.ErrClosed {
		t.Fatalf("late write: %v", err)
	}
}

func TestResponseLifecycleIdleCloseDoesNotReset(t *testing.T) {
	_, cancel := context.WithCancel(context.Background())
	c := &serverConn{closeFn: cancel, writer: io.Discard, flush: func() error { return nil }, setWriteDeadline: func(time.Time) error { t.Error("idle writer must not be reset"); return nil }}
	if err := c.finishResponse(); err != nil {
		t.Fatal(err)
	}
}

type lifecycleWriter func([]byte) (int, error)

func (f lifecycleWriter) Write(p []byte) (int, error) { return f(p) }

// Verify that the body can wait for the underlying socket to be released.
func TestClientClosePhysicalBeforeBody(t *testing.T) {
	_, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	defer pr.Close()
	conn := newClientConn(pw, cancel, nil)
	a, b := net.Pipe()
	defer b.Close()
	physicalDone := make(chan struct{})
	if !conn.setPhysical(&lifecycleSocket{Conn: a, done: physicalDone}) {
		t.Fatal("socket rejected")
	}
	conn.publish(&lifecycleBody{done: physicalDone}, nil)
	done := make(chan struct{})
	go func() { defer close(done); _ = conn.Close() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("body close blocked on physical socket")
	}
}

type lifecycleSocket struct {
	net.Conn
	done chan struct{}
}

func (s *lifecycleSocket) Close() error { close(s.done); return s.Conn.Close() }

type lifecycleBody struct{ done <-chan struct{} }

func (*lifecycleBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *lifecycleBody) Close() error           { <-b.done; return nil }
