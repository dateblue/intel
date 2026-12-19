package sbxhttp

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestR52ReadDeadlinePreservesPendingData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := net.Pipe()
		defer r.Close()
		c := newClientConn(w, func() {}, nil)
		defer c.Close()
		up, down := io.Pipe()
		defer down.Close()
		buf := make([]byte, 5)
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("waiting for headers", err)
		}
		c.publish(up, nil)
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := c.Read(buf); done <- err }()
		synctest.Wait()
		if err := c.SetReadDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("waiting for response bytes", err)
		}
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = io.WriteString(down, "firstsecond"); _ = down.Close() }()
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "first" {
			t.Fatal(string(buf), err)
		}
		rest, err := io.ReadAll(c)
		if err != nil || string(rest) != "second" {
			t.Fatal(string(rest), err)
		}
	})
}

func TestR52WriteDeadlineAndHalfClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := net.Pipe()
		defer r.Close()
		c := newClientConn(w, func() {}, nil)
		defer c.Close()
		if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Write([]byte("blocked")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(n, err)
		}
		if err := c.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		contents := make(chan string, 1)
		go func() { p, _ := io.ReadAll(r); contents <- string(p) }()
		if _, err := io.WriteString(c, "ok"); err != nil {
			t.Fatal(err)
		}
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got := <-contents; got != "ok" {
			t.Fatal(got)
		}
		c.publish(io.NopCloser(bytes.NewBufferString("reply")), nil)
		if data, err := io.ReadAll(c); err != nil || string(data) != "reply" {
			t.Fatal(string(data), err)
		}
	})
}

func TestR52DataProgressIndependentOfPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := net.Pipe()
		defer r.Close()
		c := newClientConn(w, func() {}, nil)
		defer c.Close()
		c.progress.limit = time.Second
		c.progress.abort = func() { c.stalled.Store(true); _ = c.Close() }
		body := &directUpload{r, &c.progress}
		defer body.Close()
		// No upload pending, even a long quiet interval is healthy.
		p := make([]byte, 1)
		count := make(chan int, 1)
		pull := func() { n, _ := body.Read(p); count <- n }
		go pull()
		time.Sleep(time.Hour)
		for range 4 {
			if _, err := c.Write([]byte{1}); err != nil || <-count != 1 {
				t.Fatal("premature timeout", err)
			}
			synctest.Wait()
			time.Sleep(750 * time.Millisecond)
			go pull()
			synctest.Wait()
		}
		time.Sleep(time.Minute)
		if c.closed.Load() {
			t.Fatal("closed while waiting for the application")
		}
		if _, err := c.Write([]byte{2}); err != nil || <-count != 1 {
			t.Fatal(err)
		}
		// No next read: H2 is still trying to hand off this chunk.
		time.Sleep(2 * time.Second)
		if _, err := c.Write([]byte{3}); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("unbounded credit wait", err)
		}
	})
}

func TestR52ServerFlushGuard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		c := &serverConn{writer: io.Discard, closeFn: func() {}, flush: func() error { <-release; return os.ErrDeadlineExceeded },
			setWriteDeadline: func(time.Time) error { close(release); return nil }}
		c.progress.limit = time.Second
		c.progress.abort = func() { _ = c.Close() }
		if _, err := c.Write([]byte("blocked")); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if !c.closed.Load() {
			t.Fatal("server did not release blocked response")
		}
	})
}

func TestR52CreditCapsAndReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{sessions: make(map[*clientConn]struct{})}
		next := func(want int) *clientConn {
			x := &clientConn{}
			if got := c.reserveWindow(x, time.Now()); got != want {
				t.Fatalf("window=%d want=%d", got, want)
			}
			c.sessions[x] = struct{}{}
			return x
		}
		sample := func(x *clientConn, d time.Duration) {
			x.sample.headers = 50 * time.Millisecond
			x.sample.start = time.Now()
			time.Sleep(d)
			x.sample.received(x.sample.window * 2)
		}
		a := next(0)
		sample(a, time.Second)
		b := next(0)
		sample(b, 130*time.Millisecond)
		m := next(8 << 20)
		sample(m, 120*time.Millisecond)
		c.removeSession(m)
		x, y := next(16<<20), next(16<<20)
		z := next(0)
		if c.credit.extra != directExtraBudget {
			t.Fatal(c.credit.extra)
		}
		c.removeSession(x)
		c.removeSession(y)
		time.Sleep(3 * time.Minute)
		expired := next(0)
		for _, item := range []*clientConn{a, b, z, expired} {
			c.removeSession(item)
		}
		c.Reset()
		sample(z, 120*time.Millisecond)
		if c.credit.next != 0 || c.credit.extra != 0 {
			t.Fatal("stale sample or leaked budget")
		}
		c.directWindow = 1 << 20
		if fixed := next(1 << 20); fixed.sample.owner != nil {
			t.Fatal("fixed window was adapted")
		}
	})
}

func TestR52CDNProbeGeneration(t *testing.T) {
	c := new(Client)
	now := time.Now()
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if _, ok := c.beginCDNH3(0, now); ok {
				admitted.Add(1)
			}
		})
	}
	wg.Wait()
	if admitted.Load() != 1 {
		t.Fatal(admitted.Load())
	}
	c.finishCDNH3(0, 0, now, false, true)
	gen, ok := c.beginCDNH3(0, now)
	if !ok {
		t.Fatal("caller cancellation poisoned probe")
	}
	c.finishCDNH3(0, gen, now, true, false)
	for range 3 {
		if _, ok := c.beginCDNH3(0, now); !ok {
			t.Fatal("healthy H3 serialized")
		}
	}
	c.finishCDNH3(0, gen, now, false, false)
	c.finishCDNH3(0, gen, now, true, false)
	if _, ok := c.beginCDNH3(0, now.Add(time.Minute)); ok {
		t.Fatal("late success erased cooldown")
	}
	gen, ok = c.beginCDNH3(0, now.Add(2*time.Minute))
	if !ok {
		t.Fatal("probe did not reopen")
	}
	c.Reset()
	if c.finishCDNH3(0, gen, now, false, false) {
		t.Fatal("accepted stale network")
	}
	if _, ok := c.beginCDNH3(c.cdnEpoch, now); !ok {
		t.Fatal("new path stuck on H2")
	}
}
