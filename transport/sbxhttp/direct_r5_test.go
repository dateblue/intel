package sbxhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"
)

func TestDirectRejectedResponseReleasesSocketFirst(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	c := newClientConn(pw, func() {}, nil)
	a, b := net.Pipe()
	defer b.Close()
	physicalDone := make(chan struct{})
	c.setPhysical(&lifecycleSocket{Conn: a, done: physicalDone})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.acceptDirectResponse(&http.Response{ProtoMajor: 2, Proto: "HTTP/2.0", StatusCode: 403, Status: "403 Forbidden", Body: &lifecycleBody{done: physicalDone}})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reject waited for the response body before closing the socket")
	}
	if _, err := c.Write([]byte("early")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("missing status: %v", err)
	}
}

func TestDirectPendingWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		c := newClientConn(pw, func() {}, nil)
		done := make(chan error, 1)
		go func() { _, err := c.Write([]byte("pending")); done <- err }()
		synctest.Wait()
		c.publish(nil, context.DeadlineExceeded)
		c.Close()
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	})
}

func TestDirectIdlePolicyKeepsOpenStream(t *testing.T) {
	// Exercise the real HTTP/2 timers with a virtual clock. No application
	// progress during an open stream must not be mistaken for an unused socket.
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		srv := (&Server{}).sessionH2Server()
		entered, release := make(chan struct{}), make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConn(a, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				_, _ = io.WriteString(w, "alive")
			})})
		}()
		tr, err := newDirectTransport(0)
		if err != nil {
			t.Fatal(err)
		}
		cc, err := tr.NewClientConn(b)
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		req, _ := http.NewRequest(http.MethodPost, "https://example.invalid/", nil)
		result := make(chan error, 1)
		go func() {
			resp, e := cc.RoundTrip(req)
			if e == nil {
				data, readErr := io.ReadAll(resp.Body)
				resp.Body.Close()
				e = readErr
				if e == nil && string(data) != "alive" {
					e = io.ErrUnexpectedEOF
				}
			}
			result <- e
		}()
		<-entered
		time.Sleep(2 * srv.IdleTimeout)
		close(release)
		if err = <-result; err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(2 * srv.IdleTimeout):
			t.Fatal("unused H2 connection retained")
		}
	})
}
