package sbxhttp

import (
	"context"
	"github.com/sagernet/sing/common/logger"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuditRealH2StalledInnerServer(t *testing.T) {
	cfg, err := newPrivateVisionServerTLS()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{logger: logger.NOP(), path: "/sbxhttp", visionInnerTLS: true, privateVisionTLS: cfg}
	done := make(chan time.Duration, 1)
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		s.serveHTTP(w, r)
		done <- time.Since(start)
	}))
	h.EnableHTTP2 = true
	h.StartTLS()
	defer h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL+s.path, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(privateVisionModeHeader, privateVisionModeTLS13)
	res, err := h.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.ProtoMajor != 2 || res.StatusCode != 200 {
		t.Fatal(res.Proto, res.StatusCode)
	}
	t.Logf("HTTP %v %d, server timeout %s, keeping upload open", res.Proto, res.StatusCode, privateVisionHandshakeTimeout)
	select {
	case d := <-done:
		t.Logf("server returned by itself after %v", d)
		if d < privateVisionHandshakeTimeout-300*time.Millisecond {
			t.Fatal("premature shutdown")
		}
	case <-time.After(privateVisionHandshakeTimeout + 1100*time.Millisecond):
		t.Errorf("server still in handler after %s with no inner TLS progress", privateVisionHandshakeTimeout+1100*time.Millisecond)
		_ = pw.Close()
		select {
		case d := <-done:
			t.Logf("server exited on peer upload EOF after %v", d)
		case <-time.After(2 * time.Second):
			t.Error("no cleanup")
		}
	}
}

type auditWaitForRead struct {
	*io.PipeReader
	entered chan struct{}
}

func (r *auditWaitForRead) Read(p []byte) (int, error) { close(r.entered); return r.PipeReader.Read(p) }
func TestAuditServerCloseUnblocksPendingRead(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	trigger := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &serverConn{reader: &auditWaitForRead{r, trigger}, writer: io.Discard, flush: func() error { return nil }, closeFn: cancel}
	completed := make(chan error, 1)
	go func() { var buf [1]byte; _, err := c.Read(buf[:]); completed <- err }()
	<-trigger
	_ = c.Close()
	if ctx.Err() == nil {
		t.Fatal("context still active")
	}
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("read succeeded after close")
		}
	case <-time.After(150 * time.Millisecond):
		_ = w.CloseWithError(net.ErrClosed)
		<-completed
		t.Error("pending server read stayed blocked after Close")
	}
}
