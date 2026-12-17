package sbxhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// All timing here is virtual. Exercise production deadlines without
// shortening them or using a network.
func newCDNReadFixture(t *testing.T) (*cdnClientConn, *io.PipeWriter) {
	t.Helper()
	parent := &Client{cdnSessions: make(map[*cdnClientConn]struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	upR, upW := io.Pipe()
	s := &cdnClientConn{parent: parent, ctx: ctx, cancel: cancel, uploadReader: upR, uploadWriter: upW}
	parent.cdnSessions[s] = struct{}{}
	downR, downW := io.Pipe()
	if !s.attachDownload(downR) {
		t.Fatal("failed to attach downlink")
	}
	t.Cleanup(func() {
		_ = s.Close()
		_ = downW.Close()
	})
	return s, downW
}

func TestCDNReadStall(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix []byte
	}{
		{"no-frame", nil},
		{"partial-header", []byte{0, 0}},
		{"partial-payload", []byte{0, 0, 0, 2, 'a'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, down := newCDNReadFixture(t)
				read := make(chan error, 1)
				write := make(chan error, 1)
				go func() { _, err := s.Read(make([]byte, 8)); read <- err }()
				go func() { _, err := s.Write([]byte("blocking upload")); write <- err }()
				if len(tc.prefix) > 0 {
					if _, err := down.Write(tc.prefix); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				time.Sleep(cdnDownloadReadStall - time.Millisecond)
				if s.closed.Load() {
					t.Fatal("closed before the stall deadline")
				}
				time.Sleep(2 * time.Millisecond)
				synctest.Wait()
				for _, ch := range []chan error{read, write} {
					select {
					case err := <-ch:
						if !errors.Is(err, os.ErrDeadlineExceeded) {
							t.Fatalf("missing timeout cause: %v", err)
						}
					default:
						t.Fatal("I/O still blocked after read timeout")
					}
				}
				if s.ctx.Err() == nil || len(s.parent.cdnSessions) != 0 || s.readTimer != nil {
					t.Fatal("session resources retained after timeout")
				}
			})
		})
	}
}

func TestCDNReadProgressAndBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, down := newCDNReadFixture(t)
		go func() {
			// A long-lived idle stream: the edge forwards only heartbeats.
			for i := 0; i < 6; i++ {
				time.Sleep(2 * cdnHeartbeat)
				if err := cdnWriteFrame(down, nil); err != nil {
					t.Error(err)
					return
				}
			}
			// A slow, but progressing, frame can take more than one timeout.
			for _, part := range [][]byte{{0, 0}, {0, 2}, {'a'}, {'b'}} {
				time.Sleep(cdnDownloadReadStall * 2 / 3)
				if _, err := down.Write(part); err != nil {
					t.Error(err)
					return
				}
			}
		}()
		buf := make([]byte, 1)
		if n, err := s.Read(buf); err != nil || n != 1 || buf[0] != 'a' {
			t.Fatalf("read progressing frame: n=%d err=%v data=%q", n, err, buf)
		}
		time.Sleep(3 * cdnDownloadReadStall)
		synctest.Wait()
		if s.closed.Load() || s.readTimer != nil {
			t.Fatal("armed a deadline without a pending download read")
		}
		if n, err := s.Read(buf); err != nil || n != 1 || buf[0] != 'b' {
			t.Fatalf("read buffered data: n=%d err=%v data=%q", n, err, buf)
		}
		go func() { _ = cdnWriteFrame(down, []byte("c")) }()
		if n, err := s.Read(buf); err != nil || n != 1 || buf[0] != 'c' {
			t.Fatalf("resume after idle: n=%d err=%v data=%q", n, err, buf)
		}
		_ = s.Close()
		if s.readTimer != nil {
			t.Fatal("timer retained after close")
		}
	})
}

func TestCDNFirstErrorSurvivesCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := newCDNReadFixture(t)
		started := make(chan error, 1)
		go func() { _, err := s.Read(make([]byte, 8)); started <- err }()
		synctest.Wait()
		fail := errors.New("packet rejected")
		s.closeWithError(fail)
		s.parent.Reset()
		_ = s.Close()
		if err := <-started; !errors.Is(err, fail) {
			t.Fatalf("lost original failure: %v", err)
		}
		if _, err := s.Write([]byte("late")); !errors.Is(err, fail) {
			t.Fatalf("late write error: %v", err)
		}
	})
}

type cdnEmptyBody struct {
	io.ReadCloser
	reads int
}

func (b *cdnEmptyBody) Read([]byte) (int, error) {
	b.reads++
	if b.reads > 100 {
		return 0, io.EOF
	}
	return 0, nil
}

func TestCDNEmptyReadsAreNotProgress(t *testing.T) {
	s, _ := newCDNReadFixture(t)
	s.download = &cdnEmptyBody{ReadCloser: s.download}
	if _, err := s.Read(make([]byte, 1)); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("empty reader was not stopped: %v", err)
	}
}

func TestCDNPartialPOSTReleasesReaders(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"timeout", http.StatusServiceUnavailable},
		{"session-close", http.StatusConflict},
		{"request-cancel", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				sess := &cdnServerSession{ctx: ctx, pending: make(map[uint64][]byte)}
				sess.packetCond = sync.NewCond(&sess.packetMu)
				srv := &Server{cdnSessions: map[string]*cdnServerSession{"id": sess}}
				reqCtx, cancelReq := context.WithCancel(context.Background())
				defer cancelReq()
				pr, pw := io.Pipe()
				defer pw.Close()
				rec := httptest.NewRecorder()
				req := httptest.NewRequestWithContext(reqCtx, http.MethodPost, "/", pr)
				done := make(chan struct{})
				go func() { defer close(done); srv.cdnUp(rec, req, "id", 0) }()
				if _, err := pw.Write([]byte("partial")); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if sess.bodyReaders.active.Load() != 1 || srv.cdnBodyReaders.active.Load() != 1 {
					t.Fatal("pending body did not acquire both reader slots")
				}
				switch tc.name {
				case "session-close":
					cancel()
				case "request-cancel":
					cancelReq()
				default:
					time.Sleep(cdnPacketTimeout + time.Millisecond)
				}
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("body read not interrupted")
				}
				if rec.Code != tc.status || len(sess.pending) != 0 || sess.upStarted.Load() {
					t.Fatalf("status=%d pending=%d accepted=%v", rec.Code, len(sess.pending), sess.upStarted.Load())
				}
				if sess.bodyReaders.active.Load() != 0 || srv.cdnBodyReaders.active.Load() != 0 {
					t.Fatal("request or session slot leaked")
				}
				if tc.name == "timeout" {
					retry := httptest.NewRecorder()
					srv.cdnUp(retry, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("retransmitted")), "id", 0)
					if retry.Code != http.StatusNoContent || string(sess.pending[0]) != "retransmitted" {
						t.Fatal("the timed-out POST closed the parent session")
					}
				}
			})
		})
	}
}

func TestCDNHeartbeatSkipsBusyWriter(t *testing.T) {
	c := &cdnServerConn{writer: httptest.NewRecorder(), flush: func() error { return net.ErrClosed }}
	c.mu.Lock()
	defer c.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- c.heartbeat() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("heartbeat attempted to write: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat blocked behind the writer")
	}
}
