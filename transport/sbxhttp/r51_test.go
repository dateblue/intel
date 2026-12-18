package sbxhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

func TestDirectFrameLimitOnServerWire(t *testing.T) {
	for _, window := range []int{0, 8 << 20, 16 << 20} {
		s := &Server{directWindow: window}
		a, b := net.Pipe()
		deadline := time.Now().Add(3 * time.Second)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.sessionH2Server().ServeConn(a, &http2.ServeConnOpts{})
		}()
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			if _, err := io.WriteString(b, http2.ClientPreface); err == nil {
				_ = http2.NewFramer(b, nil).WriteSettings()
			}
		}()
		frame, err := http2.NewFramer(io.Discard, b).ReadFrame()
		_ = b.Close()
		_ = a.Close()
		<-done
		<-sent
		if err != nil {
			t.Fatal(err)
		}
		settings, ok := frame.(*http2.SettingsFrame)
		if !ok {
			t.Fatalf("bad first frame %T", frame)
		}
		size, ok := settings.Value(http2.SettingMaxFrameSize)
		if !ok || size != 64<<10 {
			t.Fatalf("server frame limit=%d", size)
		}
	}
	for _, s := range []*Server{{cdnMode: true}, {reliable: true}} {
		if s.sessionH2Server().MaxReadFrameSize != 0 {
			t.Fatal("direct frame policy applied outside direct mode")
		}
	}
}

type waitVLESSHeader struct{ entered chan struct{} }

func (h waitVLESSHeader) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	close(h.entered)
	_, err := c.Read(make([]byte, 1))
	onClose(err)
}

func TestDirectCancelDuringSynchronousVLESSRead(t *testing.T) {
	// Model a stream whose body does not observe the context until Close.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, w := io.Pipe()
	defer w.Close()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/private", r)
	req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
	h := waitVLESSHeader{make(chan struct{})}
	s := &Server{logger: logger.NOP(), handler: h, path: "/private"}
	exited := make(chan struct{})
	go func() { defer close(exited); s.serveHTTP(httptest.NewRecorder(), req) }()
	select {
	case <-h.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("handler not entered")
	}
	cancel()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("request cancellation did not stop VLESS header read")
	}
}

func TestDirectHalfCloseAndFlushFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &serverConn{reader: io.NopCloser(strings.NewReader("")), writer: io.Discard, closeFn: cancel,
		flush: func() error { return io.ErrClosedPipe }}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF || ctx.Err() != nil {
		t.Fatalf("upload EOF prematurely closed response: %v", err)
	}
	if n, err := c.Write([]byte("ok")); n != 2 || !errors.Is(err, io.ErrClosedPipe) || ctx.Err() == nil {
		t.Fatalf("flush failure: n=%d err=%v ctx=%v", n, err, ctx.Err())
	}
	if _, err := c.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestR51BinaryEncoding(t *testing.T) {
	for _, tc := range []struct {
		values []string
		allow  bool
	}{
		{nil, true}, {[]string{"Identity"}, true}, {[]string{"gzip"}, false},
		{[]string{"identity", "br"}, false}, {[]string{"identity, identity"}, false},
	} {
		h := http.Header{}
		for _, v := range tc.values {
			h.Add("Content-Encoding", v)
		}
		if binaryBodyAllowed(h) != tc.allow {
			t.Fatalf("incorrect encoding policy for %v", tc.values)
		}
	}
	pr, pw := io.Pipe()
	defer pr.Close()
	c := newClientConn(pw, func() {}, nil)
	c.acceptDirectResponse(&http.Response{ProtoMajor: 2, StatusCode: 200, Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(strings.NewReader("discard"))})
	if _, err := c.Read(make([]byte, 10)); err == nil || !c.closed.Load() {
		t.Fatal("accepted transformed data")
	}
}

func TestCDNProbeBudgetAndNetworkChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if cdnProbeBudget(ctx) != time.Second || cdnProbeBudget(context.Background()) != 2500*time.Millisecond {
			t.Fatal("no H2 budget")
		}
		time.Sleep(2 * time.Second)
		if cdnProbeBudget(ctx) != 0 {
			t.Fatal("expired context")
		}
		c := &Client{cdnH3RetryAfter: time.Now().Add(time.Minute)}
		c.Reset()
		if !c.cdnH3RetryAfter.IsZero() || c.cdnEpoch == 0 {
			t.Fatal("stale H3 cooldown after network change")
		}
	})
}

func TestCDNReuseFrameAcrossHeartbeat(t *testing.T) {
	var b bytes.Buffer
	for _, data := range [][]byte{[]byte("first"), nil, []byte("end")} {
		if err := cdnWriteFrame(&b, data); err != nil {
			t.Fatal(err)
		}
	}
	var h [4]byte
	first, err := readCDNFrameInto(&b, &h, nil)
	if err != nil || string(first) != "first" {
		t.Fatal(err)
	}
	beat, err := readCDNFrameInto(&b, &h, first[:0])
	if err != nil || beat != nil || string(first) != "first" {
		t.Fatal("heartbeat corrupted data")
	}
	last, err := readCDNFrameInto(&b, &h, first[:0])
	if err != nil || string(last) != "end" || &last[0] != &first[0] {
		t.Fatal("frame storage not reused")
	}
}

func TestCDNKnownSequenceSkipsDuplicateBody(t *testing.T) {
	sess := &cdnServerSession{ctx: t.Context(), next: 1, pending: map[uint64][]byte{2: []byte("original")}}
	srv := &Server{cdnSessions: map[string]*cdnServerSession{"test": sess}}
	for _, seq := range []uint64{0, 2} {
		w := httptest.NewRecorder()
		srv.cdnUp(w, httptest.NewRequest(http.MethodPost, "/", cdnMustNotRead{t}), "test", seq)
		if w.Code != http.StatusNoContent || w.Header().Get("X-SBXHTTP-CDN") != cdnWireVersion || string(sess.pending[2]) != "original" {
			t.Fatalf("bad duplicate acknowledgement for %d", seq)
		}
	}
}

type fakeAckTransport struct{}

func (fakeAckTransport) CloseIdleConnections() {}
func (fakeAckTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	_ = req.Body.Close()
	return &http.Response{StatusCode: http.StatusNoContent, ProtoMajor: 2, Body: http.NoBody}, nil
}
func TestCDNRejectsUntaggedAck(t *testing.T) {
	c := &cdnClientConn{ctx: t.Context(), tr: fakeAckTransport{}, protoMajor: 2}
	if err := c.sendPacket("https://edge.invalid/up/session", "edge.invalid", 3, []byte("test")); err == nil || !strings.Contains(err.Error(), "invalid acknowledgement") {
		t.Fatal("untagged 204 advanced upload window", err)
	}
}
