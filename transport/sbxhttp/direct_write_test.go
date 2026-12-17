package sbxhttp

import (
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestDirectH2WritePolicy(t *testing.T) {
	for _, tc := range []struct {
		profile       string
		cdn, reliable bool
		want          time.Duration
	}{
		{"", false, false, 75 * time.Second},
		{"fast", false, false, 60 * time.Second},
		{"", true, false, 0},
		{"", false, true, 0},
	} {
		mode := ""
		if tc.cdn {
			mode = "cdn"
		}
		policy, err := selectRecoveryPolicy(tc.profile, mode, tc.reliable)
		if err != nil {
			t.Fatal(err)
		}
		s := &Server{recoveryHealth: policy, cdnMode: tc.cdn, reliable: tc.reliable}
		h2 := s.sessionH2Server()
		var idle time.Duration
		if !tc.cdn && !tc.reliable {
			idle = 15 * time.Second
		}
		if h2.WriteByteTimeout != tc.want || h2.IdleTimeout != idle {
			t.Errorf("%+v: WriteByteTimeout=%s IdleTimeout=%s", tc, h2.WriteByteTimeout, h2.IdleTimeout)
		}
	}
}

// A real H2 connection over net.Pipe. The reader never accepts the
// server's SETTINGS write. Only the test instance uses a short timeout.
func TestDirectH2WriteStall(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	const limit = 150 * time.Millisecond
	s := &Server{recoveryHealth: h2HealthPolicy{writeByte: limit}}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		s.sessionH2Server().ServeConn(a, &http2.ServeConnOpts{})
	}()
	if err := b.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(b, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	if err := http2.NewFramer(b, b).WriteSettings(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		elapsed := time.Since(start)
		t.Logf("stalled HTTP/2 write closed after %v", elapsed)
		if elapsed < limit/2 {
			t.Fatal("premature close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server kept a stalled physical write alive")
	}
}
