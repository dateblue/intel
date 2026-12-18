package sbxhttp

import (
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"golang.org/x/net/http2"
)

func TestDirectWindowOptions(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{`{"type":"sbxhttp","vision_inner_tls":true,"recovery_profile":"fast"}`, 0},
		{`{"type":"sbxhttp","vision_inner_tls":true,"reliable":false,"recovery_profile":"fast","direct_receive_window":"16MB"}`, 16 << 20},
		{`{"type":"sbxhttp","direct_receive_window":8388608}`, 8 << 20},
		{`{"type":"sbxhttp","direct_receive_window":"1MB"}`, 1 << 20},
		{`{"type":"sbxhttp","mode":"cdn","direct_receive_window":"8MB"}`, -1},
		{`{"type":"sbxhttp","reliable":true,"direct_receive_window":"8MB"}`, -1},
		{`{"type":"sbxhttp","direct_receive_window":"17MB"}`, -1},
		{`{"type":"sbxhttp","direct_receive_window":-1}`, -1},
		{`{"type":"sbxhttp","direct_receive_window":0}`, -1},
	} {
		var tr option.V2RayTransportOptions
		if err := json.Unmarshal([]byte(tc.raw), &tr); err != nil {
			t.Fatal(err)
		}
		n, err := directReceiveWindow(tr.SBXHTTPOptions)
		if tc.want < 0 {
			if err == nil {
				t.Errorf("accepted %s", tc.raw)
			}
			continue
		}
		if err != nil || n != tc.want {
			t.Fatalf("%s: %d, %v", tc.raw, n, err)
		}
		encoded, err := json.Marshal(tr)
		if err != nil {
			t.Fatal(err)
		}
		var round option.V2RayTransportOptions
		if err = json.Unmarshal(encoded, &round); err != nil {
			t.Fatal(err)
		}
		if round.SBXHTTPOptions.DirectReceiveWindow.Value() != uint64(n) {
			t.Fatal("lost window setting")
		}
		s := &Server{directWindow: n}
		got := s.sessionH2Server()
		want := n
		if n == 0 {
			want = 4 << 20
		}
		if got.MaxConcurrentStreams != 1 || int(got.MaxUploadBufferPerConnection) != want || int(got.MaxUploadBufferPerStream) != want {
			t.Fatalf("bad upload credit: %s", tc.raw)
		}
	}
}

// Inspect the initial H2 SETTINGS sent over a real connection. Parsing the
// JSON alone does not prove that the Go transport picked up the window.
func TestDirectWindowOnWire(t *testing.T) {
	for _, window := range []int{0, 8 << 20, 16 << 20} {
		tr, err := newDirectTransport(window)
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		limit := time.Now().Add(3 * time.Second)
		if err := a.SetDeadline(limit); err != nil {
			t.Fatal(err)
		}
		if err := b.SetDeadline(limit); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			cc, err := tr.NewClientConn(a)
			if err == nil {
				defer cc.Close()
			}
			result <- err
		}()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err = io.ReadFull(b, preface); err != nil || string(preface) != http2.ClientPreface {
			t.Fatal("missing H2 preface", err)
		}
		f := http2.NewFramer(io.Discard, b)
		first, err := f.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		settings, ok := first.(*http2.SettingsFrame)
		if !ok {
			t.Fatalf("bad first frame %T", first)
		}
		if size, found := settings.Value(http2.SettingMaxFrameSize); !found || size != 64<<10 {
			t.Fatalf("client frame limit %d, present=%v", size, found)
		}
		actual, ok := settings.Value(http2.SettingInitialWindowSize)
		expected := window
		if window == 0 {
			expected = 4 << 20
		}
		if !ok || int(actual) != expected {
			t.Fatalf("advertised %d, want %d", actual, expected)
		}
		t.Logf("receive window %d, advertised %d", window, actual)
		// Drain the initial connection-level WINDOW_UPDATE in the same write.
		if _, err = f.ReadFrame(); err != nil {
			t.Fatal(err)
		}
		if err = <-result; err != nil {
			t.Fatal(err)
		}
		_ = b.Close()
	}
}
