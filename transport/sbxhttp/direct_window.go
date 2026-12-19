package sbxhttp

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/sagernet/sing-box/option"
	"golang.org/x/net/http2"
)

// Both endpoints advertise this SETTINGS_MAX_FRAME_SIZE on independent
// direct sessions. It covers four 8192-byte ENC records with their overhead.
// Go sizes its streaming upload scratch space using the peer's SETTINGS.
// This is separate from receive credit. Never cap a CDN edge's uploads here.
const directMaxFrame = 64 << 10

// This is a per-stream upper bound on receive credit, not a rate setting.
// Explicit values override the bounded client hint for bulk downloads.
func directReceiveWindow(opts option.V2RaySBXHTTPOptions) (int, error) {
	if opts.DirectReceiveWindow == nil {
		return 0, nil
	}
	if opts.Mode != "" || opts.Reliable {
		return 0, errors.New("sbxhttp: direct_receive_window requires direct reliable=false mode")
	}
	n := opts.DirectReceiveWindow.Value()
	if n < 1<<20 || n > 16<<20 {
		return 0, errors.New("sbxhttp: direct_receive_window must be between 1 MiB and 16 MiB")
	}
	return int(n), nil
}

func newDirectTransport(window int) (*http2.Transport, error) {
	if window == 0 {
		return &http2.Transport{MaxReadFrameSize: directMaxFrame}, nil
	}
	// Use the public HTTP2Config API, preserving the custom TLS dialer and
	// independent H2 transport per VLESS connection.
	base := &http.Transport{Protocols: new(http.Protocols), HTTP2: &http.HTTP2Config{
		MaxReceiveBufferPerStream:     window,
		MaxReceiveBufferPerConnection: window,
	}}
	base.Protocols.SetHTTP2(true)
	tr, err := http2.ConfigureTransports(base)
	if err != nil {
		return nil, fmt.Errorf("sbxhttp: configure direct HTTP/2 receive window: %w", err)
	}
	tr.ConnPool = nil
	tr.MaxReadFrameSize = directMaxFrame
	return tr, nil
}
