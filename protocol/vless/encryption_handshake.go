package vless

import (
	"context"
	"net"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	VEnc "github.com/sagernet/sing-box/protocol/vless/encryption"
)

// A CDN POST may itself take 20 seconds before being retried. Allow for a
// retry and the origin's 30-second first-upload window, but do not let
// transport heartbeats keep an incomplete ENC handshake alive indefinitely.
const cdnEncryptionHandshakeTimeout = 45 * time.Second

func encryptionHandshakeTimeout(opts option.V2RaySBXHTTPOptions) time.Duration {
	switch {
	case opts.Reliable:
		return 0 // Replay-v2 owns recovery across physical connections.
	case opts.Mode == "cdn":
		return cdnEncryptionHandshakeTimeout
	default:
		return C.TCPTimeout
	}
}

// An HTTP 200 (and, for CDN, the SBX1 preamble) only finishes transport
// setup. These logical connections do not implement socket deadlines.
// Close just this session on timeout or cancellation, on either side.
func runEncryptionHandshake(ctx context.Context, conn net.Conn, timeout time.Duration, handshake func(net.Conn) (*VEnc.CommonConn, error)) (*VEnc.CommonConn, error) {
	if timeout == 0 {
		return handshake(conn)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	done := make(chan struct{})
	stop := context.AfterFunc(wait, func() {
		defer close(done)
		_ = conn.Close()
	})
	wrapped, err := handshake(conn)
	// Join a winning cancellation. Once stop succeeds the original
	// dial context cannot close an established stream through this hook.
	if !stop() {
		<-done
		return nil, wait.Err()
	}
	if canceled := wait.Err(); canceled != nil {
		return nil, canceled
	}
	return wrapped, err
}
