package vless

import (
	"context"
	"net"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	VEnc "github.com/sagernet/sing-box/protocol/vless/encryption"
)

func isDirectEncryption(opts option.V2RaySBXHTTPOptions) bool {
	return opts.Mode == "" && !opts.Reliable
}

// An HTTP 200 only finishes the transport setup. An independent direct
// stream may still block on either half of the encryption handshake.
// These H2 logical connections do not implement socket deadlines.
func runEncryptionHandshake(ctx context.Context, conn net.Conn, direct bool, handshake func(net.Conn) (*VEnc.CommonConn, error)) (*VEnc.CommonConn, error) {
	if !direct {
		return handshake(conn)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, C.TCPTimeout)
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
