//go:build with_quic

package sbxhttp

import (
	"context"
	stdtls "crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	N "github.com/sagernet/sing/common/network"
)

// Cloudflare terminates HTTP/3 at the edge. The origin's HTTP/2 handler and
// SBXHTTP wire framing are unchanged; H3 affects only client-to-edge traffic.
// A private Transport per logical session caps stream use to 1 GET + 8 POSTs.
func newCDNH3Transport(c *Client) (cdnRoundTripper, func(), error) {
	baseTLS, err := c.config.STDConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("sbxhttp CDN H3: standard TLS config required: %w", err)
	}
	clientTLS := baseTLS.Clone()
	clientTLS.NextProtos = []string{http3.NextProtoH3}
	if clientTLS.MinVersion < stdtls.VersionTLS13 {
		clientTLS.MinVersion = stdtls.VersionTLS13
	}
	quicConfig := &quic.Config{
		HandshakeIdleTimeout: 3 * time.Second,
		MaxIdleTimeout:       60 * time.Second,
		KeepAlivePeriod:      20 * time.Second,
	}
	// Own every raw UDP socket, including one whose QUIC handshake has
	// not completed. Close the socket before the HTTP/3 transport so a
	// wrapped packet connection with ineffective deadlines cannot stall Close.
	var mu sync.Mutex
	closed := false
	sockets := make(map[net.Conn]struct{})
	release := func(udp net.Conn) {
		mu.Lock()
		_, exists := sockets[udp]
		delete(sockets, udp)
		mu.Unlock()
		if exists {
			_ = udp.Close()
		}
	}
	tr := &http3.Transport{
		TLSClientConfig:        clientTLS,
		QUICConfig:             quicConfig,
		DisableCompression:     true,
		MaxResponseHeaderBytes: cdnResponseHeaderLimit,
		Dial: func(ctx context.Context, _ string, _ *stdtls.Config, cfg *quic.Config) (*quic.Conn, error) {
			udp, dialErr := c.rawDialer.DialContext(ctx, N.NetworkUDP, c.serverAddr)
			if dialErr != nil {
				return nil, dialErr
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = udp.Close()
				return nil, net.ErrClosed
			}
			sockets[udp] = struct{}{}
			mu.Unlock()
			conn, dialErr := quic.DialEarlyConn(ctx, udp, clientTLS, cfg)
			if dialErr != nil {
				release(udp)
				return nil, dialErr
			}
			context.AfterFunc(conn.Context(), func() { release(udp) })
			return conn, nil
		},
	}
	// Preserve authority and SNI as the Cloudflare hostname in the caller.
	return tr, func() {
		mu.Lock()
		closed = true
		pending := sockets
		sockets = nil
		mu.Unlock()
		for udp := range pending {
			_ = udp.Close()
		}
		_ = tr.Close()
	}, nil
}
