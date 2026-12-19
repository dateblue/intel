// Package sbxhttp implements a private sing-box-to-sing-box HTTP/2 VLESS
// transport. It is NOT wire-compatible with Xray XHTTP. CDN mode uses a single
// downstream GET and finite upstream POSTs per session; Reality/direct mode
// remains independent.
package sbxhttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

// Client keeps independent logical sessions for CDN, Replay-v2, and direct modes.
// No application-layer MultiTCP or cross-session H2 socket pools are used.
type Client struct {
	serverAddr       M.Socksaddr
	rawDialer        N.Dialer
	cdnProtocol      string
	cdnH3RetryAfter  time.Time // protected by mu
	cdnH3Ready       bool
	cdnH3Probing     bool
	cdnH3Generation  uint64
	cdnEpoch         uint64 // protected by mu
	tlsDialer        tls.Dialer
	config           tls.Config
	target           url.URL
	closed           atomic.Bool
	mu               sync.Mutex
	sessions         map[*clientConn]struct{}
	reliable         bool
	recoveryHealth   h2HealthPolicy
	directWindow     int
	credit           directCredit
	logger           logger.ContextLogger
	visionInnerTLS   bool
	reliableSessions map[*reliableSession]struct{}
	cdnMode          bool
	cdnSessions      map[*cdnClientConn]struct{}
}

func NewClient(_ context.Context, dialer N.Dialer, serverAddr M.Socksaddr, opts option.V2RaySBXHTTPOptions, config tls.Config) (adapter.V2RayClientTransport, error) {
	if config == nil {
		return nil, errors.New("sbxhttp: TLS is required")
	}
	if opts.Mode != "" && opts.Mode != "cdn" {
		return nil, fmt.Errorf("sbxhttp: unknown transport mode %q", opts.Mode)
	}
	if opts.CDNProtocol != "" && opts.Mode != "cdn" {
		return nil, errors.New("sbxhttp: cdn_protocol is only valid in CDN mode")
	}
	if opts.CDNProtocol != "" && opts.CDNProtocol != "h2" && opts.CDNProtocol != "h3" && opts.CDNProtocol != "auto" {
		return nil, fmt.Errorf("sbxhttp: unsupported cdn_protocol %q", opts.CDNProtocol)
	}
	if err := rejectMultiTCPOptions(opts.DownConnections, opts.CDNIPs); err != nil {
		return nil, err
	}
	if err := validatePrivateVisionMode(opts.VisionInnerTLS, opts.Reliable); err != nil {
		return nil, err
	}
	health, err := selectRecoveryPolicy(opts.RecoveryProfile, opts.Mode, opts.Reliable)
	if err != nil {
		return nil, err
	}
	window, err := directReceiveWindow(opts)
	if err != nil {
		return nil, err
	}
	path, err := cleanPath(opts.Path)
	if err != nil {
		return nil, err
	}
	// Explicit h2-only ALPN. Reality/uTLS is negotiated by sing-box's TLS stack.
	config.SetNextProtos([]string{http2.NextProtoTLS})
	c := &Client{
		serverAddr: serverAddr, rawDialer: dialer, cdnProtocol: opts.CDNProtocol,
		tlsDialer: tls.NewDialer(dialer, config), config: config,
		sessions: make(map[*clientConn]struct{}), reliable: opts.Reliable,
		recoveryHealth:   health,
		directWindow:     window,
		visionInnerTLS:   opts.VisionInnerTLS,
		reliableSessions: make(map[*reliableSession]struct{}),
		cdnMode:          opts.Mode == "cdn", cdnSessions: make(map[*cdnClientConn]struct{}),
	}
	c.target = url.URL{Scheme: "https", Host: serverAddr.String(), Path: path}
	return c, nil
}

// SetLogger attaches the owning VLESS outbound logger without modifying the
// generic V2Ray transport constructor API used by other protocols.
func (c *Client) SetLogger(log logger.ContextLogger) {
	c.logger = log
	if log == nil {
		return
	}
	if c.directWindow > 0 {
		log.Info("sbxhttp: direct HTTP/2 download receive window bytes=", c.directWindow)
	}
	if c.cdnMode {
		protocol := c.cdnProtocol
		if protocol == "" {
			protocol = "h2"
		}
		log.Info("sbxhttp: client initialized mode=CDN-TLS-split-v1 protocol=", protocol)
	} else if c.reliable {
		log.Info("sbxhttp: client initialized mode=Replay-v2", " version=", reliableVersion)
	} else {
		log.Info("sbxhttp: client initialized mode=legacy-v1",
			" vision_inner_tls=", c.visionInnerTLS,
			" recovery_h2_read_idle=", c.recoveryHealth.readIdle,
			" recovery_h2_ping_timeout=", c.recoveryHealth.ping,
			" (does NOT send X-SBXHTTP-Version; incompatible with Replay-v2-only server)")
	}
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	if c.cdnMode {
		return c.dialCDN(ctx)
	}
	if c.reliable {
		stream, err := c.dialReliable(ctx)
		if err != nil || !c.visionInnerTLS {
			return stream, err
		}
		return privateVisionClientTLS(ctx, stream)
	}
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	// Respect a shorter caller deadline during the initial HTTP/2 handshake.
	// The connection lifetime remains independent of the transient dial ctx.
	handshakeTimeout, err := boundedHandshakeTimeout(ctx)
	if err != nil {
		return nil, err
	}
	handshakeDeadline := time.Now().Add(handshakeTimeout)
	// VLESS uses early writes; the request must be full-duplex and must live
	// longer than a transient per-dial context. It is explicitly cancelled on
	// Close, handshake failure, interface update, or transport shutdown.
	requestCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	pr, pw := net.Pipe()
	conn := newClientConn(pw, cancel, c.removeSession)
	conn.progress.limit = c.recoveryHealth.writeByte
	conn.progress.abort = func() {
		conn.stalled.Store(true)
		_ = conn.Close()
	}
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		cancel()
		pr.Close()
		pw.Close()
		return nil, net.ErrClosed
	}
	window := c.reserveWindow(conn, time.Now())
	c.sessions[conn] = struct{}{}
	c.mu.Unlock()
	tr, err := newDirectTransport(window)
	if err != nil {
		_ = conn.Close()
		_ = pr.Close()
		return nil, err
	}
	stopDial := cancelPendingDial(ctx, conn)

	req := (&http.Request{Method: http.MethodPost, URL: &c.target, Header: make(http.Header), Body: &directUpload{pr, &conn.progress}, ContentLength: -1}).WithContext(requestCtx)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	if c.visionInnerTLS {
		req.Header.Set(privateVisionModeHeader, privateVisionModeTLS13)
	}
	// For consistency with Reality disguise, the HTTP/2 :authority is the SNI.
	if name := c.config.ServerName(); name != "" {
		req.Host = name
	}

	// This is an authenticated binary stream. Never ask the peer to
	// compress ciphertext or transparently decompress its responses.
	tr.DisableCompression = true
	tr.MaxHeaderListSize = directHeaderLimit
	tr.ReadIdleTimeout = c.recoveryHealth.readIdle
	tr.PingTimeout = c.recoveryHealth.ping
	tr.WriteByteTimeout = c.recoveryHealth.writeByte
	go func() {
		defer stopDial()
		timer := time.AfterFunc(time.Until(handshakeDeadline), func() {
			if conn.publish(nil, context.DeadlineExceeded) {
				_ = conn.Close() // release only if timeout won the response race
			}
		})
		resp, err := c.roundTripDirect(conn, tr, req)
		timer.Stop()
		if err != nil {
			conn.publish(nil, fmt.Errorf("sbxhttp: HTTP/2 request: %w", err))
			_ = conn.Close()
			_ = pr.Close()
			return
		}
		conn.acceptDirectResponse(resp)
	}()
	if c.visionInnerTLS {
		wrapper, err := privateVisionClientTLS(ctx, conn)
		if err != nil {
			if c.logger != nil {
				c.logger.Debug("sbxhttp: private Vision TLS 1.3 handshake failed: ", err)
			}
			return nil, err
		}
		if c.logger != nil {
			c.logger.Debug("sbxhttp: private Vision TLS 1.3 ready (HTTP/2 logical carrier)")
		}
		return wrapper, nil
	}
	return conn, nil
}

// A direct POST carries a live, non-replayable pipe. Give it exactly one
// verified connection. Bypass pool acquisition, dial coalescing and HTTP
// retries. The pending deadline owns both the handshake and the H2 preface.
func (c *Client) roundTripDirect(conn *clientConn, tr *http2.Transport, req *http.Request) (*http.Response, error) {
	raw, err := c.tlsDialer.DialTLSContext(req.Context(), c.serverAddr)
	if err != nil {
		return nil, err
	}
	if !conn.setPhysical(raw) {
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	if negotiated := raw.ConnectionState().NegotiatedProtocol; !privateH2ALPNAllowed(negotiated) {
		return nil, fmt.Errorf("sbxhttp: Reality negotiated ALPN %q instead of h2", negotiated)
	}
	cc, err := tr.NewClientConn(raw)
	if err != nil {
		return nil, err
	}
	// clientConn owns the physical connection beyond the response headers.
	started := time.Now()
	resp, err := cc.RoundTrip(req)
	if err == nil && conn.sample.owner != nil {
		conn.sample.start = time.Now()
		conn.sample.headers = conn.sample.start.Sub(started)
	}
	return resp, err
}

// RoundTrip owns the request pipe reader, including after headers arrive.
// Keep uploading until the session closes, without parking a goroutine for
// its entire lifetime. Close the socket before a rejected body can block.
func (c *clientConn) acceptDirectResponse(resp *http.Response) {
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		c.publish(nil, fmt.Errorf("sbxhttp: expected HTTP/2 200, got %s %s", resp.Proto, resp.Status))
		_ = c.Close()
		_ = resp.Body.Close()
		return
	}
	if !binaryBodyAllowed(resp.Header) {
		c.publish(nil, errors.New("sbxhttp: unexpected response content encoding"))
		_ = c.Close()
		_ = resp.Body.Close()
		return
	}
	c.publish(resp.Body, nil)
}

func (c *Client) removeSession(conn *clientConn) {
	c.mu.Lock()
	if _, active := c.sessions[conn]; active && conn.sample.window > directBaseCredit {
		c.credit.extra -= conn.sample.window - directBaseCredit
	}
	delete(c.sessions, conn)
	c.mu.Unlock()
}

// Reset closes active sessions after a network/interface change, while keeping
// this transport available for subsequent DialContext calls. Unlike Close,
// it must not mark the Client permanently closed.
func (c *Client) Reset() {
	c.mu.Lock()
	c.credit.epoch++
	c.credit.next = 0
	c.credit.until = time.Time{}
	sessions := make([]*clientConn, 0, len(c.sessions))
	for s := range c.sessions {
		sessions = append(sessions, s)
	}
	reliable := make([]*reliableSession, 0, len(c.reliableSessions))
	for s := range c.reliableSessions {
		reliable = append(reliable, s)
	}
	c.mu.Unlock()
	for _, s := range sessions {
		_ = s.Close()
	}
	c.cdnReset()
	for _, s := range reliable {
		if c.reliable && !c.closed.Load() {
			s.resetPhysical()
		} else {
			s.Close()
		}
	}
}

// Close is terminal and is called when the outbound is actually destroyed.
func (c *Client) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.Reset()
	return nil
}
