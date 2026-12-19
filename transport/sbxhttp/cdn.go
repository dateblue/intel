package sbxhttp

// CDN mode is a private SB-to-SB HTTP/2 transport, NOT Xray's XHTTP wire format.
// It separates packetized uplink POSTs from a streaming downlink GET.
// Unlike a single indefinitely streaming POST, finite upstream requests
// work with CDN request-body buffering. The downstream must remain streaming.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/http2"
)

const (
	cdnWireVersion         = "1"
	cdnPreamble            = "SBX1"
	cdnMaxFrame            = 32 * 1024
	cdnResponseHeaderLimit = 64 << 10
	cdnSessionLimit        = 128
	cdnHeartbeat           = 20 * time.Second
	cdnUplinkWait          = 30 * time.Second
	cdnPacketWindow        = 32
	// A tick can fall just before a heartbeat becomes due, leaving up to
	// two ticks between frames. Allow a missed heartbeat and CDN jitter.
	cdnDownloadReadStall = 4*cdnHeartbeat + 10*time.Second
	cdnPacketTimeout     = 20 * time.Second
)

// Downstream is framed: 4-byte BE length; zero length is a keepalive. The
// framing is outside VLESS Encryption and never substitutes for authenticated
// VLESS payload encryption.
func cdnReadFrame(r io.Reader) ([]byte, error) {
	var head [4]byte
	return readCDNFrameInto(r, &head, nil)
}

// Reuse at most one bounded frame per session. Only the readMu owner calls
// this with retained storage, after the previous frame is fully consumed.
func readCDNFrameInto(r io.Reader, head *[4]byte, storage []byte) ([]byte, error) {
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > cdnMaxFrame {
		return nil, fmt.Errorf("sbxhttp CDN: frame too large: %d", n)
	}
	if n == 0 {
		return nil, nil
	}
	if cap(storage) < int(n) {
		storage = make([]byte, n)
	}
	frame := storage[:n]
	_, err := io.ReadFull(r, frame)
	return frame, err
}

func cdnWriteFrame(w io.Writer, b []byte) error {
	if len(b) > cdnMaxFrame {
		return errors.New("sbxhttp CDN: frame too large")
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(b)))
	if n, err := w.Write(head[:]); err != nil {
		return err
	} else if n != len(head) {
		return io.ErrShortWrite
	}
	if len(b) > 0 {
		if n, err := w.Write(b); err != nil {
			return err
		} else if n != len(b) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func cdnNewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func cdnValidID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// Each logical VLESS session owns one H2 or H3 transport.
// This caps cross-session head-of-line amplification and QUIC stream use.
type cdnClientConn struct {
	parent         *Client
	ctx            context.Context
	cancel         context.CancelFunc
	tr             cdnRoundTripper
	closeTransport func()
	protoMajor     int
	uploadReader   *io.PipeReader
	uploadWriter   *io.PipeWriter
	download       io.ReadCloser
	mu             sync.Mutex
	sockets        []net.Conn
	closed         atomic.Bool
	closeOnce      sync.Once
	closeErr       error // immutable once closed is published
	readMu         sync.Mutex
	pending        []byte
	frameHeader    [4]byte
	frameStorage   []byte
	readTimer      *time.Timer // protected by mu, never by the blocking readMu
	readDeadline   time.Time
}

// cdnRoundTripper is implemented by both the existing HTTP/2 and optional
// HTTP/3 transports. The origin always receives HTTP/2 from Cloudflare.
type cdnRoundTripper interface {
	RoundTrip(*http.Request) (*http.Response, error)
	CloseIdleConnections()
}

// Keep part of a short caller deadline available for the H2 fallback.
func cdnProbeBudget(ctx context.Context) time.Duration {
	limit := 2500 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		return max(0, min(limit, time.Until(deadline)/2))
	}
	return limit
}

// In auto mode only the first dial on a new path (or after cooldown)
// tests H3. Concurrent dials can immediately start independent H2 sessions.
// Healthy H3 sessions are not serialized. The generation prevents a late
// success or failure from an earlier cohort changing the next probe.
func (c *Client) beginCDNH3(epoch uint64, now time.Time) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch != c.cdnEpoch || c.closed.Load() || c.cdnH3Probing || now.Before(c.cdnH3RetryAfter) {
		return 0, false
	}
	if !c.cdnH3Ready {
		c.cdnH3Probing = true
	}
	return c.cdnH3Generation, true
}

func (c *Client) finishCDNH3(epoch, generation uint64, now time.Time, success, canceled bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch != c.cdnEpoch || c.closed.Load() {
		return false
	}
	if generation != c.cdnH3Generation {
		return true
	}
	c.cdnH3Probing = false
	if canceled {
		return true
	}
	c.cdnH3Ready = success
	if success {
		c.cdnH3RetryAfter = time.Time{}
	} else {
		c.cdnH3Generation++
		c.cdnH3RetryAfter = now.Add(2 * time.Minute)
	}
	return true
}

func (c *Client) dialCDN(ctx context.Context) (net.Conn, error) {
	c.mu.Lock()
	epoch := c.cdnEpoch
	c.mu.Unlock()
	switch c.cdnProtocol {
	case "", "h2":
		return c.dialCDNProtocol(ctx, "h2", epoch)
	case "h3":
		return c.dialCDNProtocol(ctx, "h3", epoch)
	case "auto":
		// An office that filters UDP/443 must not pay a QUIC timeout on
		// every new proxy connection. Circuit-break H3 for two minutes.
		if generation, useH3 := c.beginCDNH3(epoch, time.Now()); useH3 {
			h3Ctx, cancel := context.WithTimeout(ctx, cdnProbeBudget(ctx))
			conn, err := c.dialCDNProtocol(h3Ctx, "h3", epoch)
			cancel() // session owns a detached lifetime after successful dial
			callerErr := ctx.Err()
			if !c.finishCDNH3(epoch, generation, time.Now(), err == nil, callerErr != nil) {
				if conn != nil {
					_ = conn.Close()
				}
				return nil, net.ErrClosed
			}
			if callerErr != nil {
				if conn != nil {
					_ = conn.Close()
				}
				return nil, callerErr
			}
			if err == nil {
				return conn, nil
			}
			if c.logger != nil {
				c.logger.Debug("sbxhttp CDN: H3 dial failed; backing off to H2: ", err)
			}
		}
		return c.dialCDNProtocol(ctx, "h2", epoch)
	default:
		return nil, fmt.Errorf("sbxhttp CDN: unsupported protocol %q", c.cdnProtocol)
	}
}

func (c *Client) dialCDNProtocol(ctx context.Context, protocol string, epoch uint64) (net.Conn, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	timeout, err := boundedHandshakeTimeout(ctx)
	if err != nil {
		return nil, err
	}
	id, err := cdnNewID()
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	pr, pw := io.Pipe()
	session := &cdnClientConn{parent: c, ctx: lifetime, cancel: cancel, uploadReader: pr, uploadWriter: pw}
	if protocol == "h3" {
		var closeFn func()
		session.tr, closeFn, err = newCDNH3Transport(c)
		if err != nil {
			_ = session.Close()
			return nil, err
		}
		session.closeTransport = closeFn
		session.protoMajor = 3
	} else {
		h2 := &http2.Transport{
			DisableCompression: true,
			MaxHeaderListSize:  cdnResponseHeaderLimit,
			DialTLSContext: func(dialCtx context.Context, _, _ string, _ *tls.STDConfig) (net.Conn, error) {
				raw, dialErr := c.tlsDialer.DialTLSContext(dialCtx, c.serverAddr)
				if dialErr != nil {
					return nil, dialErr
				}
				if raw.ConnectionState().NegotiatedProtocol != http2.NextProtoTLS {
					_ = raw.Close()
					return nil, fmt.Errorf("sbxhttp CDN: standard TLS must negotiate h2, got %q", raw.ConnectionState().NegotiatedProtocol)
				}
				session.mu.Lock()
				if session.closed.Load() {
					session.mu.Unlock()
					_ = raw.Close()
					return nil, net.ErrClosed
				}
				session.sockets = append(session.sockets, raw)
				session.mu.Unlock()
				return raw, nil
			},
			ReadIdleTimeout:  h2ReadIdleTimeout,
			PingTimeout:      h2PingTimeout,
			WriteByteTimeout: h2WriteByteTimeout,
		}
		session.tr = h2
		session.closeTransport = h2.CloseIdleConnections
		session.protoMajor = 2
	}
	// Host and SNI must be the Cloudflare-proxied name; never use the origin IP.
	authority := c.config.ServerName()
	if authority == "" {
		session.Close()
		return nil, errors.New("sbxhttp CDN: TLS server_name required")
	}
	// Register the fully initialized session before starting RoundTrip. Close
	// and network Reset must also cancel a dial waiting for response headers.
	c.mu.Lock()
	if c.closed.Load() || epoch != c.cdnEpoch {
		c.mu.Unlock()
		_ = session.Close()
		return nil, net.ErrClosed
	}
	c.cdnSessions[session] = struct{}{}
	c.mu.Unlock()
	downURL := url.URL{Scheme: "https", Host: c.serverAddr.String(), Path: strings.TrimRight(c.target.Path, "/") + "/down/" + id}
	downReq, _ := http.NewRequestWithContext(lifetime, http.MethodGet, downURL.String(), nil)
	downReq.Host = authority
	downReq.Header.Set("X-SBXHTTP-CDN", cdnWireVersion)
	downReq.Header.Set("Cache-Control", "no-store")
	downReq.Header.Set("Accept-Encoding", "identity")
	type result struct {
		body io.ReadCloser
		err  error
	}
	ready := make(chan result)
	deliver := func(result result) {
		select {
		case ready <- result:
		case <-lifetime.Done():
			if result.body != nil {
				_ = result.body.Close()
			}
		}
	}
	go func() {
		resp, err := session.tr.RoundTrip(downReq)
		if err != nil {
			deliver(result{err: err})
			return
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != session.protoMajor || resp.Header.Get("X-SBXHTTP-CDN") != cdnWireVersion || !binaryBodyAllowed(resp.Header) {
			_ = resp.Body.Close()
			deliver(result{err: fmt.Errorf("sbxhttp CDN downlink rejected: %s", resp.Status)})
			return
		}
		b := make([]byte, len(cdnPreamble))
		if _, err = io.ReadFull(resp.Body, b); err != nil {
			_ = resp.Body.Close()
			deliver(result{err: err})
			return
		}
		if string(b) != cdnPreamble {
			_ = resp.Body.Close()
			deliver(result{err: errors.New("sbxhttp CDN: invalid downstream preamble")})
			return
		}
		deliver(result{body: resp.Body})
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ready:
		if r.err != nil {
			_ = session.Close()
			return nil, r.err
		}
		if !session.attachDownload(r.body) {
			return nil, net.ErrClosed
		}
	case <-lifetime.Done():
		_ = session.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = session.Close()
		return nil, ctx.Err()
	case <-timer.C:
		_ = session.Close()
		return nil, context.DeadlineExceeded
	}
	upURL := url.URL{Scheme: "https", Host: c.serverAddr.String(), Path: strings.TrimRight(c.target.Path, "/") + "/up/" + id}
	go session.packetUploader(upURL.String(), authority)
	return session, nil
}

// packetUploader batches small early writes with a short bounded delay and
// allows finite POSTs to be in flight concurrently. The sequence number is
// part of the path; the origin reorders them before exposing a byte stream.
func (s *cdnClientConn) packetUploader(baseURL, authority string) {
	cdnBatchUploads(s.ctx, s.uploadReader, func(seq uint64, payload []byte) error {
		return s.sendPacket(baseURL, authority, seq, payload)
	}, s.closeWithError)
}

// A CDN can deliver the body to origin but lose the 204 acknowledgement.
// Retries keep the same sequence ID, and the origin ignores duplicates.
// Only retry transient network / server / reorder errors; do not hammer WAF 403s.
func cdnRetryableStatus(status int) bool {
	switch status {
	case http.StatusConflict, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (s *cdnClientConn) sendPacket(baseURL, authority string, seq uint64, data []byte) error {
	packetURL := baseURL + "/" + strconv.FormatUint(seq, 10)
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		ctx, cancel := context.WithTimeout(s.ctx, cdnPacketTimeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, packetURL, bytes.NewReader(data))
		if err != nil {
			cancel()
			return err
		}
		req.Host = authority
		req.Header.Set("X-SBXHTTP-CDN", cdnWireVersion)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Cache-Control", "no-store")
		resp, err := s.tr.RoundTrip(req)
		if err == nil {
			// H2/H3 can abandon an error response stream without closing the
			// session transport. Do not drain an arbitrarily long CDN error body.
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				cancel()
				// The origin already returns its version on every ACK. A bare
				// 204 from an intermediary must not advance the send window.
				if resp.ProtoMajor != s.protoMajor || resp.Header.Get("X-SBXHTTP-CDN") != cdnWireVersion {
					return fmt.Errorf("sbxhttp CDN packet %d: invalid acknowledgement", seq)
				}
				return nil
			}
			// Authentication/WAF/upgrade errors should surface immediately.
			if !cdnRetryableStatus(resp.StatusCode) {
				cancel()
				return fmt.Errorf("sbxhttp CDN packet %d rejected: %s", seq, resp.Status)
			}
			err = fmt.Errorf("sbxhttp CDN packet %d transient response: %s", seq, resp.Status)
		}
		last = err
		cancel()
		if attempt == 3 {
			break
		}
		// Bounded exponential backoff with deterministic per-sequence offset.
		// Avoid synchronised bursts on a congested CDN edge.
		backoff := time.Duration(200*(1<<attempt)+int(seq%7)*13) * time.Millisecond
		timer := time.NewTimer(backoff)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return s.ctx.Err()
		case <-timer.C:
		}
	}
	return fmt.Errorf("sbxhttp CDN uplink failed after retries at seq=%d: %w", seq, last)
}

// attachDownload transfers ownership under the same mutex used by Close.
// If cancellation won the race, close the response body instead of publishing
// it to an already closed session.
func (s *cdnClientConn) attachDownload(body io.ReadCloser) bool {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = body.Close()
		return false
	}
	s.download = body
	s.mu.Unlock()
	return true
}

// HTTP/2 PING only checks the path to the edge. Bound a blocked GET read
// independently, including partial headers and payloads. Nothing is armed
// while the application is not reading or is draining buffered bytes.
type cdnDownloadReader struct{ session *cdnClientConn }

func (r cdnDownloadReader) Read(p []byte) (int, error) {
	s := r.session
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return 0, s.closeErr
	}
	s.readDeadline = time.Now().Add(cdnDownloadReadStall)
	if s.readTimer == nil {
		s.readTimer = time.AfterFunc(cdnDownloadReadStall, s.checkReadProgress)
	}
	body := s.download
	s.mu.Unlock()
	// Do not refresh the guard for an empty, error-free read. In addition
	// to the wall-clock bound, avoid spinning on a broken response reader.
	var n int
	var err error
	for empty := 0; ; empty++ {
		n, err = body.Read(p)
		if n != 0 || err != nil || len(p) == 0 {
			break
		}
		if empty == 99 {
			err = io.ErrNoProgress
			break
		}
	}
	s.mu.Lock()
	s.readDeadline = time.Time{}
	s.mu.Unlock()
	return n, err
}

// Recheck the current deadline instead of creating/resetting a timer per
// chunk. A previous read's tick cannot expire a later, progressing read.
func (s *cdnClientConn) checkReadProgress() {
	s.mu.Lock()
	if s.closed.Load() || s.readDeadline.IsZero() {
		s.readTimer = nil
		s.mu.Unlock()
		return
	}
	if remaining := time.Until(s.readDeadline); remaining > 0 {
		s.readTimer.Reset(remaining)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.closeWithError(fmt.Errorf("sbxhttp CDN downlink stalled for %s: %w", cdnDownloadReadStall, os.ErrDeadlineExceeded))
}

func (s *cdnClientConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for len(s.pending) == 0 {
		if s.closed.Load() {
			return 0, s.closeErr
		}
		frame, err := readCDNFrameInto(cdnDownloadReader{s}, &s.frameHeader, s.frameStorage)
		if err != nil {
			if !s.closed.Load() {
				s.closeWithError(err)
			}
			return 0, s.closeErr
		}
		if len(frame) != 0 {
			s.frameStorage = frame[:0]
			s.pending = frame
		} // zero-length heartbeat never enters VLESS/ENC
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}
func (s *cdnClientConn) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, s.closeErr
	}
	n, err := s.uploadWriter.Write(p)
	if err != nil && s.closed.Load() {
		return n, s.closeErr
	}
	return n, err
}
func (s *cdnClientConn) Close() error {
	s.closeWithError(net.ErrClosed)
	return nil
}

func (s *cdnClientConn) closeWithError(err error) {
	s.closeOnce.Do(func() {
		s.closeErr = err
		s.closed.Store(true)
		s.cancel()
		_ = s.uploadWriter.CloseWithError(err)
		_ = s.uploadReader.CloseWithError(err)
		s.mu.Lock()
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		s.readDeadline = time.Time{}
		download := s.download
		sockets := s.sockets
		s.sockets = nil
		s.mu.Unlock()
		for _, conn := range sockets {
			_ = conn.Close()
		}
		if s.closeTransport != nil {
			s.closeTransport()
		}
		if download != nil {
			_ = download.Close()
		}
		s.parent.mu.Lock()
		delete(s.parent.cdnSessions, s)
		s.parent.mu.Unlock()
		if s.parent.logger != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
			s.parent.logger.Debug("sbxhttp CDN session ended: ", err)
		}
	})
}
func (s *cdnClientConn) LocalAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sockets) > 0 {
		return s.sockets[0].LocalAddr()
	}
	return &net.TCPAddr{}
}
func (s *cdnClientConn) RemoteAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sockets) > 0 {
		return s.sockets[0].RemoteAddr()
	}
	return &net.TCPAddr{}
}
func (*cdnClientConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (*cdnClientConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (*cdnClientConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (*cdnClientConn) NeedAdditionalReadDeadline() bool { return true }
func (c *Client) cdnReset() {
	c.mu.Lock()
	c.cdnEpoch++
	c.cdnH3Ready = false
	c.cdnH3Probing = false
	c.cdnH3Generation++
	c.cdnH3RetryAfter = time.Time{}
	items := make([]*cdnClientConn, 0, len(c.cdnSessions))
	for x := range c.cdnSessions {
		items = append(items, x)
	}
	c.mu.Unlock()
	for _, x := range items {
		_ = x.Close()
	}
}

// The origin-side HTTP/2 transport is allowed to serve multiple requests and
// multiple CDN edge connections; a session lives in Server, not in a TCP socket.
type cdnServerSession struct {
	ctx          context.Context
	cancel       context.CancelFunc
	conn         *cdnServerConn
	uploadReader *io.PipeReader
	uploadWriter *io.PipeWriter
	upStarted    atomic.Bool
	closeOnce    sync.Once
	packetMu     sync.Mutex
	packetCond   *sync.Cond
	bodyReaders  cdnBodyLimiter
	pending      map[uint64][]byte
	next         uint64
}

func (s *cdnServerSession) Close() {
	s.closeOnce.Do(func() {
		s.cancel()
		s.packetMu.Lock()
		clear(s.pending)
		if s.packetCond != nil {
			s.packetCond.Broadcast()
		}
		s.packetMu.Unlock()
		_ = s.uploadReader.CloseWithError(net.ErrClosed)
		_ = s.uploadWriter.CloseWithError(net.ErrClosed)
		_ = s.conn.Close()
	})
}

type cdnServerConn struct {
	reader           *io.PipeReader
	writer           http.ResponseWriter
	flush            func() error
	cancel           context.CancelFunc
	setWriteDeadline func(time.Time) error
	mu               sync.Mutex
	closed           atomic.Bool
	closeOnce        sync.Once
	closeErr         error
	lastWrite        time.Time
}

func (c *cdnServerConn) startDownload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if n, err := io.WriteString(c.writer, cdnPreamble); err != nil {
		return err
	} else if n != len(cdnPreamble) {
		return io.ErrShortWrite
	}
	return c.flush()
}

func (c *cdnServerConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c *cdnServerConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	count := 0
	for len(b) > 0 {
		n := len(b)
		if n > cdnMaxFrame {
			n = cdnMaxFrame
		}
		if err := cdnWriteFrame(c.writer, b[:n]); err != nil {
			return count, err
		}
		b = b[n:]
		count += n
	}
	// HTTP2 flush once per application Write, rather than once per 32 KiB
	// frame. No delayed batching: latency-sensitive writes still flush now.
	if count > 0 {
		if err := c.flush(); err != nil {
			return count, err
		}
		c.lastWrite = time.Now()
	}
	return count, nil
}
func (c *cdnServerConn) heartbeat() error {
	// A data writer is already active. Keep the handler responsive to
	// cancellation rather than queuing a heartbeat behind a blocked Flush.
	if !c.mu.TryLock() {
		return nil
	}
	defer c.mu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if time.Since(c.lastWrite) < cdnHeartbeat {
		return nil
	}
	if err := cdnWriteFrame(c.writer, nil); err != nil {
		return err
	}
	if err := c.flush(); err != nil {
		return err
	}
	c.lastWrite = time.Now()
	return nil
}
func (c *cdnServerConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.cancel()
		_ = c.reader.CloseWithError(net.ErrClosed)
		c.closeErr = interruptResponseWrite(&c.mu, c.setWriteDeadline)
	})
	return c.closeErr
}
func (c *cdnServerConn) finishResponse() error {
	err := c.Close()
	finishResponseWrite(&c.mu, c.setWriteDeadline, err)
	return err
}
func (*cdnServerConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*cdnServerConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*cdnServerConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (*cdnServerConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (*cdnServerConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (*cdnServerConn) NeedAdditionalReadDeadline() bool { return true }

func (s *Server) serveCDNHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.ProtoMajor != 2 || r.Header.Get("X-SBXHTTP-CDN") != cdnWireVersion || r.URL.RawQuery != "" || r.URL.ForceQuery || !binaryBodyAllowed(r.Header) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	base := strings.TrimRight(s.path, "/") + "/"
	if !strings.HasPrefix(r.URL.Path, base) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, base), "/")
	if (len(parts) != 2 && len(parts) != 3) || !cdnValidID(parts[1]) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	switch {
	case r.Method == http.MethodGet && parts[0] == "down" && len(parts) == 2:
		s.cdnDown(w, r, parts[1])
	case r.Method == http.MethodPost && parts[0] == "up" && len(parts) == 3:
		seq, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			http.Error(w, "bad sequence", http.StatusBadRequest)
			return
		}
		s.cdnUp(w, r, parts[1], seq)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}
func (s *Server) cdnDown(w http.ResponseWriter, r *http.Request, id string) {
	s.cdnMu.Lock()
	if s.closed.Load() || len(s.cdnSessions) >= cdnSessionLimit || s.cdnSessions[id] != nil {
		s.cdnMu.Unlock()
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	pr, pw := io.Pipe()
	controller := http.NewResponseController(w)
	conn := &cdnServerConn{reader: pr, writer: w, flush: controller.Flush, cancel: cancel, setWriteDeadline: controller.SetWriteDeadline, lastWrite: time.Now()}
	sess := &cdnServerSession{ctx: ctx, cancel: cancel, conn: conn, uploadReader: pr, uploadWriter: pw, pending: make(map[uint64][]byte)}
	sess.packetCond = sync.NewCond(&sess.packetMu)
	s.cdnSessions[id] = sess
	s.cdnMu.Unlock()
	defer func() {
		sess.Close()
		if err := conn.finishResponse(); err != nil {
			s.logger.Debug("sbxhttp CDN: response close deadline: ", err)
		}
		s.cdnMu.Lock()
		delete(s.cdnSessions, id)
		s.cdnMu.Unlock()
	}()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-SBXHTTP-CDN", cdnWireVersion)
	w.WriteHeader(http.StatusOK)
	// A peer cancellation must also interrupt the initial flush and a
	// heartbeat flush, both of which run on the HTTP handler goroutine.
	stop := context.AfterFunc(r.Context(), sess.Close)
	defer stop()
	if err := conn.startDownload(); err != nil {
		return
	}
	ticker := time.NewTicker(cdnHeartbeat)
	defer ticker.Stop()
	timeout := time.NewTimer(cdnUplinkWait)
	defer timeout.Stop()
	source := M.ParseSocksaddr(r.RemoteAddr)
	go sess.assemblePackets()
	go s.handler.NewConnectionEx(ctx, conn, source, M.Socksaddr{}, func(error) { sess.Close() })
	for {
		select {
		case <-ctx.Done():
			return
		case <-timeout.C:
			if !sess.upStarted.Load() {
				return
			}
		case <-ticker.C:
			if err := conn.heartbeat(); err != nil {
				return
			}
		}
	}
}
func (s *cdnServerSession) assemblePackets() {
	for {
		s.packetMu.Lock()
		var data []byte
		for s.ctx.Err() == nil {
			var ok bool
			data, ok = s.pending[s.next]
			if ok {
				delete(s.pending, s.next)
				s.next++
				break
			}
			s.packetCond.Wait()
		}
		s.packetMu.Unlock()
		if s.ctx.Err() != nil {
			return
		}
		if _, err := s.uploadWriter.Write(data); err != nil {
			s.Close()
			return
		}
	}
}

// Each POST has its own request context, independent of the downlink GET.
// Close just this request body on timeout or session cancellation. Go's
// HTTP server permits concurrent Body.Close and requires it to unblock
// Read. Join a winning cancellation before letting the handler return.
func readCDNPacketBody(session context.Context, r *http.Request) ([]byte, error) {
	ctx, cancel := context.WithTimeout(r.Context(), cdnPacketTimeout)
	defer cancel()
	stopSession := context.AfterFunc(session, cancel)
	defer stopSession()
	done := make(chan struct{})
	stopClose := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = r.Body.Close()
	})
	b, err := io.ReadAll(io.LimitReader(r.Body, cdnPacketMax+1))
	if !stopClose() {
		<-done
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return b, err
}

func (s *Server) cdnUp(w http.ResponseWriter, r *http.Request, id string, seq uint64) {
	s.cdnMu.Lock()
	sess := s.cdnSessions[id]
	s.cdnMu.Unlock()
	if sess == nil || sess.ctx.Err() != nil {
		http.Error(w, "unknown session", http.StatusConflict)
		return
	}
	if r.ContentLength > cdnPacketMax {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	// Ack only a sequence already received in full. Another request which
	// merely started reading has no slot in pending and cannot cause an
	// early ACK. Retain the second check below for simultaneous first copies.
	sess.packetMu.Lock()
	_, buffered := sess.pending[seq]
	duplicate := seq < sess.next || buffered
	sess.packetMu.Unlock()
	if duplicate {
		if sess.ctx.Err() != nil {
			http.Error(w, "unknown session", http.StatusConflict)
			return
		}
		writeCDNAck(w)
		return
	}
	// Keep concurrent request-body allocations bounded independently of
	// the reorder window. Never hold the packet mutex across body reads.
	if !sess.bodyReaders.acquire(cdnSessionBodyLimit) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer sess.bodyReaders.release()
	if !s.cdnBodyReaders.acquire(cdnServerBodyLimit) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	defer s.cdnBodyReaders.release()
	b, err := readCDNPacketBody(sess.ctx, r)
	if err != nil {
		switch {
		case sess.ctx.Err() != nil:
			http.Error(w, "unknown session", http.StatusConflict)
		case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
			// Already retryable by v1 clients. The sequence was not queued.
			http.Error(w, "upload body timed out", http.StatusServiceUnavailable)
		default:
			http.Error(w, "bad request", http.StatusBadRequest)
		}
		return
	}
	if len(b) == 0 || len(b) > cdnPacketMax {
		http.Error(w, "invalid payload", http.StatusRequestEntityTooLarge)
		return
	}
	sess.packetMu.Lock()
	// A request can finish reading its body after the session is closed.
	// Do not acknowledge data that can no longer be delivered.
	if sess.ctx.Err() != nil {
		sess.packetMu.Unlock()
		http.Error(w, "unknown session", http.StatusConflict)
		return
	}
	if seq >= sess.next {
		if seq-sess.next >= cdnPacketWindow {
			sess.packetMu.Unlock()
			http.Error(w, "reorder window exceeded", http.StatusConflict)
			return
		}
		if _, exists := sess.pending[seq]; !exists {
			if len(sess.pending) >= cdnPacketWindow {
				sess.packetMu.Unlock()
				http.Error(w, "reorder buffer full", http.StatusConflict)
				return
			}
			sess.pending[seq] = b
			sess.packetCond.Signal()
		}
	}
	sess.upStarted.Store(true)
	sess.packetMu.Unlock()
	writeCDNAck(w)
}

func writeCDNAck(w http.ResponseWriter) {
	w.Header().Set("X-SBXHTTP-CDN", cdnWireVersion)
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) cdnCloseAll() {
	s.cdnMu.Lock()
	items := make([]*cdnServerSession, 0, len(s.cdnSessions))
	for _, x := range s.cdnSessions {
		items = append(items, x)
	}
	s.cdnMu.Unlock()
	for _, x := range items {
		x.Close()
	}
}

var _ net.Conn = (*cdnClientConn)(nil)
var _ net.Conn = (*cdnServerConn)(nil)
