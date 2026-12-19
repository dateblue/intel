package sbxhttp

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

var _ adapter.V2RayServerTransport = (*Server)(nil)

const (
	maxSockets        = 512
	directHeaderLimit = 32 << 10
)

type Server struct {
	ctx              context.Context
	logger           logger.ContextLogger
	handler          adapter.V2RayServerTransportHandler
	tlsConfig        tls.ServerConfig
	path             string
	listener         net.Listener
	closed           atomic.Bool
	mu               sync.Mutex
	rawSockets       map[net.Conn]struct{}
	reliable         bool
	recoveryHealth   h2HealthPolicy
	directWindow     int
	visionInnerTLS   bool
	privateVisionTLS *stdtls.Config
	reliableSessions map[string]*reliableSession
	reliableStop     chan struct{}
	cdnMode          bool
	cdnMu            sync.Mutex
	cdnSessions      map[string]*cdnServerSession
	cdnBodyReaders   cdnBodyLimiter
	slots            chan struct{}
}

func NewServer(ctx context.Context, log logger.ContextLogger, options option.V2RaySBXHTTPOptions, config tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (adapter.V2RayServerTransport, error) {
	if config == nil {
		return nil, errors.New("sbxhttp: TLS is required")
	}
	if options.Mode != "" && options.Mode != "cdn" {
		return nil, fmt.Errorf("sbxhttp: unknown transport mode %q", options.Mode)
	}
	if err := rejectMultiTCPOptions(options.DownConnections, options.CDNIPs); err != nil {
		return nil, err
	}
	if err := validatePrivateVisionMode(options.VisionInnerTLS, options.Reliable); err != nil {
		return nil, err
	}
	health, err := selectRecoveryPolicy(options.RecoveryProfile, options.Mode, options.Reliable)
	if err != nil {
		return nil, err
	}
	window, err := directReceiveWindow(options)
	if err != nil {
		return nil, err
	}
	if window > 0 {
		log.Info("sbxhttp: direct HTTP/2 upload receive window bytes=", window)
	}
	path, err := cleanPath(options.Path)
	if err != nil {
		return nil, err
	}
	config.SetNextProtos([]string{http2.NextProtoTLS})
	if options.Mode == "cdn" {
		log.Info("sbxhttp: server initialized mode=CDN-TLS-splitH2-v1")
	} else if options.Reliable {
		log.Info("sbxhttp: server initialized mode=Replay-v2", " required_version=", reliableVersion)
	} else {
		profile := recoveryProfileBalanced
		if options.RecoveryProfile == recoveryProfileFast {
			profile = recoveryProfileFast
		}
		log.Info("sbxhttp: server initialized mode=legacy-v1",
			" vision_inner_tls=", options.VisionInnerTLS,
			" recovery_profile=", profile)
	}
	var visionConfig *stdtls.Config
	if options.VisionInnerTLS {
		visionConfig, err = newPrivateVisionServerTLS()
		if err != nil {
			return nil, err
		}
	}
	return &Server{ctx: ctx, logger: log, handler: handler, tlsConfig: config, path: path, rawSockets: make(map[net.Conn]struct{}), slots: make(chan struct{}, maxSockets), reliable: options.Reliable, recoveryHealth: health, directWindow: window, visionInnerTLS: options.VisionInnerTLS, privateVisionTLS: visionConfig, reliableSessions: make(map[string]*reliableSession), reliableStop: make(chan struct{}), cdnMode: options.Mode == "cdn", cdnSessions: make(map[string]*cdnServerSession)}, nil
}
func (s *Server) Network() []string                { return []string{N.NetworkTCP} }
func (s *Server) ServePacket(net.PacketConn) error { return os.ErrInvalid }

func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if s.listener != nil {
		s.mu.Unlock()
		return errors.New("sbxhttp: server already running")
	}
	s.listener = ln
	s.mu.Unlock()
	// Accept and a peer stalled before the H2 preface cannot observe
	// ctx.Done directly. One hook per listener also releases those sockets.
	if s.ctx != nil {
		stop := context.AfterFunc(s.ctx, func() { _ = s.Close() })
		defer stop()
	}
	if s.reliable {
		go s.sweepReliable()
	}
	for {
		raw, err := ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return nil
			}
			return err
		}
		select {
		case s.slots <- struct{}{}:
			s.mu.Lock()
			if s.closed.Load() {
				s.mu.Unlock()
				<-s.slots
				raw.Close()
				return nil
			}
			s.rawSockets[raw] = struct{}{}
			s.mu.Unlock()
			go s.serveOne(raw)
		default:
			_ = raw.Close() // backpressure: bounded concurrent socket count
		}
	}
}
func (s *Server) serveOne(raw net.Conn) {
	defer func() { s.mu.Lock(); delete(s.rawSockets, raw); s.mu.Unlock(); <-s.slots; _ = raw.Close() }()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	// A stalled/half-open TCP peer must not occupy one of the bounded socket
	// slots indefinitely before completing the Reality/TLS handshake.
	_ = raw.SetDeadline(time.Now().Add(C.TCPTimeout))
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, C.TCPTimeout)
	// REALITY is explicitly authenticated before the HTTP/2 server sees bytes.
	// http.Server.Serve cannot be used here because Reality wraps *tls.Conn:
	// net/http's automatic h2 dispatch relies on the concrete *tls.Conn type.
	conn, err := tls.ServerHandshake(handshakeCtx, raw, s.tlsConfig)
	cancelHandshake()
	if err != nil {
		s.logger.Debug("sbxhttp: TLS handshake: ", err)
		return
	}
	defer conn.Close()
	_ = raw.SetDeadline(time.Time{})
	// A verified private Reality connection may report an empty negotiated
	// ALPN with some uTLS/Reality combinations. In this SB-to-SB transport,
	// both peers explicitly speak HTTP/2, so an absent ALPN is permitted.
	// A positive negotiation of another protocol must still be rejected.
	negotiated := conn.ConnectionState().NegotiatedProtocol
	if (s.cdnMode && negotiated != http2.NextProtoTLS) || (!s.cdnMode && !privateH2ALPNAllowed(negotiated)) {
		s.logger.Warn("sbxhttp: reject negotiated ALPN ", negotiated, " (expected h2)")
		return
	}
	if negotiated == "" {
		s.logger.Debug("sbxhttp: Reality handshake verified; ALPN absent, using private HTTP/2 framing")
	}
	maxHeaders := http.DefaultMaxHeaderBytes
	if !s.cdnMode && !s.reliable {
		maxHeaders = directHeaderLimit
	}
	s.sessionH2Server().ServeConn(conn, &http2.ServeConnOpts{
		Context:    ctx,
		Handler:    http.HandlerFunc(s.serveHTTP),
		BaseConfig: &http.Server{ReadHeaderTimeout: C.TCPTimeout, MaxHeaderBytes: maxHeaders},
	})
}

func (s *Server) sessionH2Server() *http2.Server {
	h2 := newH2Server()
	if s.cdnMode {
		h2.MaxConcurrentStreams = 128
		return h2
	}
	h2.ReadIdleTimeout = s.recoveryHealth.readIdle
	h2.PingTimeout = s.recoveryHealth.ping
	if !s.reliable {
		// HTTP/2 IdleTimeout runs only while there are NO open streams.
		// A peer that completes TLS but never opens a request should not
		// occupy a socket slot indefinitely. Quiet live streams are safe.
		h2.IdleTimeout = C.TCPTimeout
		h2.MaxReadFrameSize = directMaxFrame
		// Bound a stalled physical write, never the age of a quiet stream.
		h2.WriteByteTimeout = s.recoveryHealth.writeByte
		if s.directWindow > 0 {
			h2.MaxUploadBufferPerStream = int32(s.directWindow)
			h2.MaxUploadBufferPerConnection = int32(s.directWindow)
		}
	}
	return h2
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if s.cdnMode {
		s.serveCDNHTTP(w, r)
		return
	}
	if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.URL.Path != s.path || (!s.reliable && (r.URL.RawQuery != "" || r.URL.ForceQuery)) {
		s.logger.Debug("sbxhttp: reject HTTP request remote=", r.RemoteAddr, " proto=", r.Proto, " method=", r.Method)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.reliable && !binaryBodyAllowed(r.Header) {
		http.Error(w, "unsupported content encoding", http.StatusUnsupportedMediaType)
		return
	}
	if !privateVisionModeHeaderMatches(s.visionInnerTLS, r.Header.Get(privateVisionModeHeader)) {
		s.logger.Debug("sbxhttp: reject incompatible private Vision mode remote=", r.RemoteAddr,
			" server_enabled=", s.visionInnerTLS,
			" client_mode=", r.Header.Get(privateVisionModeHeader))
		http.Error(w, "SB-XHTTP Vision mode mismatch", http.StatusUpgradeRequired)
		return
	}
	if s.reliable {
		s.reliableAttach(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	controller := http.NewResponseController(w)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	conn := &serverConn{
		reader: r.Body, writer: w,
		flush:            controller.Flush,
		setWriteDeadline: controller.SetWriteDeadline,
		closeFn:          cancel,
		report: func(stage string, elapsed time.Duration, transferred int) {
			// A Write/Flush was actually pending, unlike a quiet stream.
			// Log slow writes well before the no-progress guard fires.
			s.logger.Debug("sbxhttp: slow-", stage, " remote=", r.RemoteAddr, " duration=", elapsed, " bytes=", transferred)
		},
	}
	conn.progress.limit = s.recoveryHealth.writeByte
	conn.progress.abort = func() { _ = conn.Close() }
	defer func() {
		if err := conn.finishResponse(); err != nil {
			s.logger.Debug("sbxhttp: response close deadline: ", err)
		}
	}()
	// The VLESS handler may synchronously wait for the first request.
	// Do not wait for it to return before interrupting blocked I/O on RST.
	stop := context.AfterFunc(r.Context(), func() { _ = conn.Close() })
	defer stop()
	if err := conn.flushHeaders(); err != nil {
		s.logger.Debug("sbxhttp: initial Flush: ", err)
		return
	}
	source := M.ParseSocksaddr(r.RemoteAddr)
	var app net.Conn = conn
	if s.visionInnerTLS {
		wrapped, wrapErr := privateVisionServerTLS(ctx, conn, s.privateVisionTLS)
		if wrapErr != nil {
			s.logger.Debug("sbxhttp: private Vision inner TLS handshake: ", wrapErr)
			return
		}
		app = wrapped
		s.logger.Debug("sbxhttp: private Vision TLS 1.3 ready remote=", r.RemoteAddr)
	}
	// Close is idempotent. A synchronous completion also interrupts an
	// outstanding read or write even before NewConnectionEx returns.
	s.handler.NewConnectionEx(ctx, app, source, M.Socksaddr{}, func(error) { _ = conn.Close() })
	<-ctx.Done()
	s.logger.Debug("sbxhttp: session-end remote=", r.RemoteAddr, " upstream_bytes=", conn.bytesIn.Load(), " downstream_bytes=", conn.bytesOut.Load(), " error=", ctx.Err())
}
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	s.cdnCloseAll()
	if s.reliableStop != nil {
		close(s.reliableStop)
	}
	s.mu.Lock()
	ln := s.listener
	sockets := make([]net.Conn, 0, len(s.rawSockets))
	for sock := range s.rawSockets {
		sockets = append(sockets, sock)
	}
	reliable := make([]*reliableSession, 0, len(s.reliableSessions))
	for _, sess := range s.reliableSessions {
		reliable = append(reliable, sess)
	}
	s.mu.Unlock()
	for _, sess := range reliable {
		sess.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, sock := range sockets {
		_ = sock.Close()
	}
	return nil
}
