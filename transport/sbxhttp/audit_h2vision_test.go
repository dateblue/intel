package sbxhttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vless/encryption"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Loopback only. Use real client and server SB-XHTTP handlers, the selected
// Vision carrier, the pinned sing-vmess, and an application TLS 1.3 echo.
// httptest provides a local certificate in place of the outer REALITY layer.
type auditEcho func(net.Conn) error

func (f auditEcho) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	onClose(f(c))
}
func (f auditEcho) NewPacketConnectionEx(_ context.Context, _ N.PacketConn, _, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	onClose(errors.New("unexpected packet conn"))
}

type auditRootPool struct {
	adapter.CertificateStore
	pool *x509.CertPool
}

func (r *auditRootPool) Pool() *x509.CertPool { return r.pool }

type auditOneConn struct{ conn net.Conn }

func (d auditOneConn) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.conn, nil
}
func (d auditOneConn) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unexpected packet dial")
}

func TestAuditH2VisionTLS13(t *testing.T) {
	for _, test := range []string{"URLTest", "UploadEcho", "Download"} {
		t.Run(test, func(t *testing.T) { auditH2VisionTLS13(t, test) })
	}
}
func auditH2VisionTLS13(t *testing.T, test string) {
	for _, mode := range []string{"InnerTLS", "Encryption", "EncryptionWithoutVision"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			cfg, err := newPrivateVisionServerTLS()
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(cert)
			se, ce, err := encryption.GenerateServerConfig()
			if err != nil {
				t.Fatal(err)
			}
			encs, err := encryption.NewServer(se)
			if err != nil {
				t.Fatal(err)
			}
			encc, err := encryption.NewClient(ce)
			if err != nil {
				t.Fatal(err)
			}
			log := logger.NOP()
			const user = "00000000-0000-4000-8000-000000000001"
			flow := vless.FlowVision
			if mode == "EncryptionWithoutVision" {
				flow = ""
			}
			want := bytes.Repeat([]byte("abcdefgh01234567"), 8192)
			echo := auditEcho(func(v net.Conn) error {
				appConfig := cfg.Clone()
				if test == "URLTest" {
					appConfig.NextProtos = nil
				}
				app := tls.Server(v, appConfig)
				if e := app.HandshakeContext(ctx); e != nil {
					return e
				}
				if test == "URLTest" {
					req, e := http.ReadRequest(bufio.NewReader(app))
					if e != nil {
						return e
					}
					defer req.Body.Close()
					if req.Method != http.MethodHead || req.URL.Path != "/generate_204" {
						return errors.New("wrong test request")
					}
					_, e = io.WriteString(app, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
					return e
				}
				if test == "Download" {
					var b [1]byte
					if _, e := io.ReadFull(app, b[:]); e != nil {
						return e
					}
					_, e := app.Write(want)
					return e
				}
				p := make([]byte, len(want))
				if n, e := io.ReadFull(app, p); e != nil {
					return fmt.Errorf("received %d/%d before error: %w", n, len(want), e)
				}
				if !bytes.Equal(p, want) {
					return errors.New("incorrect upload")
				}
				_, e := app.Write(p)
				return e
			})
			svc := vless.NewService[int](log, echo)
			svc.UpdateUsers([]int{0}, []string{user}, []string{flow})
			cli, err := vless.NewClient(user, flow, log)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			inner := mode == "InnerTLS"
			handler := auditEcho(func(conn net.Conn) (e error) {
				defer func() { result <- e }()
				if !inner {
					conn, e = encs.Handshake(conn)
					if e != nil {
						return e
					}
				}
				var appErr error
				if e = svc.NewConnection(ctx, conn, M.Socksaddr{}, func(err error) { appErr = err }); e != nil {
					return e
				}
				return appErr
			})
			s := &Server{logger: log, path: "/sbxhttp", handler: handler, visionInnerTLS: inner, privateVisionTLS: cfg}
			h := httptest.NewUnstartedServer(http.HandlerFunc(s.serveHTTP))
			h.EnableHTTP2 = true
			h.StartTLS()
			defer h.Close()
			pin := sha256.Sum256(h.Certificate().Raw)
			outer, err := sbtls.NewSTDClient(ctx, log, "127.0.0.1", option.OutboundTLSOptions{Enabled: true, CertificateSHA256: [][]byte{pin[:]}})
			if err != nil {
				t.Fatal(err)
			}
			cl, err := NewClient(ctx, N.SystemDialer, M.ParseSocksaddr(h.Listener.Addr().String()), option.V2RaySBXHTTPOptions{Path: s.path, VisionInnerTLS: inner}, outer)
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
			defer stop()
			carrier, err := cl.DialContext(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer carrier.Close()
			if !inner {
				carrier, err = encc.Handshake(carrier)
				if err != nil {
					t.Fatal(err)
				}
			}
			v, err := cli.DialEarlyConn(carrier, M.ParseSocksaddr("localhost:443"))
			if err != nil {
				t.Fatal(err)
			}
			if test == "URLTest" {
				testCtx := service.ContextWith[adapter.CertificateStore](ctx, &auditRootPool{pool: roots})
				_, err = urltest.URLTest(testCtx, "https://"+cert.DNSNames[0]+"/generate_204", auditOneConn{v})
			} else {
				app := tls.Client(v, &tls.Config{ServerName: cert.DNSNames[0], RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{privateVisionInnerALPN}})
				if err = app.HandshakeContext(ctx); err == nil {
					send := want
					if test == "Download" {
						send = want[:1]
					}
					if _, err = app.Write(send); err == nil {
						p := make([]byte, len(want))
						_, err = io.ReadFull(app, p)
						if err == nil && !bytes.Equal(p, want) {
							err = errors.New("incorrect echo")
						}
					}
				}
			}
			if err != nil {
				_ = cl.Close()
				t.Errorf("client %v", err)
			}
			select {
			case e := <-result:
				if e != nil {
					t.Errorf("server %v", e)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}
