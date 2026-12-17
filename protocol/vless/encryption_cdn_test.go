package vless

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	VEnc "github.com/sagernet/sing-box/protocol/vless/encryption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const cdnTestUUID = "00000000-0000-4000-8000-000000000001"

func cdnTestTransport() *option.V2RayTransportOptions {
	return &option.V2RayTransportOptions{
		Type:           C.V2RayTransportTypeSBXHTTP,
		SBXHTTPOptions: option.V2RaySBXHTTPOptions{Mode: "cdn", Path: "/cdn"},
	}
}

func cdnTestClient(t *testing.T, addr net.Addr, spec string, config *option.OutboundTLSOptions) *Outbound {
	t.Helper()
	server := M.ParseSocksaddr(addr.String())
	out, err := NewOutbound(t.Context(), nil, log.NewNOPFactory().Logger(), "client", option.VLESSOutboundOptions{
		ServerOptions: option.ServerOptions{Server: server.Addr.String(), ServerPort: server.Port},
		UUID:          cdnTestUUID, Encryption: spec, Transport: cdnTestTransport(),
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: config},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := out.(*Outbound)
	t.Cleanup(func() { _ = client.transport.Close() })
	if client.encryptionTimeout != cdnEncryptionHandshakeTimeout {
		t.Fatalf("client ENC timeout: %v", client.encryptionTimeout)
	}
	return client
}

func TestCDNEncryptionCancelAfterUpload(t *testing.T) {
	_, pub, err := VEnc.GenerateSpecs()
	if err != nil {
		t.Fatal(err)
	}
	// The edge acknowledges the upload and sends a heartbeat but never
	// returns an ENC response. Only the original dial context is cancelled.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-SBXHTTP-CDN", "1")
		if r.Method == http.MethodPost {
			if n, err := io.Copy(io.Discard, r.Body); err == nil && n > 0 {
				w.WriteHeader(http.StatusNoContent)
				w.(http.Flusher).Flush()
				cancel()
			}
			return
		}
		_, _ = io.WriteString(w, "SBX1\x00\x00\x00\x00")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	h.EnableHTTP2 = true
	h.StartTLS()
	t.Cleanup(h.Close)
	pin := sha256.Sum256(h.Certificate().Raw)
	client := cdnTestClient(t, h.Listener.Addr(), pub, &option.OutboundTLSOptions{
		Enabled: true, CertificateSHA256: [][]byte{pin[:]},
	})
	done := make(chan error, 1)
	go func() {
		_, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected a cancelled ENC handshake, got %v", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("CDN dial remained blocked")
	}
}

type cdnEchoRouter struct{ adapter.Router }

func (cdnEchoRouter) RouteConnectionEx(_ context.Context, conn net.Conn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
	_, err := io.CopyN(conn, conn, 65537)
	onClose(err)
}

func TestCDNEncryptionRoundTrip(t *testing.T) {
	secret, pub, err := VEnc.GenerateSpecs()
	if err != nil {
		t.Fatal(err)
	}
	key, cert, err := tls.GenerateCertificate(nil, nil, time.Now, "cdn.test", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInbound(t.Context(), cdnEchoRouter{}, log.NewNOPFactory().Logger(), "server", option.VLESSInboundOptions{
		Users: []option.VLESSUser{{UUID: cdnTestUUID}}, Decryption: secret, Transport: cdnTestTransport(),
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
			Enabled: true, Certificate: []string{string(cert)}, Key: []string{string(key)},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := in.(*Inbound)
	if server.encryptionTimeout != cdnEncryptionHandshakeTimeout {
		t.Fatalf("server ENC timeout: %v", server.encryptionTimeout)
	}
	if err := server.tlsConfig.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.tlsConfig.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer server.transport.Close()
	go server.transport.Serve(ln)
	client := cdnTestClient(t, ln.Addr(), pub, &option.OutboundTLSOptions{
		Enabled: true, ServerName: "cdn.test", Certificate: []string{string(cert)},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.org:443"))
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	guard := time.AfterFunc(8*time.Second, func() { _ = conn.Close() })
	defer guard.Stop()
	payload := bytes.Repeat([]byte{0x42}, 65537)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("CDN data exchange failed after dial context cancellation: %v", err)
	}
}
