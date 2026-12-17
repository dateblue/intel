package vless

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	VEnc "github.com/sagernet/sing-box/protocol/vless/encryption"
)

func TestEncryptionGuardScope(t *testing.T) {
	for _, tc := range []struct {
		opts option.V2RaySBXHTTPOptions
		want time.Duration
	}{
		{option.V2RaySBXHTTPOptions{}, C.TCPTimeout},
		{option.V2RaySBXHTTPOptions{Mode: "cdn"}, 45 * time.Second},
		{option.V2RaySBXHTTPOptions{Mode: "cdn", CDNProtocol: "h3"}, 45 * time.Second},
		{option.V2RaySBXHTTPOptions{Mode: "cdn", CDNProtocol: "auto"}, 45 * time.Second},
		{option.V2RaySBXHTTPOptions{Reliable: true}, 0},
	} {
		if got := encryptionHandshakeTimeout(tc.opts); got != tc.want {
			t.Errorf("timeout for %+v: got %v, want %v", tc.opts, got, tc.want)
		}
	}
}

func TestEncryptionHandshakeInterrupt(t *testing.T) {
	secret, public, err := VEnc.GenerateServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	server, err := VEnc.NewServer(secret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := VEnc.NewClient(public)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		fn   func(net.Conn) (*VEnc.CommonConn, error)
	}{{"server-read", server.Handshake}, {"client-write", client.Handshake}} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			// The far end never reads or writes.
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := runEncryptionHandshake(ctx, local, C.TCPTimeout, tc.fn)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("error: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("stalled handshake was not interrupted")
			}
		})
		t.Run("cdn-"+tc.name, func(t *testing.T) {
			// Exercise the full CDN budget without sleeping for 45 seconds.
			synctest.Test(t, func(t *testing.T) {
				local, remote := net.Pipe()
				defer local.Close()
				defer remote.Close()
				start := time.Now()
				_, err := runEncryptionHandshake(t.Context(), local, cdnEncryptionHandshakeTimeout, tc.fn)
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != cdnEncryptionHandshakeTimeout {
					t.Fatalf("CDN handshake after %s: %v", time.Since(start), err)
				}
				if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("timed out session left open: %v", err)
				}
			})
		})
	}
}

func TestEncryptionDialCanceledAfterHeaders(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := runEncryptionHandshake(ctx, local, C.TCPTimeout, func(c net.Conn) (*VEnc.CommonConn, error) {
			close(ready)
			_, err := c.Read(make([]byte, 1))
			return nil, err
		})
		done <- err
	}()
	<-ready
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation left the read blocked")
	}
}

func TestEncryptionEstablishedSurvivesDialCancellation(t *testing.T) {
	for name, timeout := range map[string]time.Duration{"direct": C.TCPTimeout, "cdn": cdnEncryptionHandshakeTimeout} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testEstablishedSurvivesCancellation(t, timeout)
			})
		})
	}
}

func testEstablishedSurvivesCancellation(t *testing.T, timeout time.Duration) {
	secret, public, err := VEnc.GenerateServerConfig()
	if err != nil {
		t.Fatal(err)
	}
	server, err := VEnc.NewServer(secret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := VEnc.NewClient(public)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(timeout + 4*time.Second)
	if err = a.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err = b.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan error, 1)
	go func() {
		conn, e := runEncryptionHandshake(context.Background(), b, timeout, server.Handshake)
		if e == nil {
			var p [2]byte
			_, e = io.ReadFull(conn, p[:])
			if e == nil && string(p[:]) != "ok" {
				e = errors.New("unexpected data")
			}
		}
		ch <- e
	}()
	conn, err := runEncryptionHandshake(ctx, a, timeout, client.Handshake)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	// Advance the synctest clock beyond both original handshake timers.
	time.Sleep(timeout + time.Second)
	if _, err = conn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err = <-ch; err != nil {
		t.Fatal(err)
	}
}
