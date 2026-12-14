package vless

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	VEnc "github.com/sagernet/sing-box/protocol/vless/encryption"
)

func TestEncryptionGuardScope(t *testing.T) {
	if !isDirectEncryption(option.V2RaySBXHTTPOptions{}) ||
		isDirectEncryption(option.V2RaySBXHTTPOptions{Mode: "cdn"}) ||
		isDirectEncryption(option.V2RaySBXHTTPOptions{Reliable: true}) {
		t.Fatal("guard must be limited to independent direct sessions")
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
				_, err := runEncryptionHandshake(ctx, local, true, tc.fn)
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
		_, err := runEncryptionHandshake(ctx, local, true, func(c net.Conn) (*VEnc.CommonConn, error) {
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
	deadline := time.Now().Add(4 * time.Second)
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
		conn, e := runEncryptionHandshake(context.Background(), b, true, server.Handshake)
		if e == nil {
			var p [2]byte
			_, e = io.ReadFull(conn, p[:])
			if e == nil && string(p[:]) != "ok" {
				e = errors.New("unexpected data")
			}
		}
		ch <- e
	}()
	conn, err := runEncryptionHandshake(ctx, a, true, client.Handshake)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err = conn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err = <-ch; err != nil {
		t.Fatal(err)
	}
}
