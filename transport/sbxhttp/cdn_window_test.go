package sbxhttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type delayedCDNEdge struct {
	server             *Server
	conflicts, retries atomic.Int32
}

func (*delayedCDNEdge) CloseIdleConnections() {}
func (edge *delayedCDNEdge) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	seq, err := strconv.ParseUint(path.Base(req.URL.Path), 10, 64)
	if err != nil {
		return nil, err
	}
	delay := 10 * time.Millisecond
	if seq == 7 {
		delay = 3 * time.Second
	}
	select {
	case <-req.Context().Done():
		return nil, req.Context().Err()
	case <-time.After(delay):
	}
	w := httptest.NewRecorder()
	edge.server.cdnUp(w, req, "local", seq)
	if w.Code == 409 {
		edge.conflicts.Add(1)
	}
	// Acknowledge at the origin but lose two responses at the edge. A retry
	// must keep the same sequence number and never duplicate data.
	if seq == 4 && w.Code == 204 {
		switch edge.retries.Add(1) {
		case 1:
			w.Code = 502
		case 2:
			w.Code = 504
		}
	}
	resp := w.Result()
	resp.ProtoMajor = 2
	return resp, nil
}

func TestCDNSlowPacketAndLostAcknowledgements(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		pr, pw := io.Pipe()
		s := &cdnServerSession{ctx: ctx, cancel: cancel, uploadReader: pr, uploadWriter: pw, pending: map[uint64][]byte{}, conn: &cdnServerConn{reader: pr, cancel: cancel}}
		s.packetCond = sync.NewCond(&s.packetMu)
		defer s.Close()
		edge := &delayedCDNEdge{server: &Server{cdnSessions: map[string]*cdnServerSession{"local": s}}}
		go s.assemblePackets()
		c := &cdnClientConn{ctx: ctx, tr: edge, protoMajor: 2}
		data := make([]byte, 48*cdnPacketMax)
		for k := range data {
			data[k] = byte(k/769 + k*3)
		}
		done := make(chan error, 1)
		go func() {
			var failure error
			cdnBatchUploads(ctx, bytes.NewReader(data), func(n uint64, b []byte) error {
				return c.sendPacket("https://local.invalid/up/local", "local.invalid", n, b)
			}, func(err error) { failure = err })
			done <- failure
		}()
		got := make([]byte, len(data))
		read := make(chan error, 1)
		go func() { _, err := io.ReadFull(pr, got); read <- err }()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-read:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if !bytes.Equal(got, data) || edge.conflicts.Load() != 0 || edge.retries.Load() != 3 {
			t.Fatalf("equal=%v 409=%d attempts=%d", bytes.Equal(got, data), edge.conflicts.Load(), edge.retries.Load())
		}
		t.Logf("verified %d bytes, 409=%d, lost acknowledgements=2", len(got), edge.conflicts.Load())
	})
}

func TestCDNFirstSmallWriteNoTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		posted := make(chan time.Time, 1)
		go cdnBatchUploads(ctx, pr, func(seq uint64, b []byte) error { posted <- time.Now(); return nil }, func(err error) { t.Error(err) })
		start := time.Now()
		_, _ = pw.Write(make([]byte, 2546))
		if d := (<-posted).Sub(start); d != 0 {
			t.Fatalf("first small write waited %v", d)
		}
	})
}
