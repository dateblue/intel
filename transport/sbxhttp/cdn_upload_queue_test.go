package sbxhttp

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCDNUploadQueuePayloadAndOrder(t *testing.T) {
	input := make([]byte, 19*cdnPacketMax+777)
	for i := range input {
		input[i] = byte(i*31 + i/123)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type packet struct {
		seq  uint64
		data []byte
	}
	out := make(chan packet, 128)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cdnBatchUploads(ctx, bytes.NewReader(input), func(seq uint64, data []byte) error {
			// Concurrent callbacks intentionally keep their original slice alive.
			select {
			case out <- packet{seq, data}:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}, func(err error) { t.Error(err) })
	}()
	packets := map[uint64][]byte{}
	var count int
	for count < len(input) {
		select {
		case p := <-out:
			if len(p.data) == 0 || len(p.data) > cdnPacketMax {
				t.Fatalf("invalid packet len %d", len(p.data))
			}
			if _, exists := packets[p.seq]; exists {
				t.Fatalf("duplicate seq %d", p.seq)
			}
			packets[p.seq] = p.data
			count += len(p.data)
		case <-ctx.Done():
			t.Fatal("upload stalled")
		}
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("queue did not exit")
	}
	var restored []byte
	for i := 0; i < len(packets); i++ {
		restored = append(restored, packets[uint64(i)]...)
	}
	if !bytes.Equal(input, restored) {
		t.Fatal("payload changed or reordered")
	}
}

type cdnShortChunkReader struct{ io.Reader }

func (r cdnShortChunkReader) Read(p []byte) (int, error) {
	return r.Reader.Read(p[:min(len(p), 47001)])
}

func TestCDNUploadQueueCancelAtFullWindow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, cdnInflight)
	done := make(chan struct{})
	var completed atomic.Int32
	go func() {
		defer close(done)
		cdnBatchUploads(ctx, cdnShortChunkReader{bytes.NewReader(make([]byte, cdnPacketMax*(cdnInflight+5)))}, func(_ uint64, _ []byte) error {
			started <- struct{}{}
			<-ctx.Done()
			completed.Add(1)
			return ctx.Err()
		}, func(error) {})
	}()
	for i := 0; i < cdnInflight; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("window did not fill")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled full window stalled")
	}
	deadline := time.Now().Add(time.Second)
	for completed.Load() < cdnInflight && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if completed.Load() != cdnInflight {
		t.Fatalf("completed %d", completed.Load())
	}
}

func TestCDNBodyLimiterConcurrent(t *testing.T) {
	var l cdnBodyLimiter
	var acquired atomic.Int32
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			if l.acquire(cdnSessionBodyLimit) {
				acquired.Add(1)
			}
		}()
	}
	close(gate)
	wg.Wait()
	if got := acquired.Load(); got != cdnSessionBodyLimit {
		t.Fatalf("admitted %d", got)
	}
	if l.acquire(cdnSessionBodyLimit) {
		t.Fatal("over limit")
	}
	for i := 0; i < cdnSessionBodyLimit; i++ {
		l.release()
	}
	if !l.acquire(cdnSessionBodyLimit) {
		t.Fatal("slot leaked")
	}
	l.release()
}
