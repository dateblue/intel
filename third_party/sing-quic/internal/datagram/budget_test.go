package datagram

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/sagernet/quic-go"
)

func tooLarge(limit int) error {
	return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(limit)}
}

func TestDatagramLearnShrinkAndRecover(t *testing.T) {
	var b Budget
	const header = 20
	payload := bytes.Repeat([]byte("abc"), 440) // 1320 bytes
	check := func(capacity, wantCalls int, wantCeiling int64, wantParts ...int) {
		t.Helper()
		var got bytes.Buffer
		var calls, accepted int
		err := b.Send(header, payload, func(id, total uint8, data []byte) error {
			calls++
			if len(data)+header > capacity {
				return tooLarge(capacity)
			}
			if accepted >= len(wantParts) || int(id) != accepted || int(total) != len(wantParts) || len(data) != wantParts[accepted] {
				t.Fatalf("capacity %d, attempt %d: fragment %d/%d has %d bytes, want parts %v", capacity, b.attempts.Load(), id, total, len(data), wantParts)
			}
			got.Write(data)
			accepted++
			return nil
		})
		if err != nil || calls != wantCalls || accepted != len(wantParts) || !bytes.Equal(got.Bytes(), payload) {
			t.Fatalf("capacity %d: calls %d, want %d, accepted %d, bytes %d, err %v", capacity, calls, wantCalls, accepted, got.Len(), err)
		}
		if limit := b.ceiling.Load(); limit != wantCeiling {
			t.Fatalf("capacity %d: cached ceiling %d, want %d", capacity, limit, wantCeiling)
		}
	}

	check(1210, 3, 1210, 1190, 130) // initial rejection and two fragments
	check(1210, 2, 1210, 1190, 130) // eligible send 1
	check(1190, 3, 1190, 1170, 150) // eligible send 2 learns a smaller ceiling

	// Path capacity recovers, but the sender only learns that on probe 64.
	for range 61 { // eligible sends 3 through 63
		check(1400, 2, 1190, 1170, 150)
	}
	check(1400, 1, 0, 1320) // successful probe clears the cached ceiling
	check(1400, 1, 0, 1320) // subsequent send stays unfragmented
}

func TestDatagramNeverReplayPartial(t *testing.T) {
	var b Budget
	n := 0
	err := b.Send(20, make([]byte, 3500), func(id, total uint8, p []byte) error {
		n++
		if id == 1 {
			return tooLarge(1100)
		}
		return nil
	})
	if err == nil || n != 2 || b.ceiling.Load() != 1100 {
		t.Fatal(err, n, b.ceiling.Load())
	}
	n = 0
	err = b.Send(20, []byte("non-size failure"), func(uint8, uint8, []byte) error { n++; return io.ErrClosedPipe })
	if !errors.Is(err, io.ErrClosedPipe) || n != 1 {
		t.Fatal(n, err)
	}
}

func TestDatagramLimits(t *testing.T) {
	var b Budget
	b.ceiling.Store(21)
	for _, size := range []int{0, 1, 255, 256, 65535} {
		n := 0
		err := b.Send(20, make([]byte, size), func(id, total uint8, p []byte) error {
			if int(id) != n || int(total) != max(1, size) || len(p) > 1 {
				t.Fatal(id, total, len(p))
			}
			n++
			return nil
		})
		if size > 255 {
			if err == nil || n != 0 {
				t.Fatal("wrapped fragment count", err, n)
			}
		} else if err != nil || n != max(1, size) {
			t.Fatal(err, n)
		}
	}
}

func TestDatagramParallelWriters(t *testing.T) {
	var b Budget
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			for range 100 {
				if err := b.Send(23, make([]byte, 1360), func(_, _ uint8, p []byte) error {
					if len(p)+23 > 1200 {
						return tooLarge(1200)
					}
					return nil
				}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	group.Wait()
}
