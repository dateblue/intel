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
	payload := bytes.Repeat([]byte("abc"), 440)
	var calls int
	capacity := 1210
	var got bytes.Buffer
	send := func(id, total uint8, data []byte) error {
		calls++
		if len(data)+header > capacity {
			return tooLarge(capacity)
		}
		if total == 2 && id == 0 && len(data) != capacity-header {
			t.Fatalf("wrong first fragment %d", len(data))
		}
		got.Write(data)
		return nil
	}
	check := func(want int) {
		got.Reset()
		calls = 0
		if err := b.Send(header, payload, send); err != nil || calls != want || !bytes.Equal(got.Bytes(), payload) {
			t.Fatal(err, calls, want, got.Len())
		}
	}
	check(3)
	check(2)
	capacity = 1190
	check(3)
	capacity = 1400
	for range 61 {
		check(2)
	}
	check(1)
	check(1)
	if b.ceiling.Load() != 0 {
		t.Fatal("stale ceiling after probe")
	}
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
