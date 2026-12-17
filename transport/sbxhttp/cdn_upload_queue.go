package sbxhttp

import (
	"context"
	"io"
	"sync/atomic"
	"time"
)

const (
	cdnPacketMax      = 128 * 1024
	cdnInflight       = 8
	cdnPacketInterval = 10 * time.Millisecond
	cdnReadChunkSize  = 64 * 1024
	// These limit concurrent request-body reads, not the pending reorder map.
	cdnServerBodyLimit  = 256
	cdnSessionBodyLimit = 16
)

// A single reusable staging buffer. Ownership is returned only after the
// assembler has copied the chunk; the POST payload is a separate immutable
// batch, retained until its final acknowledgement or failure.
func cdnReadChunks(ctx context.Context, reader io.Reader, chunks chan<- []byte, consumed <-chan struct{}) {
	defer close(chunks)
	buffer := make([]byte, cdnReadChunkSize)
	for ctx.Err() == nil {
		n, err := reader.Read(buffer)
		if n > 0 {
			select {
			case chunks <- buffer[:n]:
			case <-ctx.Done():
				return
			}
			select {
			case <-consumed:
			case <-ctx.Done():
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// The server accepts a packet as soon as it is buffered, possibly well
// before its predecessors arrive. Limiting active POSTs alone therefore
// cannot prevent the sender from overrunning the reorder window. Bound
// sequence distance as well, leaving half the origin window for packets
// already acknowledged but still waiting for the application to read.
const cdnSendWindow = cdnPacketWindow / 2

type cdnUploadResult struct {
	seq uint64
	err error
}

func cdnBatchUploads(ctx context.Context, reader io.Reader, send func(uint64, []byte) error, fail func(error)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	chunks := make(chan []byte)
	consumed := make(chan struct{})
	go cdnReadChunks(ctx, reader, chunks, consumed)

	// The assembler alone owns all sequence and completion state. Even on
	// shutdown every sender has a slot for its result.
	results := make(chan cdnUploadResult, cdnInflight)
	var acked [cdnSendWindow]bool
	var seq, first uint64
	var active int
	complete := func(r cdnUploadResult) bool {
		active--
		if r.err != nil {
			if ctx.Err() == nil {
				fail(r.err)
			}
			return false
		}
		acked[r.seq%cdnSendWindow] = true
		for first != seq && acked[first%cdnSendWindow] {
			acked[first%cdnSendWindow] = false
			first++
		}
		return true
	}
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case r := <-results:
			return complete(r)
		}
	}

	// No periodic wakeups for an idle session. Arm the coalescing timer
	// once per partial batch and never extend it on subsequent writes.
	var batch []byte
	var timer *time.Timer
	var tick <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		if tick != nil {
			timer.Stop()
			tick = nil
		}
		for active == cdnInflight || seq-first >= cdnSendWindow {
			if !wait() {
				return false
			}
		}
		if ctx.Err() != nil {
			return false
		}
		payload, number := batch, seq
		seq++
		active++
		batch = nil
		go func() {
			results <- cdnUploadResult{number, send(number, payload)}
		}()
		return true
	}

	for {
		select {
		case <-ctx.Done():
			return
		case r := <-results:
			if !complete(r) {
				return
			}
		case data, open := <-chunks:
			if !open {
				if flush() {
					for active > 0 {
						if !wait() {
							return
						}
					}
				}
				return
			}
			for len(data) > 0 {
				n := min(len(data), cdnPacketMax-len(batch))
				// Avoid repeated slice growth for bulk writes without
				// reserving 128 KiB for every tiny, isolated request.
				if cap(batch) < len(batch)+n && len(batch)+n >= cdnReadChunkSize/2 {
					next := make([]byte, len(batch), cdnPacketMax)
					copy(next, batch)
					batch = next
				}
				batch = append(batch, data[:n]...)
				data = data[n:]
				// The first small write carries the encryption hello.
				// Its peer must reply before more data can be written.
				if len(batch) == cdnPacketMax || (seq == 0 && len(batch) <= 16*1024) {
					if !flush() {
						return
					}
				} else if tick == nil {
					if timer == nil {
						timer = time.NewTimer(cdnPacketInterval)
					} else {
						timer.Reset(cdnPacketInterval)
					}
					tick = timer.C
				}
			}
			select {
			case consumed <- struct{}{}:
			case <-ctx.Done():
				return
			}
		case <-tick:
			if !flush() {
				return
			}
		}
	}
}

// Non-blocking admission avoids allocating a body for every simultaneous POST.
// A rejected request can be retried using the existing 503 handling.
type cdnBodyLimiter struct{ active atomic.Int32 }

func (l *cdnBodyLimiter) acquire(limit int32) bool {
	for {
		n := l.active.Load()
		if n >= limit {
			return false
		}
		if l.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}
func (l *cdnBodyLimiter) release() { l.active.Add(-1) }
