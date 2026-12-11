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

// The pipe is closed by the owning session on cancellation. No new payloads
// are queued after a cancelled semaphore wait; in particular, a full batch
// cannot spin indefinitely with zero remaining room (R2 cancellation bug).
func cdnBatchUploads(ctx context.Context, reader io.Reader, send func(uint64, []byte) error, fail func(error)) {
	chunks := make(chan []byte)
	consumed := make(chan struct{})
	go cdnReadChunks(ctx, reader, chunks, consumed)
	sem := make(chan struct{}, cdnInflight)
	var seq uint64
	var batch []byte
	tick := time.NewTicker(cdnPacketInterval)
	defer tick.Stop()
	flush := func() bool {
		if ctx.Err() != nil {
			return false
		}
		if len(batch) == 0 {
			return true
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return false
		}
		if ctx.Err() != nil {
			<-sem
			return false
		}
		payload, number := batch, seq
		seq++
		batch = nil
		go func() {
			defer func() { <-sem }()
			if err := send(number, payload); err != nil {
				fail(err)
			}
		}()
		return true
	}
	for {
		select {
		case <-ctx.Done():
			return
		case data, open := <-chunks:
			if !open {
				flush()
				return
			}
			for len(data) > 0 {
				room := cdnPacketMax - len(batch)
				n := min(len(data), room)
				batch = append(batch, data[:n]...)
				data = data[n:]
				if len(batch) == cdnPacketMax && !flush() {
					return
				}
			}
			select {
			case consumed <- struct{}{}:
			case <-ctx.Done():
				return
			}
		case <-tick.C:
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
