// Package datagram keeps path-size feedback local to one UDP association.
package datagram

import (
	"errors"
	"sync/atomic"

	"github.com/sagernet/quic-go"
)

// Only a real application datagram can probe for more room. Oversized
// messages use conservative fragments, never synthetic network traffic.
const (
	initial  = 1200 - 3
	maxProbe = 1452
)

type Budget struct {
	ceiling  atomic.Int64
	attempts atomic.Uint32
}

// Send splits only after accounting for the complete first-fragment header.
// The TUIC continuation header is smaller. HY2 repeats the full header.
// SendDatagram rejects an oversized datagram *before* enqueue and reports
// the usable payload, with QUIC overhead already deducted. Retry exactly
// once in that case and never resend a partially accepted fragment set.
func (b *Budget) Send(header int, payload []byte, send func(id, total uint8, data []byte) error) error {
	size := header + len(payload)
	known := b.ceiling.Load()
	limit := int(known)
	if limit == 0 {
		limit = initial
		if size <= maxProbe {
			limit = maxProbe
		}
	} else if size > limit && size <= maxProbe && b.attempts.Add(1)%64 == 0 {
		limit = maxProbe
	}
	for attempt := 0; ; attempt++ {
		count := 1
		room := limit - header
		if size > limit {
			if room <= 0 || len(payload) > 255*room {
				return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(max(0, room) * 255)}
			}
			count = (len(payload) + room - 1) / room
		}
		for id := 0; id < count; id++ {
			data := payload
			if count > 1 {
				data = payload[id*room : min(len(payload), (id+1)*room)]
			}
			err := send(uint8(id), uint8(count), data)
			if err == nil {
				if id+1 == count {
					// A successful re-probe removes the stale ceiling. A CAS
					// cannot accidentally erase a different path's update.
					if count == 1 && known > 0 && int64(size) > known && attempt == 0 {
						b.ceiling.CompareAndSwap(known, 0)
					}
					return nil
				}
				continue
			}
			var large *quic.DatagramTooLargeError
			if !errors.As(err, &large) || large.MaxDatagramPayloadSize <= int64(header) ||
				large.MaxDatagramPayloadSize >= int64(header+len(data)) {
				return err
			}
			b.ceiling.Store(large.MaxDatagramPayloadSize)
			if id != 0 || attempt != 0 {
				return err
			}
			limit = int(large.MaxDatagramPayloadSize)
			break
		}
	}
}
