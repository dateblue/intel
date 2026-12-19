// SagerNet QUIC adapter, 2026-12-19. See LICENSE, LICENSE.bbr3 and README.md.
package bbr

import (
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// Keep SagerNet's monotonic epoch in the pacing loop. ToTime and FromTime
// preserve the monotonic component, including the zero (send now) sentinel.
type controller struct{ *bbrSender }

var _ congestion.CongestionControlEx = (*controller)(nil)

func New(size congestion.ByteCount) congestion.CongestionControlEx {
	return &controller{NewBBRv3Sender(DefaultClock{}, size)}
}

func (c *controller) TimeUntilSend(inFlight congestion.ByteCount) monotime.Time {
	return monotime.FromTime(c.bbrSender.TimeUntilSend(inFlight))
}

func (c *controller) HasPacingBudget(now monotime.Time) bool {
	return c.bbrSender.HasPacingBudget(now.ToTime())
}

func (c *controller) OnPacketSent(now monotime.Time, inFlight congestion.ByteCount, number congestion.PacketNumber, size congestion.ByteCount, retransmittable bool) {
	c.bbrSender.OnPacketSent(now.ToTime(), inFlight, number, size, retransmittable)
}

// ACKs are processed once in OnCongestionEventEx. PTO is not a TCP RTO.
func (*controller) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (*controller) OnRetransmissionTimeout(bool) {}

func (c *controller) OnCongestionEventEx(inFlight congestion.ByteCount, now monotime.Time, acked []congestion.AckedPacketInfo, lost []congestion.LostPacketInfo) {
	c.bbrSender.OnCongestionEventEx(inFlight, now.ToTime(), acked, lost)
}

func (c *controller) OnAppLimited(inFlight congestion.ByteCount) {
	if inFlight < c.congestionWindow {
		c.OnApplicationLimited()
	}
}

func (c *controller) OnPacketNeutered(number congestion.PacketNumber) {
	size := c.sampler.OnPacketNeutered(number)
	c.bytesInFlight = max(0, c.bytesInFlight-size)
}

// This is the least outstanding packet, not another loss event. Retire
// unreported samples (including MTU probes) without recording loss twice.
// The next delivery batch carries the transport's authoritative flight size.
func (c *controller) OnPacketsLost(first congestion.PacketNumber) {
	q := c.sampler.connectionStateMap
	for !q.IsEmpty() && q.FirstPacket() < first {
		if !q.Remove(q.FirstPacket(), nil) {
			break
		}
	}
}
