// SagerNet QUIC adapter, 2026-12-19. See LICENSE and LICENSE.bbr3.
package bbr

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

func TestSagerNetBatchedDelivery(t *testing.T) {
	c := New(1200).(*controller)
	c.SetRTTStatsProvider(testRTT{rtt: 50 * time.Millisecond})
	now := monotime.Now()
	if !c.TimeUntilSend(0).IsZero() || !c.HasPacingBudget(now) {
		t.Fatal("bad initial pacing")
	}
	for i := range 4 {
		c.OnPacketSent(now, congestion.ByteCount(i)*1200, congestion.PacketNumber(i+1), 1200, true)
	}
	ack := now.Add(50 * time.Millisecond)
	c.OnPacketAcked(1, 1200, 4800, ack)
	c.OnCongestionEventEx(4800, ack, []congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}}, nil)
	if c.sampler.TotalBytesAcked() != 1200 {
		t.Fatal("ACK counted twice")
	}
	c.OnPacketNeutered(2)
	c.OnPacketsLost(4)
	if c.sampler.connectionStateMap.FirstPacket() != 4 || c.sampler.TotalBytesLost() != 0 {
		t.Fatal("stale sample or invented loss")
	}
	c.OnPacketsLost(5)
	if !c.sampler.connectionStateMap.IsEmpty() {
		t.Fatal("sample leaked")
	}
	c.OnAppLimited(0)
	if !c.sampler.IsAppLimited() {
		t.Fatal("app limit not reported")
	}
}
