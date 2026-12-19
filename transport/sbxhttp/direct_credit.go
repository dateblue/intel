package sbxhttp

import "time"

const (
	directBaseCredit  = 4 << 20 // Go 1.27 client stream default
	directMaxCredit   = 16 << 20
	directExtraBudget = 24 << 20 // per outbound, above normal stream credit
)

// Protected by Client.mu. Never alter SETTINGS in a live stream or probe
// with additional traffic. Forget hints on an interface change or inactivity.
type directCredit struct {
	epoch uint64
	until time.Time
	next  int
	extra int
}

type directSample struct {
	owner  *Client
	epoch  uint64
	window int
	// Written before publication of the response, then owned by Read.
	headers time.Duration
	start   time.Time
	bytes   int
}

func (c *Client) reserveWindow(conn *clientConn, now time.Time) int {
	if c.directWindow > 0 {
		return c.directWindow
	}
	h := &c.credit
	window := directBaseCredit
	if now.Before(h.until) && h.next > window && h.extra+h.next-window <= directExtraBudget {
		window = h.next
		h.extra += window - directBaseCredit
	}
	conn.sample = directSample{owner: c, epoch: h.epoch, window: window}
	if window == directBaseCredit {
		return 0
	}
	return window
}

// A response time includes server work and is only a hint, not a measured
// path RTT. Require two windows of actual downlink bytes in <= 3 header
// times. A delayed first payload or a small transfer cannot train the hint.
func (s *directSample) received(n int) {
	if s.owner == nil || s.start.IsZero() {
		return
	}
	s.bytes += n
	if s.bytes < 2*s.window {
		return
	}
	now := time.Now()
	elapsed := now.Sub(s.start)
	s.start = time.Time{}
	if s.headers < time.Millisecond || s.headers > 250*time.Millisecond || elapsed <= 0 || elapsed > 3*s.headers {
		return
	}
	c := s.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	h := &c.credit
	if s.epoch != h.epoch || c.closed.Load() {
		return
	}
	next := min(2*s.window, directMaxCredit)
	if now.Before(h.until) && next < h.next {
		return
	}
	h.next = next
	h.until = now.Add(2 * time.Minute)
}
