//! Per physical TCP connection, never a peer-wide throttle. Only samples
//! from H2 before destination traffic (HEADERS) and active PINGs count.
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Quality {
    serial: usize,
    low: Option<(usize, Instant)>,
    suspect: Option<Instant>,
    until: Option<Instant>,
}

impl Quality {
    pub(super) fn ping(&mut self, (serial, ms): (usize, usize), now: Instant) {
        if serial != 0 && serial != self.serial {
            self.serial = serial;
            self.observe(ms, now);
        }
    }
    pub(super) fn observe(&mut self, ms: usize, now: Instant) {
        let ms = ms.clamp(1, 60_000);
        let Some(base) = self.recent_rtt(now) else {
            self.low = Some((ms, now));
            self.suspect = None;
            self.until = None;
            return;
        };
        if ms < base {
            self.low = Some((ms, now));
        }
        if ms <= (2 * base + 50).max(100) {
            self.suspect = None;
            self.until = None;
            return;
        }
        // Ten POSTs delayed in the same scheduler turn are a single event.
        let dt = self.suspect.map(|at| now.saturating_duration_since(at));
        if ms > (4 * base + 100).max(300)
            || dt.is_some_and(|d| (Duration::from_millis(80)..Duration::from_secs(3)).contains(&d))
        {
            self.until = Some(now + Duration::from_millis((base * 8).clamp(900, 4000) as u64));
            self.suspect = None;
        } else if dt.is_none_or(|d| d >= Duration::from_secs(3)) {
            self.suspect = Some(now);
        }
    }
    pub(super) fn recent_rtt(&self, now: Instant) -> Option<usize> {
        self.low
            .filter(|&(_, at)| now.saturating_duration_since(at) < Duration::from_secs(60))
            .map(|(ms, _)| ms)
    }
    // Cover normal edge and origin jitter before abandoning a stale idle
    // socket. An absent, slow or expired sample keeps the old ceiling.
    pub(super) fn idle_cdn_budget(&self, now: Instant) -> Duration {
        let ms = self.recent_rtt(now).map_or(3000, |rtt| (4 * rtt + 200).clamp(1000, 3000));
        Duration::from_millis(ms as u64)
    }
    pub(super) fn impaired(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }
}

// Keep small requests cheap, split a burst while HEADERS are still pending.
// A soft width is not a number of preconnected or permanent sockets.
pub(super) const FLOWS: usize = 8;
pub(super) const MAX_GROUPS: usize = 8;
pub(super) const TCP_WIDTH: usize = 4;
// Reserve capacity for interactive requests during concurrent bulk transfers.
// A fresh isolate becomes eligible for sharing before another is opened.
pub(super) const BUSY_WIDTH: usize = 6;
pub(super) const UDP_WIDTH: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Health {
    Warm,
    Opening,
    Cold,
    Delayed,
    Stalled,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Load {
    pub(super) active: usize,
    pub(super) health: Health,
    pub(super) bulk: u8,
}

impl Load {
    pub(super) fn avoid(self) -> bool {
        // Keep a previously delayed socket below a healthy sibling in
        // score(), but a completed request cannot still be queuing work.
        // A single sequential flow should not pay another handshake for it.
        self.health == Health::Stalled
            || (self.active > 0 && (self.health == Health::Delayed || self.bulk != 0))
    }

    // Reservation count includes incomplete TLS handshakes. An opening
    // carrier can thus win over a packed one even for a simultaneous burst.
    pub(super) fn score(self) -> (bool, bool, bool, bool, usize, u8) {
        (
            self.health == Health::Stalled,
            self.health == Health::Delayed,
            self.active > 0 && self.bulk != 0,
            self.active >= 2,
            self.active + usize::from(self.health != Health::Warm),
            self.bulk.count_ones() as u8,
        )
    }

    // Two concurrent H2 requests need not queue behind the same incomplete
    // handshake. Share ready transports normally. Respect a learned limit.
    pub(super) fn spread_opening(self, count: usize, budget: usize) -> bool {
        count < budget.min(TCP_WIDTH)
            && self.active == 1
            && matches!(self.health, Health::Opening | Health::Cold)
    }

    pub(super) fn grow(self, count: usize, udp: bool) -> bool {
        let width = if udp {
            UDP_WIDTH
        } else if self.avoid() {
            BUSY_WIDTH
        } else {
            TCP_WIDTH
        };
        count < width && (self.active >= 2 || self.avoid())
    }

    // The path budget is a ceiling. A busy sibling does not make this
    // interactive connection busy. Feed it before paying for another dial.
    pub(super) fn grow_with_budget(self, count: usize, udp: bool, budget: usize) -> bool {
        count < budget && (self.grow(count, udp) || (!udp && self.avoid()))
    }
}

pub(super) fn wait_budget(rtt: Option<usize>, queued: usize, recent: bool) -> Duration {
    // Only after the soft-width pool is completely full. Give very short
    // transfers a chance to finish but never hold the next request for an RTT.
    let base = (rtt.unwrap_or(50) / 2).clamp(10, 60);
    Duration::from_millis(if queued >= 4 {
        8
    } else if recent {
        base + 8
    } else {
        base
    } as u64)
}
