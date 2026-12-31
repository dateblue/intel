//! SB-Rust adapter for bbr::v3. Only TUN -> application data is paced.
//! Keep TCP sequence arithmetic, retransmission and rwnd in smoltcp.
//! Each original data segment owns one sample until fully covered by a
//! cumulative ACK. Delayed ACKs may cover multiple segments or a partial one.
use super::{Controller, Instant, RttEstimator};
use alloc::collections::VecDeque;
use bbr::v3::{Bbr, CongestionState, CwndEvent, DeliveryRate, LossSample, RateSample, Transport};
use core::num::{NonZeroU32, NonZeroU64};

#[path = "departure.rs"]
mod departure;

const MAX_PACKETS: u32 = 512;
const RATE_LIMIT: u64 = 4_000_000_000;

#[derive(Default)]
struct Path {
    now: u64,
    delivered: u64,
    inflight: u32,
    cwnd: u32,
    mss: u32,
    rate: u64,
    next: u64,
    queued: bool,
    srtt: Option<u32>,
    min: Option<u32>,
    state: CongestionState,
    limited: Option<u64>,
    blocked: bool,
    random: u32,
}
impl Path {
    fn eligible(&self) -> u64 {
        let lead = (2_000_000 * self.mss as u64 / self.rate.max(1)).clamp(1000, 10_000);
        self.next.saturating_sub(lead)
    }
}
impl Transport for Path {
    fn now_us(&self) -> u64 {
        self.now
    }
    fn delivered(&self) -> u64 {
        self.delivered
    }
    fn packets_in_flight(&self) -> u32 {
        self.inflight
    }
    fn cwnd(&self) -> u32 {
        self.cwnd
    }
    fn set_cwnd(&mut self, c: u32) {
        self.cwnd = c.clamp(1, MAX_PACKETS)
    }
    fn cwnd_clamp(&self) -> u32 {
        MAX_PACKETS
    }
    fn mss(&self) -> u32 {
        self.mss
    }
    fn pacing_rate(&self) -> u64 {
        self.rate
    }
    fn set_pacing_rate(&mut self, r: u64) {
        self.rate = r.clamp(1, RATE_LIMIT)
    }
    fn max_pacing_rate(&self) -> u64 {
        RATE_LIMIT
    }
    fn next_departure_us(&self) -> u64 {
        self.now.max(self.eligible())
    }
    fn send_quantum(&self, _: Option<u32>) -> u32 {
        // TUN coalesces sub-millisecond departures. Don't let a compressed
        // local ACK train inflate BBR's minimum window without bound.
        (self.rate / (1000 * u64::from(self.mss.max(1)))).clamp(1, 16) as u32
    }
    fn is_cwnd_limited(&self) -> bool {
        self.blocked
    }
    fn srtt_us(&self) -> Option<u32> {
        self.srtt
    }
    fn min_rtt_us(&self) -> Option<u32> {
        self.min
    }
    fn congestion_state(&self) -> CongestionState {
        self.state
    }
    fn is_app_limited(&self) -> bool {
        self.limited.is_some()
    }
    fn mark_app_limited_until(&mut self, d: u64) {
        self.limited = Some(d)
    }
    fn random_below(&mut self, upper: u32) -> u32 {
        // Only randomize probe phase, never used for sequence numbers.
        self.random = self.random.wrapping_mul(1664525).wrapping_add(1013904223);
        ((self.random as u64 * upper as u64) >> 32) as u32
    }
}
struct Sent {
    remaining: usize,
    at: u64,
    first: u64,
    delivered_at: u64,
    delivered: u64,
    flight: u32,
    lost: u32,
    limited: bool,
}

pub(crate) struct Bbr3 {
    model: Bbr,
    path: Path,
    packets: VecDeque<Sent>,
    outstanding: usize,
    delivered_at: u64,
    first: u64,
    lost: u32,
    losses: u32,
    ambiguous: usize,
    rewound: bool,
    rto_progress: bool,
    active: bool,
}

impl core::fmt::Debug for Bbr3 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bbr3")
            .field("cwnd", &self.path.cwnd)
            .field("pacing_Bps", &self.path.rate)
            .finish()
    }
}
fn us(t: Instant) -> u64 {
    t.total_micros().max(0) as u64
}
impl Bbr3 {
    pub(crate) fn new() -> Self {
        Self {
            model: Bbr::new(),
            path: Path {
                mss: 536,
                cwnd: 10,
                ..Path::default()
            },
            packets: VecDeque::new(),
            outstanding: 0,
            first: 0,
            delivered_at: 0,
            lost: 0,
            losses: 0,
            ambiguous: 0,
            rewound: false,
            rto_progress: false,
            active: false,
        }
    }
    fn change(&mut self, state: CongestionState) {
        if self.path.state != state {
            self.model.set_state(&mut self.path, state);
            self.path.state = state;
        }
    }
    fn loss(&mut self, now: Instant, state: CongestionState) {
        if self.packets.is_empty() {
            return;
        }
        self.path.now = us(now);
        self.change(state);
        self.lost = self.lost.saturating_add(1);
        self.losses = self.losses.saturating_add(1);
        let head = self.packets.front().unwrap();
        self.model.on_packet_lost(
            &mut self.path,
            Some(LossSample {
                tx_in_flight: head.flight,
                lost: self.lost.saturating_sub(head.lost),
                packet_count: NonZeroU32::MIN,
                is_app_limited: head.limited,
            }),
        );
        // Karn: don't infer RTT/bandwidth from an ACK covering retransmits.
        self.rewound |= state == CongestionState::Loss;
        self.ambiguous = self.outstanding;
        self.rto_progress = false;
        self.path.next = 0;
        self.path.queued = false;
    }
}
impl Controller for Bbr3 {
    fn reset_flow(&mut self) {
        *self = Self::new();
    }
    fn window(&self) -> usize {
        let p = &self.path;
        if p.state == CongestionState::Loss && !self.rto_progress {
            // smoltcp rewinds its frontier on timeout. Allow the first
            // retransmission even when all original samples are occupied.
            return self.outstanding.min(p.mss as usize).max(1);
        }
        if self.rewound && self.ambiguous != 0 {
            // An ACK of the first retransmission may leave the old ledger
            // above the reduced cwnd. Give already-counted data a bounded
            // window until the pre-timeout frontier has been ACKed.
            return self.ambiguous.min((p.cwnd.clamp(1, 4) * p.mss) as usize);
        }
        if p.inflight >= p.cwnd {
            return 0;
        }
        (p.cwnd * p.mss) as usize
    }
    fn set_mss(&mut self, m: usize) {
        self.path.mss = m.clamp(1, 65535) as u32
    }
    fn on_loss(&mut self, now: Instant, _: usize) {
        self.loss(now, CongestionState::Recovery)
    }
    fn on_rto(&mut self, now: Instant, _: usize) {
        self.loss(now, CongestionState::Loss)
    }
    fn pace_at(&self, now: Instant) -> Option<Instant> {
        // A bounded send quantum absorbs sub-ms timer resolution on TUN.
        let depart = self.path.eligible();
        (depart > us(now)).then(|| Instant::from_micros(depart.min(i64::MAX as u64) as i64))
    }
    fn on_data(&mut self, now: Instant, offset: usize, len: usize, mss: usize, more: bool) {
        if len == 0 {
            return;
        }
        let t = us(now);
        let p = &mut self.path;
        p.now = t;
        if !self.active {
            p.random = (t as u32) ^ 0x5f356495;
            p.mss = p.mss.min(mss.clamp(1, 65535) as u32);
            self.model.init(p);
            self.active = true;
        }
        if self.outstanding == 0 {
            self.delivered_at = t;
            self.first = t;
            self.model.cwnd_event(p, CwndEvent::TxStart);
            // BBR must see the preceding app-limited pause at TxStart.
            // Don't tag a new flight with a fully ACKed previous tail.
            p.limited = departure::drain_limit(p.delivered, p.limited);
        }
        // Charge retransmissions too, without counting their bytes twice.
        let spacing = (len as u64 * 1_000_000).div_ceil(p.rate.max(1));
        p.next = departure::deadline(t, p.next, p.queued && self.outstanding != 0, spacing);
        p.queued = more;
        let end = offset.saturating_add(len);
        if end <= self.outstanding {
            return;
        }
        let new = end - self.outstanding;
        self.outstanding = end;
        if p.inflight >= MAX_PACKETS {
            // Defensive bound for a resegmented retransmission at the cap.
            if let Some(last) = self.packets.back_mut() {
                last.remaining += new
            }
            return;
        }
        if !more && p.inflight + 1 < p.cwnd {
            p.limited = Some(p.delivered + p.inflight as u64 + 1);
        }
        p.inflight += 1;
        p.blocked |= more && (p.inflight >= p.cwnd || end >= (p.mss * p.cwnd) as usize);
        self.packets.push_back(Sent {
            remaining: new,
            at: t,
            first: self.first,
            delivered_at: self.delivered_at,
            delivered: p.delivered,
            flight: p.inflight,
            lost: self.lost,
            limited: p.is_app_limited(),
        });
    }
    fn on_ack(&mut self, now: Instant, len: usize, _flight: usize, rtt: &RttEstimator) {
        // smoltcp cancels ambiguous samples on retransmit. Only take a
        // measured handshake RTT, never the initial RTO or a VPS RTT.
        if !self.active && len == 0 && rtt.have_measurement && self.path.srtt.is_none() {
            let sample = rtt.srtt.max(1).saturating_mul(1000);
            self.path.srtt = Some(sample);
            self.path.min = Some(sample);
        }
        if len == 0 || self.outstanding == 0 {
            return;
        }
        let t = us(now);
        let was_lost = self.ambiguous > 0;
        self.ambiguous = self.ambiguous.saturating_sub(len);
        if self.ambiguous == 0 {
            self.rewound = false;
        }
        let mut n = len.min(self.outstanding);
        self.outstanding -= n;
        let mut last = None;
        let mut count = 0;
        while n > 0 {
            let Some(front) = self.packets.front_mut() else {
                break;
            };
            if n < front.remaining {
                front.remaining -= n;
                break;
            }
            n -= front.remaining;
            last = self.packets.pop_front();
            count += 1;
        }
        self.path.now = t;
        if self.ambiguous == 0 {
            self.change(CongestionState::Open)
        } else if self.rewound {
            // Partial progress allows bounded retransmission, not a new
            // startup sample while the pre-RTO sequence space is unresolved.
            self.rto_progress = true;
        }
        let Some(s) = last else { return };
        let p = &mut self.path;
        let prior = p.inflight;
        p.inflight = p.inflight.saturating_sub(count);
        p.delivered += count as u64;
        if p.limited.is_some_and(|d| p.delivered > d) {
            p.limited = None
        }
        let rtt = t.saturating_sub(s.at);
        let rtt_us = (!was_lost && rtt != 0 && rtt < u32::MAX as u64).then_some(rtt as u32);
        if let Some(r) = rtt_us {
            p.min = Some(p.min.map_or(r, |old| old.min(r)));
            p.srtt = Some(
                p.srtt
                    .map_or(r, |old| ((7 * old as u64 + r as u64) / 8) as u32),
            );
        }
        let span = t
            .saturating_sub(s.delivered_at)
            .max(s.at.saturating_sub(s.first));
        let delivery = NonZeroU64::new(span)
            .filter(|_| !was_lost && span >= u64::from(p.min.unwrap_or(0)))
            .map(|interval_us| DeliveryRate {
                delivered: (p.delivered - s.delivered).min(u32::MAX as u64) as u32,
                interval_us,
                prior_delivered: s.delivered,
            });
        self.first = s.at;
        self.delivered_at = t;
        let sample = RateSample {
            delivery,
            rtt_us,
            newly_acked: count,
            newly_lost: core::mem::take(&mut self.losses),
            prior_in_flight: prior,
            tx_in_flight: s.flight,
            lost: self.lost.saturating_sub(s.lost),
            is_app_limited: s.limited,
            // A cumulative ACK of a full train is not itself evidence of
            // delayed ACK. Flag plausible tail delays on a small flight.
            is_ack_delayed: prior <= 2
                && p.inflight == 0
                && rtt_us
                    .zip(p.min)
                    .is_some_and(|(r, base)| r > base.saturating_add(4_000)),
            ..Default::default()
        };
        self.model.update(p, &sample);
        p.blocked = false;
    }
}
