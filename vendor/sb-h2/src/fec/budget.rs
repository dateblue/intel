//! One directional shaper per authenticated XMUX bundle. The clock is shared
//! across POSTs and covers all lanes. It never replaces TCP's own cwnd.
//! Reports cover cumulative bytes delivered by assemble() and, if negotiated,
//! relative arrival time and local hold duration.
//! No peer can advertise a desired rate or grant credit for unsent bytes.
use super::{
    HEADER, stats,
    timing::{Direction, Evidence},
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep_until};

const SAMPLE: Duration = Duration::from_millis(48);
const FRESH: Duration = Duration::from_millis(900);
const HOLD: Duration = Duration::from_millis(550);
const HEAD: usize = 96 * 1024;
// A new flow may advance a small first write, but shares the allowance
// with every sibling. Replenish from delivered bytes, never from new opens.
pub(super) const FIRST: usize = 8 * 1024;
const FIRST_POOL: usize = FIRST * 2;
const MIN_RATE: u64 = 128 * 1024; // floor on this optional shaper, not a reservation
const MAX_RATE: u64 = 2 * 1024 * 1024 * 1024;

// Shared by all sibling POSTs. Memory is optional recovery history only:
// refusing a reservation must never block ordinary data, FIN or control.
const HISTORY_LIMIT: usize = 4 * 1024 * 1024;
pub struct Budget(Arc<Mutex<Model>>, bool, Arc<Semaphore>);
impl Default for Budget {
    fn default() -> Self {
        Self(
            Default::default(),
            false,
            Arc::new(Semaphore::new(HISTORY_LIMIT)),
        )
    }
}
impl Budget {
    pub fn for_post(&self, timed: bool) -> Arc<Self> {
        Arc::new(Self(self.0.clone(), timed, self.2.clone()))
    }
    pub fn congested(&self) -> bool {
        self.0.lock().unwrap().congested(Instant::now())
    }
}

struct Model {
    last: Option<Instant>,
    start: Option<Instant>,
    bytes: u64,
    rate: u64,
    sampled_at: Option<Instant>,
    recent: [u64; 3],
    queue_high: bool,
    floor: Option<(Duration, Instant)>,
    rising: u8,
    drain: Option<Instant>,
    confirmed_until: Option<Instant>,
    clock: Option<Instant>,
    credit: usize,
    first_credit: usize,
    last_data: Option<Instant>,
    traced_wait: bool,
    reverse_until: Option<Instant>,
    skip_sample: bool,
    forward_seen: bool,
}
impl Default for Model {
    fn default() -> Self {
        Self {
            last: None,
            start: None,
            bytes: 0,
            rate: 0,
            sampled_at: None,
            recent: [0; 3],
            queue_high: false,
            floor: None,
            rising: 0,
            drain: None,
            confirmed_until: None,
            clock: None,
            credit: HEAD,
            first_credit: FIRST_POOL,
            last_data: None,
            traced_wait: false,
            reverse_until: None,
            skip_sample: false,
            forward_seen: false,
        }
    }
}
impl Model {
    fn congested(&self, now: Instant) -> bool {
        self.drain.is_some_and(|t| t > now)
    }
    fn pressure(&mut self, now: Instant) {
        self.confirmed_until = Some(now + HOLD);
        self.arm(now);
    }
    fn cancel_indirect(&mut self, now: Instant) {
        // An RTT alarm may have preceded the first directional sample.
        // Remove just that hold. Never forgive a real two-writer stall.
        self.drain = self.confirmed_until.filter(|t| *t > now);
        if self.drain.is_none() {
            self.clock = None;
            self.queue_high = false;
        }
    }
    fn arm(&mut self, now: Instant) {
        if !self.congested(now) {
            stats::pressure();
            if std::env::var_os("SB_TEST_TRACE").is_some() {
                eprintln!("SB-CC shared backoff rate={}", self.rate);
            }
        }
        self.drain = Some(now + HOLD);
        self.credit = 0;
    }
    #[cfg(test)]
    fn delivered(&mut self, now: Instant, n: u64, lag: Duration) {
        self.observe(now, n, lag, Evidence::Unknown)
    }
    fn reverse_only(&self, now: Instant) -> bool {
        self.reverse_until.is_some_and(|t| now < t)
    }
    fn observe(&mut self, now: Instant, n: u64, lag: Duration, evidence: Evidence) {
        if self
            .last
            .is_none_or(|t| now.saturating_duration_since(t) > FRESH)
        {
            self.start = Some(now);
            self.bytes = 0;
            self.rate = 0;
            self.sampled_at = None;
            self.recent.fill(0);
            self.queue_high = false;
            self.clock = None;
            self.floor = None;
            self.first_credit = FIRST_POOL;
            self.rising = 0;
            self.last = Some(now);
            self.reverse_until = None;
            self.skip_sample = false;
            self.forward_seen = false;
            // The first report may cover a long pre-activation interval.
            return;
        }
        self.last = Some(now);
        self.first_credit = self
            .first_credit
            .saturating_add((n / 16).min(FIRST_POOL as u64) as usize)
            .min(FIRST_POOL);
        match evidence {
            Evidence::Return => {
                stats::reverse();
                if !self.forward_seen {
                    self.reverse_until = Some(now + SAMPLE * 4);
                    self.cancel_indirect(now);
                }
                self.skip_sample = true;
            }
            Evidence::Forward => {
                stats::forward();
                self.reverse_until = None;
                self.forward_seen = true;
            }
            Evidence::Consumer => {
                stats::busy();
                if !self.forward_seen {
                    self.cancel_indirect(now);
                }
                self.skip_sample = true;
            }
            _ => {}
        }
        let base = self.floor.get_or_insert((lag, now));
        if lag < base.0 || now.saturating_duration_since(base.1) > Duration::from_secs(15) {
            *base = (lag, now);
        }
        let minimum = base.0;
        let excess = lag.saturating_sub(minimum);
        self.bytes = self.bytes.saturating_add(n);
        let elapsed = now.saturating_duration_since(self.start.unwrap_or(now));
        if elapsed < SAMPLE {
            return;
        }
        let raw = (self.bytes.saturating_mul(1_000_000) / elapsed.as_micros().max(1) as u64)
            .min(MAX_RATE);
        // A short, application-limited response must not lower the cap for
        // other streams. Reject sparse reports and reset after silence.
        // A missing control report or an application pause says nothing
        // about available capacity. Never divide the next burst by an outage.
        let bulk = self.bytes >= 32 * 1024 && elapsed <= SAMPLE * 4;
        self.start = Some(now);
        self.bytes = 0;
        // Never use a compressed or delayed feedback burst to infer a new
        // delivery rate. Corroborated forward pressure wins over a reverse
        // hint from a sibling. A hold cannot create or extend itself.
        let forward = std::mem::take(&mut self.forward_seen);
        let contaminated = std::mem::take(&mut self.skip_sample);
        if !bulk || (!forward && (contaminated || self.reverse_only(now))) {
            self.rising = 0;
            return;
        }
        if self
            .sampled_at
            .is_none_or(|t| now.saturating_duration_since(t) > FRESH)
        {
            self.rate = 0;
            self.recent.fill(0);
            self.clock = None;
            self.rising = 0;
        }
        self.sampled_at = Some(now);
        self.recent.rotate_right(1);
        self.recent[0] = raw;
        self.queue_high = forward || excess > Duration::from_millis(32).max(minimum / 2);
        let growing = self.queue_high && self.rate > 0 && raw <= self.rate * 11 / 10;
        self.rising = if growing {
            self.rising.saturating_add(1)
        } else {
            0
        };
        if self.rate == 0 && std::env::var_os("SB_TEST_TRACE").is_some() {
            eprintln!("SB-CC sampled rate={raw}");
        }
        self.rate = if self.rate == 0 {
            raw
        } else if raw > self.rate {
            (self.rate + raw) / 2
        } else {
            (self.rate * 3 + raw) / 4
        };
        if self.rising >= 2 {
            self.pressure(now);
            self.rising = 0;
        }
        stats::sample();
    }
    // Return the current shared serialization deadline. Burst only enough
    // for timer granularity. FIN, fault recovery and control never wait.
    fn pacing(&self, now: Instant) -> bool {
        self.congested(now)
            && self.rate > 0
            && self
                .sampled_at
                .is_some_and(|t| now.saturating_duration_since(t) <= FRESH)
    }
    fn charge(&mut self, now: Instant, bytes: usize) -> Option<Instant> {
        if !self.pacing(now) {
            self.clock = None;
            return None;
        }
        // Small probing margin, decays automatically after HOLD. Use only
        // measured delivery, never summed TCP writes or a user-supplied cap.
        // While queues are high use the smoothed estimate. Once they
        // drain, probe against a short delivery maximum so a paced sender
        // cannot trap itself at the rate of a single slow application.
        let rate = if self.queue_high {
            self.rate * 105 / 100
        } else {
            let peak = self.recent.into_iter().max().unwrap_or(0);
            self.rate.max(peak.min(self.rate * 3 / 2)) * 110 / 100
        }
        .clamp(MIN_RATE, MAX_RATE);
        let quantum = Duration::from_micros((bytes as u64 * 1_000_000).div_ceil(rate));
        let ready = self.clock.unwrap_or(now).max(now);
        // Bound accumulated debt if multiple uploads race with a rate drop.
        self.clock = Some((ready + quantum).min(now + HOLD));
        if ready.saturating_duration_since(now) < Duration::from_millis(2) {
            return None;
        }
        if !self.traced_wait {
            self.traced_wait = true;
            if std::env::var_os("SB_TEST_TRACE").is_some() {
                eprintln!("SB-CC paced");
            }
        }
        Some(ready)
    }
    fn permit(&mut self, now: Instant, n: usize, protect: bool, wants: bool) -> bool {
        let cold = self
            .last_data
            .is_none_or(|t| now.saturating_duration_since(t) > FRESH);
        self.last_data = Some(now);
        if self.congested(now) {
            return false;
        }
        // Only one initial redundancy burst across all competing streams.
        // Isolated confirmed recovery can protect full rate. Otherwise earn
        // one extra byte per 16 useful bytes, up to one burst in reserve.
        if cold {
            self.credit = HEAD
        }
        self.credit = (self.credit + n / 16).min(HEAD);
        if !wants {
            return false;
        }
        let cost = n.div_ceil(2);
        if !protect && self.credit < cost {
            return false;
        }
        self.credit = self.credit.saturating_sub(cost);
        true
    }
}

#[derive(Default)]
struct Ledger {
    sent: u64,
    acked: u64,
    stamps: VecDeque<(u64, Instant)>,
    direction: Direction,
    forgotten: u64,
}
pub(super) struct Flow {
    budget: Arc<Budget>,
    ledger: Mutex<Ledger>,
}
impl Flow {
    pub(super) fn new(budget: Arc<Budget>) -> Self {
        stats::joined();
        Self {
            budget,
            ledger: Mutex::default(),
        }
    }
    pub(super) fn timed(&self) -> bool {
        self.budget.1
    }
    pub(super) fn memory(&self) -> Arc<Semaphore> {
        self.budget.2.clone()
    }
    pub(super) fn reverse_only(&self) -> bool {
        self.timed() && self.budget.0.lock().unwrap().reverse_only(Instant::now())
    }
    pub(super) fn report_interval(&self) -> Duration {
        Duration::from_millis(if self.timed() && self.congested() {
            32
        } else {
            16
        })
    }
    // RTT hints span both directions. A local two-writer stall always
    // calls pressure() directly; never mask it with a remote observation.
    pub(super) fn hinted_pressure(&self) {
        if !self.timed() {
            self.pressure();
            return;
        }
        let now = Instant::now();
        let mut m = self.budget.0.lock().unwrap();
        if !m.reverse_only(now) {
            m.arm(now);
        }
    }
    pub(super) fn pressure(&self) {
        self.budget.0.lock().unwrap().pressure(Instant::now())
    }
    pub(super) fn congested(&self) -> bool {
        self.budget.congested()
    }
    pub(super) fn first_limit(&self) -> usize {
        let m = self.budget.0.lock().unwrap();
        if m.first_credit != 0 && m.pacing(Instant::now()) {
            FIRST.min(m.first_credit)
        } else {
            super::STRIPE
        }
    }
    pub(super) fn delivered(&self, total: u64) {
        self.delivery(total, None)
    }
    pub(super) fn delivery(&self, total: u64, timing: Option<(u64, u16)>) {
        let now = Instant::now();
        let (delta, at, evidence) = {
            let mut l = self.ledger.lock().unwrap();
            if total <= l.acked || total > l.sent {
                return;
            }
            let delta = total - l.acked;
            l.acked = total;
            if total <= l.forgotten {
                l.direction = Direction::default();
                return;
            }
            while l.stamps.front().is_some_and(|s| s.0 < total) {
                l.stamps.pop_front();
            }
            let Some(&(_, at)) = l.stamps.front() else {
                return;
            };
            let evidence = if let Some((rx, held)) = timing {
                stats::timed();
                l.direction.sample(at, now, rx, held)
            } else {
                Evidence::Unknown
            };
            (delta, at, evidence)
        };
        stats::delivered(delta);
        self.budget.0.lock().unwrap().observe(
            now,
            delta,
            now.saturating_duration_since(at),
            evidence,
        );
    }
    fn mark(&self, n: usize) {
        let mut l = self.ledger.lock().unwrap();
        l.sent = l.sent.saturating_add(n as u64);
        let end = l.sent;
        let now = Instant::now();
        if let Some(s) = l.stamps.back_mut()
            && now.saturating_duration_since(s.1) < Duration::from_millis(4)
        {
            s.0 = end;
            return;
        }
        if l.stamps.len() >= 128 {
            l.forgotten = l.stamps.pop_front().unwrap().0;
        }
        l.stamps.push_back((end, now));
    }
    // A quiet tail is optional traffic too. A burst of small application
    // writes must not bypass the shared parity limit by crossing TAIL.
    pub(super) fn tail(&self, n: usize) -> bool {
        let mut m = self.budget.0.lock().unwrap();
        let now = Instant::now();
        let cost = n.div_ceil(2);
        if m.congested(now) || m.credit < cost {
            stats::suppressed(cost);
            return false;
        }
        m.credit -= cost;
        true
    }
    pub(super) fn overhead(&self, n: usize) {
        // Urgent catch-up and repair count against subsequent data, but must
        // never queue behind a stalled data stream on this or another POST.
        let mut m = self.budget.0.lock().unwrap();
        let now = Instant::now();
        m.credit = m.credit.saturating_sub(n);
        let before = m.clock.unwrap_or(now);
        m.charge(now, n);
        if let Some(clock) = &mut m.clock {
            *clock = (*clock).min(before.max(now + Duration::from_millis(120)))
        }
    }
    pub(super) async fn admit(&self, n: usize, wide: bool, protect: bool, wants: bool) -> bool {
        let (extra, due) = {
            let now = Instant::now();
            let mut m = self.budget.0.lock().unwrap();
            let extra = m.permit(now, n, protect, wants);
            let bytes = if wide {
                (n.div_ceil(2) + HEADER) * if extra { 3 } else { 2 }
            } else {
                n + HEADER
            };
            // Always charge the normal shared clock, including frame headers.
            // No ledger holder waits on the model lock (see delivered).
            let mut due = m.charge(now, bytes);
            if due.is_some()
                && n > 0
                && n <= FIRST
                && n <= m.first_credit
                && self.ledger.lock().unwrap().sent == 0
            {
                m.first_credit -= n;
                due = None;
                stats::first_grant();
            }
            (extra, due)
        };
        if wants && !extra {
            stats::suppressed(n.div_ceil(2))
        }
        if let Some(t) = due {
            // A sleeping writer owns neither the group lock nor any H2
            // credit. Re-check every 40 ms so stale feedback cannot pin it.
            loop {
                let now = Instant::now();
                if t <= now || !self.budget.0.lock().unwrap().pacing(now) {
                    break;
                }
                stats::paced();
                sleep_until(t.min(now + Duration::from_millis(40))).await;
            }
        }
        self.mark(n);
        extra
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn first_request_can_pass_bulk_but_reopens_cannot_reset_its_budget() {
        let pool = Arc::new(Budget::default());
        let t = Instant::now();
        {
            let mut m = pool.0.lock().unwrap();
            m.pressure(t);
            m.sampled_at = Some(t);
            m.rate = 256 * 1024;
            m.clock = Some(t + Duration::from_millis(400));
        }
        for wide in [false, true] {
            let flow = Flow::new(pool.clone());
            assert_eq!(flow.first_limit(), FIRST);
            let before = pool.0.lock().unwrap().clock.unwrap();
            let grant = flow.admit(FIRST, wide, true, true);
            assert!(
                !tokio::time::timeout(Duration::from_millis(50), grant)
                    .await
                    .unwrap()
            );
            assert!(pool.0.lock().unwrap().clock.unwrap() > before);
            assert!(
                tokio::time::timeout(Duration::from_millis(5), flow.admit(1, wide, false, false))
                    .await
                    .is_err()
            );
        }
        let third = Flow::new(pool.clone());
        assert_eq!(third.first_limit(), super::super::STRIPE);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(5),
                third.admit(1, false, false, false)
            )
            .await
            .is_err()
        );
        assert_eq!(pool.0.lock().unwrap().first_credit, 0);
    }
    #[test]
    fn one_clock_per_bundle_and_no_fabricated_delivery() {
        let pool = Arc::new(Budget::default());
        let a = Flow::new(pool.clone());
        let b = Flow::new(pool.clone());
        a.mark(3000);
        a.delivered(4000);
        assert!(pool.0.lock().unwrap().last.is_none());
        a.delivered(2500);
        a.delivered(2300);
        b.delivered(2500);
        assert_eq!(a.ledger.lock().unwrap().acked, 2500);
        assert_eq!(b.ledger.lock().unwrap().acked, 0);
        let t = Instant::now();
        let mut m = pool.0.lock().unwrap();
        m.sampled_at = Some(t);
        m.rate = 1_000_000;
        m.pressure(t);
        assert_eq!(m.charge(t, 32_000), None);
        assert!(m.charge(t, 32_000).unwrap() >= t + Duration::from_millis(29));
        assert!(!m.permit(t, 8192, true, true));
        assert!(m.charge(t + FRESH, 8192).is_none());
        assert!(m.permit(t + FRESH, 8192, true, true));
    }
    #[test]
    fn stale_delivery_and_accumulated_debt_are_bounded() {
        let mut m = Model::default();
        let now = Instant::now();
        m.sampled_at = Some(now);
        m.rate = MIN_RATE;
        m.pressure(now);
        for _ in 0..200 {
            assert!(m.charge(now, 32768).is_none_or(|t| t <= now + HOLD));
        }
        let stale = now + FRESH + Duration::from_millis(1);
        m.pressure(stale);
        assert!(!m.pacing(stale));
        assert_eq!(m.charge(stale, 8192), None);
        assert!(m.clock.is_none());
    }
    #[test]
    fn quiet_interval_and_tiny_reports_do_not_pin_a_low_rate() {
        let mut m = Model::default();
        let t = Instant::now();
        let lag = Duration::from_millis(20);
        m.delivered(t, 1, lag);
        m.delivered(t + SAMPLE, 192 * 1024, lag);
        let rate = m.rate;
        m.delivered(t + SAMPLE * 14, 64 * 1024, lag);
        assert_eq!(rate, m.rate);
        for i in 15..24 {
            m.delivered(t + SAMPLE * i, 1024, lag);
        }
        let expired = t + SAMPLE * 24;
        m.pressure(expired);
        assert!(!m.pacing(expired));
        m.delivered(expired, 96 * 1024, lag);
        assert!(m.pacing(expired));
        assert_eq!(m.rate, rate / 2);
    }
    #[test]
    fn growth_needs_repeated_delay_and_non_growing_throughput() {
        let mut m = Model::default();
        let t = Instant::now();
        for i in 0..5 {
            let at = t + SAMPLE * i;
            m.delivered(
                at,
                96 * 1024,
                Duration::from_millis(if i < 3 { 12 } else { 85 }),
            );
            assert_eq!(m.congested(at), i == 4);
        }
        assert!(!m.congested(t + Duration::from_secs(2)));
    }
    #[test]
    fn idle_tail_cannot_spend_sibling_credit_twice() {
        let pool = Arc::new(Budget::default());
        let a = Flow::new(pool.clone());
        let b = Flow::new(pool.clone());
        for _ in 0..6 {
            assert!(a.tail(32768));
        }
        assert!(!b.tail(1));
        pool.0.lock().unwrap().credit = HEAD;
        a.pressure();
        assert!(!b.tail(16));
    }
    #[test]
    fn return_delay_cannot_throttle_a_healthy_forward_stream() {
        let mut m = Model::default();
        let t = Instant::now();
        for i in 0..4 {
            m.observe(
                t + SAMPLE * i,
                65536,
                Duration::from_millis(20),
                Evidence::Clear,
            );
        }
        let rate = m.rate;
        for i in 4..8 {
            m.observe(
                t + SAMPLE * i,
                32768,
                Duration::from_millis(125),
                Evidence::Return,
            );
            assert_eq!(m.rate, rate);
            assert!(!m.congested(t + SAMPLE * i));
        }
        for i in 8..10 {
            m.observe(
                t + SAMPLE * i,
                32768,
                Duration::from_millis(125),
                Evidence::Forward,
            );
        }
        assert!(m.congested(t + SAMPLE * 9));
        assert!(!m.reverse_only(t + SAMPLE * 9));
        assert!(!m.congested(t + SAMPLE * 30));
    }

    #[test]
    fn opposite_queues_cancel_only_speculative_backoff() {
        let now = Instant::now();
        let mut upload = Model::default();
        let mut download = Model::default();
        let mut up = Direction::default();
        let mut down = Direction::default();
        for i in 0..8u32 {
            let sent = now + Duration::from_millis(100) * i;
            let extra = if i >= 4 { 70 } else { 0 };
            let lag = Duration::from_millis(20 + extra);
            let now = sent + lag;
            let stamp = u64::from(i) * 100_000;
            if i == 4 {
                upload.arm(now);
                download.arm(now);
            }
            upload.observe(
                now,
                65536,
                lag,
                up.sample(sent, now, stamp + 100_000 + extra * 1000, 0),
            );
            download.observe(now, 65536, lag, down.sample(sent, now, stamp + 555, 0));
            if i >= 4 {
                assert!(!download.congested(now));
                assert!(download.reverse_only(now));
                assert!(upload.congested(now));
            }
        }
        let at = now + Duration::from_millis(800);
        assert!(upload.confirmed_until.is_some_and(|t| t > at));
        download.pressure(at);
        download.arm(at + SAMPLE);
        download.observe(
            at + SAMPLE,
            65536,
            Duration::from_millis(90),
            Evidence::Return,
        );
        assert!(download.congested(at + SAMPLE));
        assert!(!download.congested(at + HOLD));
    }

    #[test]
    fn a_slow_consumer_cannot_train_the_link_estimate() {
        let mut m = Model::default();
        let t = Instant::now();
        m.delivered(t, 1, Duration::from_millis(10));
        m.delivered(t + SAMPLE, 131072, Duration::from_millis(10));
        let old = m.rate;
        for i in 2..8 {
            m.observe(
                t + SAMPLE * i,
                32768,
                Duration::from_millis(100),
                Evidence::Consumer,
            );
        }
        assert_eq!(m.rate, old);
        assert!(!m.congested(t + SAMPLE * 7));
    }

    #[test]
    fn only_one_head_when_siblings_open() {
        let mut m = Model::default();
        let t = Instant::now();
        let passes = (0..48).filter(|_| m.permit(t, 32768, false, true)).count();
        assert!(passes >= 6 && passes < 16);
        assert!(m.permit(t, 32768, true, true));
    }
}
