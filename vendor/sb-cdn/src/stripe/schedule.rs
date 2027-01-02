// Independent sender-side estimators. Compare elapsed times on each clock separately.
// All comparisons use in-order bytes delivered by this direction's receiver.
use super::{BLOCK, BULK, N};
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

// After a pause even a once-fast connection may have lost its capacity.
const REST: Duration = Duration::from_millis(350);
pub(super) struct Path {
    pub sent: u64,
    received: u64,
    rate: f64,  // bytes / second
    floor: f64, // minimum observed receipt time, including ACK coalescing
    progress: Instant,
    last_receipt: Option<Instant>,
    sample: Option<(Duration, u64)>,
    marks: VecDeque<(u64, Instant)>,
    live: bool,
    parked: Option<Instant>,
    last_send: Option<Instant>,
    validate: Option<u64>,
    avoid_until: Option<Instant>,
    penalties: u8,
}
impl Path {
    fn new(now: Instant) -> Self {
        Self {
            sent: 0,
            received: 0,
            rate: 12_500_000.,
            floor: 0.1,
            progress: now,
            last_receipt: None,
            sample: None,
            marks: VecDeque::new(),
            live: false,
            parked: None,
            last_send: None,
            validate: None,
            avoid_until: None,
            penalties: 0,
        }
    }
    pub fn push(&mut self, n: usize, now: Instant) {
        if self.sent == self.received {
            self.progress = now;
            if self.avoid_until.is_some_and(|until| now >= until) {
                self.avoid_until = None;
            }
            if self
                .last_send
                .is_some_and(|t| now.saturating_duration_since(t) >= REST)
            {
                self.validate = Some(self.sent + n as u64);
                self.sample = None;
            }
        }
        self.last_send = Some(now);
        self.sent += n as u64;
        if self.marks.len() < 512 {
            self.marks.push_back((self.sent, now));
        }
    }
    pub fn acknowledged(&self, end: u64) -> bool {
        self.received >= end
    }
    fn receipt(&mut self, bytes: u64, now: Instant, tick: Duration) {
        let n = bytes - self.received;
        if n == 0 {
            return;
        }
        self.progress = now;
        self.last_receipt = Some(now);
        self.received = bytes;
        if self.validate.is_some_and(|end| bytes >= end) {
            self.validate = None;
        }
        let mut last = None;
        while self.marks.front().is_some_and(|&(end, _)| end <= bytes) {
            last = self.marks.pop_front();
        }
        if let Some((_, t)) = last {
            let sample = (now - t).as_secs_f64().clamp(0.002, 2.);
            self.floor = sample.min(self.floor * 1.02);
        }
        // Different lanes can be silent between two receipts on the primary.
        // Sample on this path's own clock, not the last ACK of an unrelated IP.
        let (t, base) = *self.sample.get_or_insert((tick, bytes));
        let elapsed = (tick - t).as_secs_f64();
        if elapsed >= 0.10 {
            if elapsed <= 1.0 {
                let value = ((bytes - base) as f64 / elapsed).clamp(32_768., 1_250_000_000.);
                self.rate = 0.55 * self.rate + 0.45 * value;
            }
            self.sample = Some((tick, bytes));
        }
    }
    fn eta(&self, n: usize, now: Instant) -> f64 {
        let inflight = (self.sent - self.received) as f64;
        let silence = if inflight > 0. {
            (now - self.progress).as_secs_f64()
        } else {
            0.
        };
        // Avoid dispatching an entire receive window behind an unmeasured path.
        if (self.queued(now) && inflight >= (2 * BLOCK) as f64)
            || inflight
                >= (self.rate * (self.floor + 0.060) * 1.6)
                    .clamp((4 * BLOCK) as f64, 12. * 1024. * 1024.)
        {
            return f64::INFINITY;
        }
        let delay = (silence - self.floor - 0.040).max(0.);
        (inflight + n as f64) / self.rate + self.floor * 0.5 + delay * 2.
    }
    // A trickle of receipts must not hide a growing queue. The oldest
    // unconfirmed send still ages while later receipts update progress.
    pub fn queued(&self, now: Instant) -> bool {
        self.marks
            .front()
            .is_some_and(|&(_, at)| self.overdue(now, at))
    }
    fn cautious(&self, now: Instant) -> bool {
        self.avoid_until
            .is_some_and(|until| now < until || self.sent > self.received)
    }
    pub fn advanced_since(&self, at: Instant, now: Instant) -> bool {
        !self.stalled(now)
            && !self.cautious(now)
            && !self.queued(now)
            && self.last_receipt.is_some_and(|t| {
                t > at && now.saturating_duration_since(t) < Duration::from_millis(750)
            })
    }
    pub fn overdue(&self, now: Instant, at: Instant) -> bool {
        now.saturating_duration_since(at).as_secs_f64() >= (2. * self.floor + 0.06).clamp(0.24, 1.2)
    }
    // A deep, continuously draining queue needs less new data, not a
    // duplicate burst. Distinguish it from a hole on an unresponsive path.
    pub fn needs_repair(&self, now: Instant, at: Instant) -> bool {
        self.overdue(now, at)
            && (now.saturating_duration_since(self.progress).as_secs_f64()
                >= (0.8 * self.floor).clamp(0.080, 0.250)
                || now.saturating_duration_since(at).as_secs_f64()
                    >= (5. * self.floor + 0.12).clamp(0.70, 2.))
    }
    pub fn draining(&self, now: Instant, at: Instant) -> bool {
        self.progress > at
            && now.saturating_duration_since(self.progress).as_secs_f64()
                < (self.floor * 1.5 + 0.04).clamp(0.18, 0.40)
    }
    fn active(&self) -> bool {
        self.live && self.parked.is_none()
    }
    pub fn stalled(&self, now: Instant) -> bool {
        self.sent > self.received
            && (now - self.progress).as_secs_f64() > (self.floor * 4.).clamp(0.45, 2.0)
    }
}

pub(super) struct Scheduler {
    pub paths: [Path; N],
    pub width: usize,
    pub request: usize,
    start: Option<(Duration, u64)>,
    tick: Duration,
    budget: u64,
    previous: Option<(u64, Duration)>,
    single_rate: f64,
    baseline: f64,
    best: f64,
    votes: u8,
    // Slot numbers are immutable on the wire. Width counts only the slots
    // currently dispatching payload, even for a non-contiguous set {0,2}.
    lead: usize,
    last_input: Option<Instant>,
    pressure: u64,
    paced: bool,
    pin: usize,
    challenge: Option<usize>,
    delivered: [u64; N],
    recent: [u64; N],
    pub changes: super::metrics::Changes,
}
impl Scheduler {
    pub fn new(now: Instant) -> Self {
        Self {
            paths: std::array::from_fn(|_| Path::new(now)),
            width: 1,
            request: 1,
            start: None,
            tick: Duration::ZERO,
            budget: 4 * 1024 * 1024,
            previous: None,
            single_rate: 0.,
            baseline: 0.,
            best: 0.,
            votes: 0,
            lead: 0,
            last_input: None,
            pressure: 0,
            paced: false,
            pin: 0,
            challenge: None,
            delivered: [0; N],
            recent: [0; N],
            changes: Default::default(),
        }
    }
    fn reset_sample(&mut self, committed: u64) {
        self.width = self.paths.iter().filter(|p| p.active()).count();
        self.previous = None;
        self.start = Some((self.tick, committed));
        self.delivered = std::array::from_fn(|i| self.paths[i].received);
        self.recent = [0; N];
        self.challenge = None;
        self.votes = 0;
    }
    pub fn join(&mut self, i: usize, now: Instant, committed: u64) {
        let lead_floor = self.paths[self.lead].floor;
        let path = &mut self.paths[i];
        path.live = true;
        path.parked = None;
        if path.sent == path.received {
            path.progress = now;
        }
        if i == 0 {
            return;
        }
        if self.best > 0.0 && path.sent == 0 {
            path.rate = (self.best / self.width as f64).clamp(256_000., 64_000_000.);
            path.floor = lead_floor;
        }
        if self.width == 1 {
            self.single_rate = self.best;
        }
        self.baseline = self.best;
        self.reset_sample(committed);
    }
    pub fn live(&self, i: usize) -> bool {
        self.paths[i].live
    }
    pub fn lost(&mut self, i: usize, now: Instant, committed: u64) {
        let active = self.paths[i].active();
        self.paths[i].live = false;
        if self.pin == i {
            self.pin = 0;
        }
        self.paths[i].parked = None;
        if !active {
            return;
        }
        if self.lead == i {
            self.set_lead(0);
        }
        self.reset_sample(committed);
        self.baseline = if self.width == 2 {
            self.single_rate
        } else {
            0.
        };
        self.best = self.baseline;
        // A parked survivor takes priority over waiting for another dial.
        if self.width == 1 {
            self.retry(now, committed, true);
        }
    }
    fn set_lead(&mut self, i: usize) {
        if self.lead != i {
            self.lead = i;
            self.changes.switches += 1;
        }
        self.challenge = None;
    }
    fn retry(&mut self, now: Instant, committed: u64, urgent: bool) -> bool {
        let candidate = (1..N)
            .filter(|&i| {
                let path = &self.paths[i];
                path.live && path.parked.is_some_and(|t| now >= t || urgent) && !path.stalled(now)
            })
            .min_by_key(|&i| self.paths[i].parked);
        if let Some(i) = candidate {
            self.join(i, now, committed);
            self.changes.reprobes += 1;
            return true;
        }
        false
    }
    pub fn window(&self) -> u64 {
        self.budget
    }
    pub fn choose(&self, available: [bool; N], now: Instant, n: usize) -> Option<usize> {
        let mut best = None;
        let mut eta = f64::INFINITY;
        let healthy = self
            .paths
            .iter()
            .any(|p| p.active() && !p.cautious(now) && !p.queued(now) && !p.stalled(now));
        for (i, p) in self.paths.iter().enumerate() {
            if !p.active() || !available[i] {
                continue;
            }
            if p.stalled(now) && (i != 0 || self.width > 1) {
                continue;
            }
            if ((healthy || (self.width > 1 && p.sent > p.received)) && p.cautious(now))
                || (self.width > 1 && p.validate.is_some())
            {
                continue;
            }
            if i != 0 && p.received == 0 && p.sent + n as u64 > (4 * BLOCK) as u64 {
                continue;
            }
            // One useful data block to measure a new or starved lane. No
            // padding, no idle traffic and never probe behind a pending block.
            if self.width > 1
                && p.received == p.sent
                && p.last_send
                    .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(700))
            {
                return Some(i);
            }
            let mut t = p.eta(n, now);
            if i == self.lead && self.lead != 0 {
                t *= 0.90;
            }
            if t < eta {
                eta = t;
                best = Some(i);
            }
        }
        best
    }
    // Called only after input.read completes. A read can sleep past the
    // idle threshold, invalidating the choice that enabled the select arm.
    // Do not put periodic small writes or the beginning of a burst on an
    // idle lane just to measure it. If the anchor queues, use the normal ETA.
    pub fn data_lane(
        &mut self,
        available: [bool; N],
        now: Instant,
        n: usize,
        queued: u64,
        admitted: usize,
    ) -> usize {
        let gap = self
            .last_input
            .replace(now)
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        if gap >= REST && queued == 0 {
            // A previous bulk flight has drained. A short-lived penalty
            // from that flight must not force the next segment onto a
            // cold helper. Retain it if late physical data is outstanding.
            if !self.paced {
                for p in &mut self.paths {
                    if p.sent == p.received {
                        p.avoid_until = None;
                    }
                }
                if !self.paths[0].cautious(now) {
                    self.pin = 0;
                }
            }
            self.previous = None;
            self.start = None;
            self.challenge = None;
            self.votes = 0;
            self.delivered = std::array::from_fn(|i| self.paths[i].received);
        }
        // This measures offered load, never limits the actual transfer rate.
        self.pressure = self
            .pressure
            .saturating_sub((gap.as_secs_f64() * 2_097_152.) as u64)
            .saturating_add(n as u64)
            .min(BULK);
        // A delayed delivery ACK can make a smooth source appear backlogged.
        // Retain the low-load decision until the input itself runs hot.
        self.paced = self.pressure <= (2 * BLOCK) as u64
            && (queued < 2 * BULK || (self.paced && self.pin != 0));
        // Keep paced traffic on its proven survivor, even when an old
        // primary's cooldown expires. A later bulk burst may explore again.
        if self.paced && self.width > 1 {
            let i = if self.paths[self.pin].active() {
                self.pin
            } else {
                0
            };
            let lane = &self.paths[i];
            if available[i]
                && !lane.queued(now)
                && !lane.stalled(now)
                && !lane.cautious(now)
                && (lane.validate.is_none() || lane.sent - lane.received < (2 * BLOCK) as u64)
                && lane.eta(n, now).is_finite()
            {
                return i;
            }
        }
        self.choose(available, now, n).unwrap_or(admitted)
    }
    pub fn avoid(&mut self, slow: usize, healthy: usize, now: Instant) {
        let p = &mut self.paths[slow];
        p.avoid_until = Some(now + Duration::from_secs(4));
        if self.pin == slow {
            self.pin = healthy;
        }
        if slow == self.lead {
            self.set_lead(healthy);
        }
    }
    // A probe may fill the gap before bulk repair runs. Follow the lane
    // which actually made progress, even if the slow one is trickling.
    fn follow_delivery(&mut self, now: Instant) {
        let slow = self.pin;
        let path = &self.paths[slow];
        if !path.active() || !path.queued(now) {
            return;
        }
        let Some(&(_, at)) = path.marks.front() else {
            return;
        };
        let survivor = (0..N)
            .filter(|&i| {
                let p = &self.paths[i];
                i != slow
                    && p.active()
                    && p.advanced_since(at, now)
                    && p.last_receipt.is_some_and(|t| t >= path.progress)
            })
            .min_by(|&a, &b| {
                self.paths[a]
                    .eta(BLOCK, now)
                    .total_cmp(&self.paths[b].eta(BLOCK, now))
            });
        if let Some(i) = survivor {
            self.avoid(slow, i, now);
        }
    }
    // Use the existing alternate when the anchor stalls before the current
    // observation window can close. A lack of ACKs on *all* paths is not
    // positive evidence to duplicate traffic.
    pub fn wake(&mut self, now: Instant, committed: u64) {
        if self.width == 1 && (self.paths[0].stalled(now) || self.paths[0].queued(now)) {
            self.retry(now, committed, true);
        }
    }
    pub fn rescue(&self, available: [bool; N], now: Instant, at: Instant) -> Option<usize> {
        if !self.paths[0].stalled(now) && !self.paths[0].needs_repair(now, at) {
            return None;
        }
        (1..N)
            .filter(|&i| {
                let p = &self.paths[i];
                available[i]
                    && p.active()
                    && p.received > 0
                    && !p.cautious(now)
                    && !p.queued(now)
                    && !p.stalled(now)
                    && p.last_receipt.is_some_and(|t| {
                        t > at
                            && t >= self.paths[0].progress
                            && now.saturating_duration_since(t) < Duration::from_millis(750)
                    })
                    && p.eta(BLOCK, now).is_finite()
            })
            .min_by(|&a, &b| {
                self.paths[a]
                    .eta(BLOCK, now)
                    .total_cmp(&self.paths[b].eta(BLOCK, now))
            })
    }
    // A paused application may have no later data to provide delivery
    // evidence on a helper. Allow just the missing head on a drained,
    // previously working lane. Do not migrate or duplicate the whole flight.
    pub fn idle_reserve(
        &self,
        from: usize,
        available: [bool; N],
        now: Instant,
        at: Instant,
    ) -> Option<usize> {
        let path = &self.paths[from];
        if !(self.paced || path.validate.is_some()) || !path.needs_repair(now, at) {
            return None;
        }
        (0..N)
            .filter(|&i| {
                let other = &self.paths[i];
                i != from
                    && (from == 0 || i == 0)
                    && available[i]
                    && other.active()
                    && other.sent == other.received
                    && other.received != 0
                    && !other.cautious(now)
            })
            .min_by(|&a, &b| {
                self.paths[a]
                    .eta(BLOCK, now)
                    .total_cmp(&self.paths[b].eta(BLOCK, now))
            })
    }
    // Use fresh deliveries for migration, not speculative sends. The original
    // channel stays alive for receipts, end markers and control traffic.
    fn update_lead(&mut self, now: Instant) {
        let winner = (0..N)
            .filter(|&i| {
                self.paths[i].active()
                    && !self.paths[i].stalled(now)
                    && !self.paths[i].queued(now)
                    && !self.paths[i].cautious(now)
            })
            .max_by_key(|&i| self.recent[i]);
        if let Some(i) = winner
            && i != self.lead
            && self.recent[i] >= BLOCK as u64
            && self.recent[i] as f64 > self.recent[self.lead] as f64 * 1.25
        {
            if self.challenge == Some(i) || self.paths[self.lead].stalled(now) {
                self.set_lead(i);
            } else {
                self.challenge = Some(i);
            }
        } else {
            self.challenge = None;
        }
    }
    fn reduce(&mut self, now: Instant, committed: u64) {
        if self.paths[0].cautious(now) || self.paths[0].queued(now) || self.paths[0].stalled(now) {
            self.votes = 0;
            return;
        }
        // Never evict the current data leader in favor of a degraded anchor.
        let Some(i) = (1..N)
            .rev()
            .filter(|&i| i != self.lead && self.paths[i].active())
            .min_by_key(|&i| self.recent[i])
        else {
            self.votes = 0;
            return;
        };
        let p = &mut self.paths[i];
        let delay = 2000u64 << p.penalties.min(3);
        p.parked = Some(now + Duration::from_millis(delay));
        p.penalties = (p.penalties + 1).min(3);
        self.changes.parks += 1;
        self.best = self.baseline;
        self.reset_sample(committed);
        self.baseline = if self.width == 2 {
            self.single_rate
        } else {
            0.
        };
    }
    pub fn report(
        &mut self,
        totals: [u64; N],
        commit: u64,
        now: Instant,
        tick: Duration,
    ) -> anyhow::Result<()> {
        // Use elapsed receiver time. Reverse-path ACK compression and a slow
        // upload must not manufacture a burst of download capacity.
        anyhow::ensure!(tick >= self.tick, "non-monotonic CDN receipt");
        self.tick = tick;
        for (p, n) in self.paths.iter_mut().zip(totals) {
            anyhow::ensure!(n >= p.received && n <= p.sent, "invalid stripe receipt");
            p.receipt(n, now, tick);
        }
        // A paced source is not a saturated transfer. Keep a warm helper
        // for a real stall, but do not park, switch or reprobe on app gaps.
        if self.paced && self.width > 1 {
            self.follow_delivery(now);
            self.previous = None;
            self.start = Some((tick, commit));
            self.delivered = totals;
            self.votes = 0;
            self.challenge = None;
            return Ok(());
        }
        let bdp: f64 = self
            .paths
            .iter()
            .filter(|p| p.active())
            .map(|p| p.rate * (p.floor + 0.024))
            .sum();
        if commit >= self.budget / 2
            && bdp * 2.0 > self.budget as f64
            && !self.paths.iter().any(|p| p.active() && p.queued(now))
        {
            self.budget = (self.budget * 2).min(super::WINDOW);
        }
        let (start, base) = *self.start.get_or_insert((tick, commit));
        let dt = tick - start;
        let span = commit - base;
        if dt > Duration::from_secs(3) {
            self.previous = None;
            self.start = Some((tick, commit));
            self.votes = 0;
            self.delivered = totals;
            self.challenge = None;
            return Ok(());
        }
        if dt < Duration::from_millis(if self.width == 1 { 90 } else { 360 }) || span < 128 * 1024 {
            return Ok(());
        }
        self.recent = std::array::from_fn(|i| totals[i] - self.delivered[i]);
        self.delivered = totals;
        self.update_lead(now);
        let rate = span as f64 / dt.as_secs_f64();
        // A late gap can release a whole reorder queue in one interval.
        // Compare delivered bytes over adjacent intervals of the same width.
        let last = self.previous.replace((span, dt));
        let steady = last.map_or(rate, |(bytes, elapsed)| {
            (span as f64 + bytes as f64) / (dt + elapsed).as_secs_f64()
        });
        self.start = Some((tick, commit));
        if std::env::var_os("SB_TEST_TRACE").is_some() {
            eprintln!(
                "SB-CDN sample width={} done={} rate={:.2} base={:.2}",
                self.width,
                commit,
                rate / 1e6,
                self.baseline / 1e6
            );
        }
        if self.width == 1 {
            // Measure a real one-path interval before requesting an additional
            // carrier. The receiver relays this request on the primary lane.
            if commit >= BULK {
                self.request = self.request.max(2);
            }
            // Retain a decaying two-window baseline during the auxiliary dial.
            self.best = if last.is_some() {
                (0.92 * self.best).max(steady)
            } else {
                rate
            };
            self.retry(now, commit, self.paths[0].stalled(now));
            return Ok(());
        }
        // Do not vote when the primary did not have a full sampling interval.
        if self.baseline == 0.0 {
            self.baseline = rate;
            self.best = rate;
            return Ok(());
        }
        if steady > self.baseline * 1.06
            && rate > self.baseline * 1.06
            && !self
                .paths
                .iter()
                .filter(|p| p.active())
                .all(|p| p.queued(now))
        {
            self.best = steady;
            self.votes = 0;
            let sustained = last.is_some_and(|(bytes, elapsed)| {
                bytes as f64 / elapsed.as_secs_f64() > self.baseline * 1.06
            }) && steady > self.baseline * 1.15;
            if sustained {
                for path in self.paths.iter_mut().filter(|p| p.active()) {
                    path.penalties = 0;
                }
                if self.width == 2
                    && commit >= 3 * 1024 * 1024
                    && self.paths[1..].iter().any(|p| p.active() && p.received > 0)
                    && !self.retry(now, commit, false)
                {
                    self.request = 3;
                }
            }
        } else {
            // Repeated no-gain windows are evidence of a possible common
            // bottleneck, not proof that every connected path is unusable.
            self.votes += 1;
            if self.votes >= 3 {
                self.reduce(now, commit);
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn choose_earliest_and_separate_directions() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        let mut uplink = Scheduler::new(now);
        for q in [&mut s, &mut uplink] {
            q.join(0, now, 0);
            q.join(1, now, 0);
        }
        s.paths[0].rate = 25_000_000.;
        s.paths[1].rate = 12_500_000.;
        for _ in 0..12 {
            let n = s.choose([true; 3], now, BLOCK).unwrap();
            s.paths[n].push(BLOCK, now);
        }
        assert_eq!(s.paths[0].sent, 2 * s.paths[1].sent);
        assert_eq!(s.choose([false, true, false], now, BLOCK), None);
        assert_eq!(uplink.paths[0].sent, 0);
        s.paths[1].receipt(BLOCK as u64, now, Duration::ZERO);
        assert_eq!(s.choose([false, true, false], now, BLOCK), Some(1));
        assert_eq!(
            s.choose([false, true, false], now + Duration::from_secs(3), BLOCK),
            None
        );
        assert!(s.report([u64::MAX, 0, 0], 0, now, Duration::ZERO).is_err());
    }
    #[test]
    fn positive_gain_allows_third_and_shared_bottleneck_retires_it() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        s.best = 4_000_000.;
        s.join(1, now, 0);
        s.request = 2;
        for n in 1..=9 {
            let elapsed = Duration::from_millis(n * 400);
            s.paths[0].push(2_000_000, now + elapsed);
            s.paths[1].push(2_000_000, now + elapsed);
            s.report(
                [n * 2_000_000, n * 2_000_000, 0],
                n * 4_000_000,
                now + elapsed,
                elapsed,
            )
            .unwrap();
            match n {
                1 => assert_eq!(s.request, 2),
                2 => {
                    assert_eq!(s.request, 3);
                    s.join(2, now + elapsed, n * 4_000_000);
                }
                5..=9 => assert_eq!(s.width, 2),
                _ => {}
            }
        }
    }

    #[test]
    fn a_gap_release_is_not_sustained_gain() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        s.best = 4_000_000.;
        s.request = 2;
        s.join(1, now, 0);
        let mut delivered = 0;
        for (n, bytes) in [800_000, 2_400_000, 1_600_000, 1_600_000]
            .into_iter()
            .enumerate()
        {
            let elapsed = Duration::from_millis((n as u64 + 1) * 400);
            delivered += bytes;
            for p in &mut s.paths[..2] {
                p.push((bytes / 2) as usize, now + elapsed);
            }
            s.report(
                [delivered / 2, delivered / 2, 0],
                delivered,
                now + elapsed,
                elapsed,
            )
            .unwrap();
            assert_eq!(s.request, 2);
        }
        assert_eq!(s.width, 1);
    }

    #[test]
    fn receiver_clock_ignores_bunched_feedback() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        for i in 1..=3 {
            s.paths[0].push(500_000, now);
            s.report(
                [i * 500_000, 0, 0],
                i * 500_000,
                now,
                Duration::from_millis(125 * i),
            )
            .unwrap();
        }
        assert_eq!(s.request, 2);
        assert_eq!(s.best, 4_000_000.);
        assert!(s.paths[0].acknowledged(1_500_000));
        assert!(
            s.report([1_500_000, 0, 0], 1_500_000, now, Duration::ZERO)
                .is_err()
        );
    }
    #[test]
    fn replacement_can_rejoin_after_congestion() {
        // The second dial failed. The third slot is the only live auxiliary.
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        s.best = 4_000_000.;
        s.join(2, now, 0);
        for n in 1..=19 {
            let tick = Duration::from_millis(n * 400);
            let at = now + tick;
            s.paths[0].push(800_000, at);
            s.report([n * 800_000, 0, 0], n * 800_000, at, tick)
                .unwrap();
            if n == 3 {
                assert_eq!(s.choose([false, false, true], at, BLOCK), None);
            }
            if n > 3 && s.choose([false, false, true], at, BLOCK) == Some(2) {
                assert_eq!(s.width, 2);
                return;
            }
        }
        panic!("slot three was stranded after a failed second dial");
    }
    #[test]
    fn lost_second_keeps_the_third_and_does_not_count_dead_slots() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        for i in 0..3 {
            s.join(i, now, 0);
        }
        s.lost(1, now, 0);
        s.lost(1, now, 0);
        assert_eq!(s.width, 2);
        assert_eq!(s.choose([false, true, true], now, BLOCK), Some(2));
        s.reduce(now, 0);
        assert_eq!(s.width, 1);
        s.lost(2, now, 0);
        assert!(!s.retry(now + Duration::from_secs(30), 0, false));
    }
    #[test]
    fn stalled_anchor_requires_recent_independent_delivery_for_rescue() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        s.join(2, now, 0);
        s.paths[0].push(BLOCK, now);
        s.paths[2].push(BLOCK, now);
        let later = now + Duration::from_millis(600);
        assert_eq!(s.rescue([true; 3], later, now), None);
        s.paths[2].receipt(BLOCK as u64, later, Duration::from_millis(590));
        assert_eq!(s.rescue([true; 3], later, now), Some(2));
        assert_eq!(s.rescue([true, true, false], later, now), None);
        assert_eq!(s.choose([true; 3], later, BLOCK), Some(2));
    }
    #[test]
    fn migrating_data_keeps_the_control_lane_and_ignores_a_single_burst() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        s.join(2, now, 0);
        s.recent = [160_000, 0, 470_000];
        s.update_lead(now);
        assert_eq!(s.lead, 0);
        s.update_lead(now);
        assert_eq!(s.lead, 2);
        s.reduce(now, 0);
        assert_eq!(s.width, 2);
        assert!(s.live(0));
        s.lost(2, now, 0);
        assert_eq!(s.lead, 0);
        assert_eq!(s.changes.switches, 2);
    }
    #[test]
    fn repeated_plateau_backs_off_and_a_stall_can_wake_the_survivor() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        s.join(2, now, 0);
        s.reduce(now, 0);
        let later = now + Duration::from_secs(2);
        assert!(s.retry(later, 0, false));
        s.reduce(later, 0);
        assert!(!s.retry(later + Duration::from_secs(3), 0, false));
        s.paths[0].push(BLOCK, later);
        s.wake(later + Duration::from_secs(1), 0);
        assert_eq!(s.width, 2);
        assert_eq!(s.changes.reprobes, 2);
    }

    #[test]
    fn little_paced_writes_do_not_test_idle_paths() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        s.join(0, now, 0);
        s.join(1, now, 0);
        for n in 1..=30 {
            let t = now + Duration::from_millis(n * 60);
            let fallback = s.choose([true; 3], t, BLOCK).unwrap();
            let lane = s.data_lane([true; 3], t, 48 * 1024, 96 * 1024, fallback);
            assert_eq!(lane, 0);
            s.paths[0].push(48 * 1024, t);
            s.paths[0].receipt(n * 48 * 1024, t, Duration::from_millis(n * 60));
        }
        // Allow an alternate if data actually queues or the primary stalls.
        let t = now + Duration::from_secs(2);
        assert_eq!(s.data_lane([true; 3], t, BLOCK, 2 * BULK, 1), 1);
        s.paths[0].push(BLOCK, t);
        assert_eq!(
            s.data_lane([true; 3], t + Duration::from_secs(1), 100, 100, 1),
            1
        );
    }
    #[test]
    fn a_stale_lane_needs_current_receipts_before_bulk() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        for i in 0..2 {
            s.join(i, now, 0);
            s.paths[i].push(BLOCK, now);
            s.paths[i].receipt(BLOCK as u64, now, Duration::ZERO);
        }
        let later = now + Duration::from_secs(1);
        s.paths[1].push(BLOCK, later);
        assert_eq!(s.choose([false, true, false], later, BLOCK), None);
        s.paths[0].push(BLOCK, later);
        assert_eq!(s.choose([true, true, false], later, BLOCK), None);
        s.paths[0].receipt((2 * BLOCK) as u64, later, Duration::from_secs(1));
        assert_eq!(s.choose([true, true, false], later, BLOCK), Some(0));
        s.paths[1].receipt((2 * BLOCK) as u64, later, Duration::from_secs(1));
        assert_eq!(s.choose([false, true, false], later, BLOCK), Some(1));
    }

    #[test]
    fn periodic_receipts_do_not_hide_a_backlog_on_both_edges() {
        let mut s = Scheduler::new(Instant::now());
        let now = Instant::now();
        let later = now + Duration::from_millis(360);
        for i in 0..2 {
            s.join(i, now, 0);
            for _ in 0..5 {
                s.paths[i].push(BLOCK, now);
            }
            s.paths[i].receipt(BLOCK as u64, later, Duration::from_millis(360));
            assert!(!s.paths[i].stalled(later));
            assert!(s.paths[i].queued(later));
            assert!(!s.paths[i].advanced_since(now, later));
        }
        // Both queues must drain, even if one ACK came in just now.
        assert_eq!(s.choose([true; 3], later, BLOCK), None);
        assert_eq!(s.rescue([true; 3], later, now), None);
        s.paths[1].receipt((5 * BLOCK) as u64, later, Duration::from_millis(360));
        assert_eq!(s.choose([true; 3], later, BLOCK), Some(1));
    }
    #[test]
    fn paced_survivor_is_sticky_after_cooldown_and_fails_back_on_disconnect() {
        let now = Instant::now();
        let mut s = Scheduler::new(now);
        for i in [0, 2] {
            s.join(i, now, 0);
        }
        assert_eq!(s.data_lane([true; 3], now, 128, 0, 2), 0);
        s.avoid(0, 2, now);
        let later = now + Duration::from_secs(8);
        assert_eq!(s.data_lane([true; 3], later, 48 * 1024, 0, 0), 2);
        s.lost(2, later, 0);
        assert_eq!(s.data_lane([true; 3], later, 128, 0, 0), 0);
    }
    #[test]
    fn draining_bulk_is_not_a_gap_and_does_not_poison_the_next_segment() {
        let t = Instant::now();
        let mut s = Scheduler::new(t);
        for i in 0..2 {
            s.join(i, t, 0);
        }
        s.last_input = Some(t);
        s.paths[0].push(BLOCK, t);
        s.paths[0].push(BLOCK, t);
        let now = t + Duration::from_millis(360);
        s.paths[0].receipt(BLOCK as u64, now, Duration::from_millis(360));
        assert!(s.paths[0].queued(now));
        assert!(!s.paths[0].needs_repair(now, t));
        s.avoid(0, 1, now);
        s.paths[0].receipt(2 * BLOCK as u64, now, Duration::from_millis(360));
        assert_eq!(
            s.data_lane([true; 3], now + Duration::from_secs(1), 1024, 0, 1),
            0
        );
    }
    #[test]
    fn quiet_tail_uses_only_an_empty_proven_reserve() {
        let t = Instant::now();
        let mut s = Scheduler::new(t);
        for i in 0..2 {
            s.join(i, t, 0);
        }
        s.paced = true;
        s.paths[0].push(BLOCK, t);
        let late = t + Duration::from_millis(350);
        assert_eq!(s.idle_reserve(0, [true; 3], late, t), None);
        s.paths[1].push(BLOCK, t);
        assert_eq!(s.idle_reserve(0, [true; 3], late, t), None);
        s.paths[1].receipt(BLOCK as u64, t, Duration::ZERO);
        assert_eq!(s.idle_reserve(0, [true; 3], late, t), Some(1));
        assert_eq!(s.idle_reserve(0, [true; 3], t, t), None);
        assert_eq!(s.idle_reserve(0, [true, false, true], late, t), None);
    }
    #[test]
    fn a_successful_alternate_is_retained_even_without_bulk_retransmission() {
        let t = Instant::now();
        let mut s = Scheduler::new(t);
        for i in [0, 1] {
            s.join(i, t, 0);
        }
        s.paced = true;
        s.paths[0].push(BLOCK, t);
        s.paths[1].push(BLOCK, t + Duration::from_millis(180));
        let late = t + Duration::from_millis(360);
        s.report([0, BLOCK as u64, 0], 0, late, Duration::from_millis(360))
            .unwrap();
        assert_eq!(s.pin, 1);
        assert_eq!(s.changes.rescue, 0);
        let later = t + Duration::from_secs(5);
        assert_eq!(s.data_lane([true; 3], later, 1024, 2 * BULK, 0), 1);
        assert_eq!(s.choose([true, false, false], later, BLOCK), None);
    }
}
