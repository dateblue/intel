// Independent sender-side estimators. Compare elapsed times on each clock separately.
// All comparisons use in-order bytes delivered by this direction's receiver.
use super::{BLOCK, BULK, N, metrics};
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

pub(super) struct Path {
    pub sent: u64,
    received: u64,
    rate: f64,  // bytes / second
    floor: f64, // minimum observed receipt time, including ACK coalescing
    progress: Instant,
    sample: Option<(Duration, u64)>,
    marks: VecDeque<(u64, Instant)>,
    pub live: bool,
}
impl Path {
    fn new(now: Instant) -> Self {
        Self {
            sent: 0,
            received: 0,
            rate: 12_500_000.,
            floor: 0.1,
            progress: now,
            sample: None,
            marks: VecDeque::new(),
            live: false,
        }
    }
    pub fn push(&mut self, n: usize, now: Instant) {
        if self.sent == self.received {
            self.progress = now;
        }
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
        self.received = bytes;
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
        if inflight
            >= (self.rate * (self.floor + 0.060) * 1.6)
                .clamp((4 * BLOCK) as f64, 12. * 1024. * 1024.)
        {
            return f64::INFINITY;
        }
        let delay = (silence - self.floor - 0.040).max(0.);
        (inflight + n as f64) / self.rate + self.floor * 0.5 + delay * 2.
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
    reprobe: Option<Instant>,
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
            reprobe: None,
        }
    }
    pub fn join(&mut self, i: usize, now: Instant, committed: u64) {
        self.paths[i].live = true;
        if i == 0 {
            return;
        }
        self.paths[i].progress = now;
        if self.best > 0.0 && self.paths[i].sent == 0 {
            self.paths[i].rate = (self.best / (i as f64)).clamp(256_000., 64_000_000.);
            self.paths[i].floor = self.paths[0].floor;
        }
        if i == 1 {
            self.single_rate = self.best;
        }
        self.baseline = self.best;
        self.width = i + 1;
        self.previous = None;
        self.start = Some((self.tick, committed));
        self.votes = 0;
        self.reprobe = None;
    }
    pub fn window(&self) -> u64 {
        self.budget
    }
    pub fn choose(&self, available: [bool; N], now: Instant, n: usize) -> Option<usize> {
        (0..self.width)
            .filter(|&i| available[i] && self.paths[i].live)
            .filter_map(|i| {
                let p = &self.paths[i];
                // Bound the damage of a brand-new or blackholed auxiliary.
                if i != 0
                    && (p.stalled(now)
                        || (p.received == 0 && p.sent + n as u64 > (4 * BLOCK) as u64))
                {
                    return None;
                }
                let eta = p.eta(n, now);
                eta.is_finite().then_some((i, eta))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|v| v.0)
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
        let bdp: f64 = self
            .paths
            .iter()
            .take(self.width)
            .filter(|p| p.live)
            .map(|p| p.rate * (p.floor + 0.024))
            .sum();
        if commit >= self.budget / 2 && bdp * 2.0 > self.budget as f64 {
            self.budget = (self.budget * 2).min(super::WINDOW);
        }
        let (start, base) = *self.start.get_or_insert((tick, commit));
        let dt = tick - start;
        let span = commit - base;
        if dt > Duration::from_secs(3) {
            self.previous = None;
            self.start = Some((tick, commit));
            self.votes = 0;
            return Ok(());
        }
        if dt < Duration::from_millis(if self.width == 1 { 90 } else { 360 }) || span < 128 * 1024 {
            return Ok(());
        }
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
            if self.reprobe.is_some_and(|t| now >= t) && self.paths[1].live {
                self.join(1, now, commit);
            }
            return Ok(());
        }
        // Do not vote when the primary did not have a full sampling interval.
        if self.baseline == 0.0 {
            self.baseline = rate;
            self.best = rate;
            return Ok(());
        }
        if steady > self.baseline * 1.06 && rate > self.baseline * 1.06 {
            self.best = steady;
            self.votes = 0;
            let sustained = last.is_some_and(|(bytes, elapsed)| {
                bytes as f64 / elapsed.as_secs_f64() > self.baseline * 1.06
            }) && steady > self.baseline * 1.15;
            if self.width == 2
                && commit >= 3 * 1024 * 1024
                && sustained
                && self.paths[1].live
                && self.paths[1].received > 0
            {
                self.request = 3;
                if self.reprobe.is_some_and(|t| now >= t) && self.paths[2].live {
                    self.join(2, now, commit);
                }
            }
        } else {
            self.votes += 1;
            if self.votes >= 3 {
                self.width -= 1;
                self.previous = None;
                self.best = self.baseline;
                // Dropping lane three restores the original 1 -> 2 comparison.
                // Measuring two paths against themselves would drain a useful lane.
                self.baseline = if self.width == 2 {
                    self.single_rate
                } else {
                    0.
                };
                self.reprobe = Some(now + Duration::from_secs(4));
                self.votes = 0;
                metrics::narrow();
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
}
