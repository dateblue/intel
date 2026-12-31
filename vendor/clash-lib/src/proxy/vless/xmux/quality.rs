//! Per bundle. Only transport observations are used, not application latency,
//! target throughput, estimated UDP loss, or the time spent waiting for a slot.
use std::time::{Duration, Instant};

#[derive(Default)]
struct Lane {
    serial: usize,
    serving: bool,
    first_slow: Option<Instant>,
    last_bad: Option<Instant>,
    stalled: bool,
}

#[derive(Default)]
pub(super) struct Quality {
    lanes: [Lane; 3],
    // Sample min for the same peer/path, shared with cold auxiliary lanes.
    baseline: Option<(usize, Instant)>,
    until: Option<Instant>,
    conserve: Option<Instant>,
    protect: Option<Instant>,
}

// Kept only by groups with identical immutable endpoint, peer address,
// binding, mark and uplink epoch. Never refresh a timer from a shared hint.
#[derive(Default)]
pub(super) struct Path {
    until: Option<Instant>,
    conserve: Option<Instant>,
    protect: Option<Instant>,
}
impl Path {
    pub(super) fn combine(&mut self, q: &Quality, now: Instant) -> (bool, u8) {
        self.conserve = self.conserve.max(q.conserve);
        if live(self.conserve, now) {
            self.until = None;
            self.protect = None;
            return (false, 2);
        }
        let local = q.decision(now);
        // A pre-cooldown observation must never resurrect after cooldown.
        if local.0
            && q.until.is_some_and(|end| {
                self.conserve
                    .is_none_or(|t| end >= t + Duration::from_secs(20))
            })
        {
            self.until = self.until.max(q.until);
            self.protect = self.protect.max(q.protect);
        }
        (live(self.until, now), u8::from(live(self.protect, now)))
    }
}
fn live(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_some_and(|v| now < v)
}

impl Quality {
    pub(super) fn reset(&mut self, lane: usize) {
        self.lanes[lane] = Lane::default();
    }

    pub(super) fn ping(
        &mut self,
        lane: usize,
        (serial, ms): (usize, usize),
        stalled: bool,
        now: Instant,
    ) {
        let l = &mut self.lanes[lane];
        // A standby-only POST is not a second congested business lane.
        // Consume its serial so a delayed warm-up PONG cannot be re-used
        // on the first real header, even after the socket has gone idle.
        if lane != 0 && !l.serving {
            l.serial = serial;
            return;
        }
        let new_stall = stalled && !l.stalled;
        l.stalled = stalled;
        if new_stall {
            self.bad(lane, true, now);
        } else if serial != 0 && serial != l.serial {
            l.serial = serial;
            self.observe(lane, ms, now);
        }
    }

    pub(super) fn observe(&mut self, lane: usize, ms: usize, now: Instant) {
        self.lanes[lane].serving = true;
        let ms = ms.clamp(1, 60000);
        let Some((base, at)) = self.baseline else {
            self.baseline = Some((ms, now));
            return;
        };
        if ms < base || now.duration_since(at) > Duration::from_secs(60) {
            self.baseline = Some((ms, now));
            return;
        }
        if ms > (2 * base + 50).max(100) {
            let severe = ms > (4 * base + 100).max(300);
            // Multiple concurrent POSTs can all wait on the same scheduling
            // turn. Require a second distinct interval for a modest side
            // delay before it can suppress the entire path for 15 seconds.
            if lane != 0 && !severe {
                let first = &mut self.lanes[lane].first_slow;
                if first.is_none_or(|at| now.saturating_duration_since(at) > Duration::from_secs(2))
                {
                    *first = Some(now);
                    return;
                }
                if first
                    .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(80))
                {
                    return;
                }
            }
            self.lanes[lane].first_slow = None;
            self.bad(lane, severe, now);
        } else {
            self.lanes[lane].first_slow = None;
        }
    }

    fn bad(&mut self, lane: usize, severe: bool, now: Instant) {
        let previous = self.lanes[lane].last_bad.replace(now);
        // Two slow carriers can mean a shared queue. Give this signal priority
        // over late repairs to avoid adding traffic while a bottleneck drains.
        if self.lanes.iter().enumerate().any(|(i, l)| {
            i != lane
                && (l.stalled
                    || l.last_bad
                        .is_some_and(|t| now.duration_since(t) < Duration::from_secs(5)))
        }) {
            self.conserve = Some(now + Duration::from_secs(15));
            self.until = None;
            self.protect = None;
        } else if severe
            || previous.is_some_and(|t| now.duration_since(t) < Duration::from_secs(12))
        {
            self.promote(now);
        }
    }

    fn promote(&mut self, now: Instant) {
        if !live(self.conserve, now) {
            self.until = Some(now + Duration::from_secs(20));
        }
    }

    pub(super) fn repaired(&mut self, now: Instant) {
        if !live(self.conserve, now) {
            self.promote(now);
            self.protect = Some(now + Duration::from_secs(2));
        }
    }

    // Prefer another warm bundle for a new request without disturbing any
    // existing streams. A shared queue takes longer to drain than a spike.
    pub(super) fn impaired(&self, now: Instant) -> bool {
        live(self.conserve, now)
            || self.lanes[0]
                .last_bad
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(5))
    }

    pub(super) fn recent_rtt(&self, now: Instant) -> Option<usize> {
        self.baseline
            .filter(|(_, t)| now.saturating_duration_since(*t) < Duration::from_secs(60))
            .map(|v| v.0)
    }

    pub(super) fn decision(&self, now: Instant) -> (bool, u8) {
        if live(self.conserve, now) {
            (false, 2)
        } else {
            (live(self.until, now), u8::from(live(self.protect, now)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn group_signal_expires_without_amplification_and_respects_cooldown() {
        let mut path = Path::default();
        let mut old = Quality::default();
        let cold = Quality::default();
        let t = Instant::now();
        old.repaired(t);
        assert_eq!(path.combine(&old, t), (true, 1));
        assert_eq!(path.combine(&cold, t + Duration::from_secs(4)), (true, 0));
        assert_eq!(path.combine(&cold, t + Duration::from_secs(21)), (false, 0));
        let mut path = Path::default();
        let mut congested = Quality::default();
        congested.observe(0, 10, t);
        congested.observe(0, 520, t);
        congested.observe(1, 520, t);
        assert_eq!(path.combine(&congested, t), (false, 2));
        assert_eq!(path.combine(&old, t + Duration::from_secs(16)), (false, 0));
    }
    #[test]
    fn requires_distinct_observations_and_expires() {
        let now = Instant::now();
        let mut q = Quality::default();
        q.observe(0, 42, now);
        q.ping(0, (1, 165), false, now);
        q.ping(0, (1, 165), false, now);
        assert_eq!(q.decision(now), (false, 0));
        q.ping(0, (2, 155), false, now);
        assert_eq!(q.decision(now), (true, 0));
        q.repaired(now);
        assert_eq!(q.decision(now), (true, 1));
        assert_eq!(q.decision(now + Duration::from_secs(3)), (true, 0));
        assert_eq!(q.decision(now + Duration::from_secs(21)), (false, 0));
    }
    #[test]
    fn common_pressure_overrides_repair() {
        let t = Instant::now();
        let mut q = Quality::default();
        q.observe(0, 10, t);
        q.observe(0, 450, t);
        assert_eq!(q.decision(t), (true, 0));
        q.observe(2, 420, t);
        q.repaired(t);
        assert_eq!(q.decision(t), (false, 2));
        assert!(q.impaired(t + Duration::from_secs(9)));
        assert!(!q.impaired(t + Duration::from_secs(16)));
        assert_eq!(q.decision(t + Duration::from_secs(16)), (false, 0));
    }
    #[test]
    fn cold_probe_and_a_scheduler_burst_are_not_shared_pressure() {
        let t = Instant::now();
        let mut q = Quality::default();
        q.observe(0, 10, t);
        q.ping(1, (1, 540), true, t);
        q.observe(0, 550, t);
        q.observe(1, 140, t);
        q.ping(1, (1, 540), false, t);
        q.observe(1, 139, t + Duration::from_millis(2));
        assert_eq!(q.decision(t), (true, 0));
        let later = t + Duration::from_millis(100);
        q.ping(1, (2, 145), false, later);
        assert_eq!(q.decision(later), (false, 2));
    }

    #[test]
    fn high_rtt_alone_is_not_a_stall() {
        let t = Instant::now();
        let mut q = Quality::default();
        q.observe(0, 320, t);
        q.observe(0, 500, t);
        assert_eq!(q.decision(t), (false, 0));
        q.ping(0, (0, 0), true, t);
        assert_eq!(q.decision(t), (true, 0));
        q.reset(0);
        q.ping(1, (0, 0), true, t);
        assert_eq!(q.decision(t), (true, 0));
    }
}
