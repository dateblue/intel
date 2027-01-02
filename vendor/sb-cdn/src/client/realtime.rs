//! Split HTTP only. A train of small writes can spend all eight POSTs at
//! the start of each RTT. Use ACK spacing to keep a slot free and bound
//! batching. The first writes and sustained bulk never wait for a timer.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

const SMALL: usize = 16 * 1024;
const MAX_WAIT: Duration = Duration::from_millis(32);

pub(super) struct Cadence {
    last: Option<Instant>,
    rtt: Duration,
    gap: Arc<Mutex<Gap>>,
}
#[derive(Default)]
struct Gap {
    head: u64,
    later: usize,
    last_retry: Option<Instant>,
}
pub(super) struct Watch {
    seq: u64,
    deadline: Instant,
    gap: Arc<Mutex<Gap>>,
}
impl Cadence {
    pub(super) fn new(rtt: Duration) -> Self {
        Self {
            last: None,
            rtt: rtt.clamp(Duration::from_millis(5), Duration::from_secs(2)),
            gap: Default::default(),
        }
    }
    pub(super) fn next(&self, live: usize) -> Option<Instant> {
        if live < 3 {
            return None;
        }
        let step = (self.rtt / (super::POSTS as u32 - 1)).min(MAX_WAIT);
        if step < Duration::from_millis(2) {
            return None;
        }
        self.last.map(|p| p + step)
    }
    pub(super) fn start(&mut self, seq: u64, n: usize, now: Instant) -> Option<Watch> {
        self.last = (n <= SMALL).then_some(now);
        self.last.map(|at| Watch {
            seq,
            gap: self.gap.clone(),
            deadline: at + (self.rtt * 3).clamp(Duration::from_millis(750), Duration::from_secs(3)),
        })
    }
    pub(super) fn ack(&mut self, head: u64, later: usize, elapsed: Duration) {
        let mut g = self.gap.lock().unwrap();
        g.head = head;
        g.later = later;
        if elapsed <= Duration::from_secs(2) {
            self.rtt = (self.rtt * 7 + elapsed) / 8;
        }
    }
}
impl Watch {
    fn take(&self, now: Instant) -> bool {
        let mut g = self.gap.lock().unwrap();
        if now < self.deadline
            || g.head != self.seq
            || g.later < 2
            || g.last_retry
                .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(3))
        {
            return false;
        }
        g.last_retry = Some(now);
        true
    }
    pub(super) async fn retry(self) {
        tokio::time::sleep_until(self.deadline).await;
        if !self.take(Instant::now()) {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_and_large_packets_bypass_spacing() {
        let mut c = Cadence::new(Duration::from_millis(700));
        let t = Instant::now();
        assert!(c.next(5).is_none());
        c.start(0, 1400, t);
        assert!(c.next(2).is_none());
        assert_eq!(c.next(3), Some(t + MAX_WAIT));
        assert!(c.start(1, SMALL + 1, t).is_none());
        assert!(c.next(7).is_none());
    }
    #[test]
    fn one_retry_only_at_the_head_with_two_later_acks() {
        let rtt = Duration::from_millis(100);
        let mut c = Cadence::new(rtt);
        let t = Instant::now();
        let a = c.start(1, 100, t).unwrap();
        let b = c.start(2, 100, t).unwrap();
        let later = t + Duration::from_secs(1);
        c.ack(1, 1, rtt);
        assert!(!a.take(later));
        c.ack(1, 2, rtt);
        assert!(!a.take(t) && !b.take(later));
        assert!(a.take(later));
        c.ack(2, 2, rtt);
        assert!(!b.take(later));
        assert!(b.take(later + Duration::from_secs(3)));
    }
}
