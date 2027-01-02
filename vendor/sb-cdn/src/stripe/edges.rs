//! Estimates live with the configured outbound, never in a process-wide IP cache.
//! The weak registry is for the authenticated control panel only.
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::time::Instant;

static VIEWS: Mutex<VecDeque<Weak<EdgeHistory>>> = Mutex::new(VecDeque::new());
static SERIAL: AtomicU64 = AtomicU64::new(1);
const TTL: Duration = Duration::from_secs(45);

#[derive(Default)]
struct State {
    rate: [Option<(Instant, f64)>; 2],
    failures: u8,
    retry: Option<Instant>,
    slow_until: Option<Instant>,
}

pub struct EdgeHistory {
    epoch: u64,
    tag: String,
    slot: usize,
    v6: bool,
    opened: AtomicU64,
    id: u64,
    state: Mutex<State>,
    down: AtomicU64,
    up: AtomicU64,
    misses: AtomicU64,
}
pub struct EdgeView {
    pub id: u64,
    pub node: String,
    pub slot: usize,
    pub v6: bool,
    pub opened: u64,
    pub slow: bool,
    pub down: u64,
    pub up: u64,
    pub failures: u64,
    pub cooling: bool,
}
pub fn edge_views(epoch: u64) -> Vec<EdgeView> {
    let mut list = VIEWS.lock().unwrap();
    list.retain(|e| e.strong_count() != 0);
    let mut views: Vec<_> = list
        .iter()
        .filter_map(Weak::upgrade)
        .filter(|e| e.epoch == epoch)
        .map(|e| EdgeView {
            id: e.id,
            node: e.tag.clone(),
            slot: e.slot,
            v6: e.v6,
            opened: e.opened.load(Relaxed),
            slow: e.slow(),
            down: e.down.load(Relaxed),
            up: e.up.load(Relaxed),
            failures: e.misses.load(Relaxed),
            cooling: e.rank().0,
        })
        .collect();
    views.sort_by(|a, b| (&a.node, a.slot, a.id).cmp(&(&b.node, b.slot, b.id)));
    views
}
impl EdgeHistory {
    pub fn new(epoch: u64, tag: &str, slot: usize, v6: bool) -> Arc<Self> {
        let this = Arc::new(Self {
            epoch,
            tag: tag.to_owned(),
            slot,
            v6,
            opened: 0.into(),
            id: SERIAL.fetch_add(1, Relaxed),
            state: Default::default(),
            down: 0.into(),
            up: 0.into(),
            misses: 0.into(),
        });
        let mut list = VIEWS.lock().unwrap();
        list.retain(|e| e.strong_count() != 0);
        if list.len() >= 256 {
            list.pop_front();
        }
        list.push_back(Arc::downgrade(&this));
        this
    }
    pub fn primary_opened(&self) {
        self.opened.fetch_add(1, Relaxed);
    }
    // Delivery stalls and hard failures are distinct. A congestion hint
    // changes the next dial, without blacklisting a live edge.
    pub(super) fn congested(&self) {
        self.state.lock().unwrap().slow_until = Some(Instant::now() + Duration::from_secs(15));
    }
    pub fn slow(&self) -> bool {
        self.state
            .lock()
            .unwrap()
            .slow_until
            .is_some_and(|t| t > Instant::now())
    }
    pub fn rank(&self) -> (bool, i32) {
        self.rank_at(Instant::now())
    }
    fn rank_at(&self, now: Instant) -> (bool, i32) {
        let (cooling, _, score) = self.preference_at(now);
        (cooling, score)
    }
    // After backoff allow this edge to prove itself in the background of a
    // busy session before assigning the next interactive flow to it.
    pub fn preference(&self) -> (bool, bool, i32) {
        self.preference_at(Instant::now())
    }
    fn preference_at(&self, now: Instant) -> (bool, bool, i32) {
        let s = self.state.lock().unwrap();
        let score = |dir: usize| {
            s.rate[dir]
                .filter(|(at, _)| now.saturating_duration_since(*at) < TTL)
                .map_or(0, |(_, r)| {
                    (r / 1_048_576.).log2().clamp(-4., 8.).round() as i32
                })
        };
        let cooling = s.retry.is_some_and(|t| now < t);
        let recovering = s
            .retry
            .is_some_and(|t| now.saturating_duration_since(t) < TTL);
        (cooling, recovering, -(3 * score(0) + score(1)))
    }
    pub fn failed(&self) {
        self.misses.fetch_add(1, Relaxed);
        let mut s = self.state.lock().unwrap();
        s.retry = Some(Instant::now() + Duration::from_secs(2 << s.failures.min(3)));
        s.failures = (s.failures + 1).min(3);
    }
    fn update(&self, dir: usize, now: Instant, rate: f64) {
        let mut s = self.state.lock().unwrap();
        let blend = s.rate[dir]
            .filter(|(at, _)| now.saturating_duration_since(*at) < TTL)
            .map_or(rate, |(_, previous)| 0.65 * previous + 0.35 * rate);
        s.rate[dir] = Some((now, blend));
        if dir == 0 && s.retry.is_some_and(|t| now >= t) {
            s.retry = None;
            s.failures = 0;
        }
    }
}
#[derive(Default)]
pub(super) struct Samples {
    windows: [Option<(Instant, u64)>; 2],
}
impl Samples {
    // One atomic per block. Only completed bulk intervals touch the estimator.
    pub fn add(&mut self, edge: &EdgeHistory, dir: usize, count: u64, now: Instant) {
        if count == 0 {
            return;
        }
        if dir == 0 {
            edge.down.fetch_add(count, Relaxed);
        }
        let (at, n) = self.windows[dir].get_or_insert((now, 0));
        let dt = now.saturating_duration_since(*at);
        if dt > Duration::from_secs(1) {
            *at = now;
            *n = 0;
            return;
        }
        *n += count;
        if dt >= Duration::from_millis(200) && *n >= 128 * 1024 {
            edge.update(dir, now, *n as f64 / dt.as_secs_f64());
            *at = now;
            *n = 0;
        }
    }
}
pub(super) fn assigned(edge: &EdgeHistory, n: usize) {
    edge.up.fetch_add(n as u64, Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_edges_age_out_and_cooldown_expires() {
        let a = EdgeHistory::new(7, "test", 1, true);
        let b = EdgeHistory::new(8, "test", 1, false);
        let now = Instant::now();
        let mut sample = Samples::default();
        sample.add(&a, 0, 32_768, now);
        sample.add(&a, 0, 2_097_152, now + Duration::from_millis(250));
        assert!(a.rank_at(now + Duration::from_secs(1)) < b.rank());
        assert_eq!(a.rank_at(now + Duration::from_secs(46)), b.rank());
        a.congested();
        assert!(a.slow() && !b.slow() && !a.rank().0);
        a.failed();
        assert!(a.rank().0 && !b.rank().0);
        let later = now + Duration::from_secs(20);
        assert!(!a.rank_at(later).0);
        assert!(a.preference_at(later).1);
        assert!(!a.preference_at(later + TTL).1);
        a.update(1, later, 1_000_000.);
        assert!(a.preference_at(later).1);
        a.update(0, later, 4_000_000.);
        assert!(!a.preference_at(later).1);
        assert_eq!(
            edge_views(7)
                .into_iter()
                .find(|r| r.id == a.id)
                .unwrap()
                .down,
            2_129_920
        );
        assert!(!edge_views(8).iter().any(|r| r.id == a.id));
    }
}
