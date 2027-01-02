use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
static DUAL: AtomicU64 = AtomicU64::new(0);
static TRIPLE: AtomicU64 = AtomicU64::new(0);
static MISS: AtomicU64 = AtomicU64::new(0);
static SHRINK: AtomicU64 = AtomicU64::new(0);
static REPLAY: AtomicU64 = AtomicU64::new(0);
static UP: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static DOWN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
pub(super) fn joined(i: usize) {
    if i == 1 {
        DUAL.fetch_add(1, Relaxed);
    } else if i == 2 {
        TRIPLE.fetch_add(1, Relaxed);
    }
}
pub(super) fn missed() {
    MISS.fetch_add(1, Relaxed);
}
static PROBES: AtomicU64 = AtomicU64::new(0);
static SWITCH: AtomicU64 = AtomicU64::new(0);
static REPORTS: AtomicU64 = AtomicU64::new(0);
static REMOTE_PARK: AtomicU64 = AtomicU64::new(0);
static REMOTE_PROBE: AtomicU64 = AtomicU64::new(0);
static REMOTE_SWITCH: AtomicU64 = AtomicU64::new(0);
static REMOTE_RETRY: AtomicU64 = AtomicU64::new(0);
static HEDGE: AtomicU64 = AtomicU64::new(0);
pub(super) fn hedge() {
    HEDGE.fetch_add(1, Relaxed);
}
static FALLBACK: AtomicU64 = AtomicU64::new(0);
static JOIN_FAILED: AtomicU64 = AtomicU64::new(0);
static DISCONNECTED: AtomicU64 = AtomicU64::new(0);
pub(super) fn enabled() {
    REPORTS.fetch_add(1, Relaxed);
}
pub(super) fn substitute() {
    FALLBACK.fetch_add(1, Relaxed);
}
pub(super) fn failed_open() {
    JOIN_FAILED.fetch_add(1, Relaxed);
    missed();
}
pub(super) fn disconnected() {
    DISCONNECTED.fetch_add(1, Relaxed);
    missed();
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Changes {
    pub parks: u32,
    pub reprobes: u32,
    pub switches: u32,
    pub rescue: u64,
}
impl Changes {
    pub fn record(self, remote: bool) {
        let counters = if remote {
            [&REMOTE_PARK, &REMOTE_PROBE, &REMOTE_SWITCH, &REMOTE_RETRY]
        } else {
            [&SHRINK, &PROBES, &SWITCH, &REPLAY]
        };
        for (counter, delta) in counters.into_iter().zip([
            self.parks as u64,
            self.reprobes as u64,
            self.switches as u64,
            self.rescue,
        ]) {
            if delta > 0 {
                counter.fetch_add(delta, Relaxed);
            }
        }
    }
}
pub(super) fn up(i: usize, n: usize) {
    UP[i].fetch_add(n as u64, Relaxed);
}
pub(super) fn down(i: usize, n: usize) {
    DOWN[i].fetch_add(n as u64, Relaxed);
}
pub(crate) fn append(v: &mut Vec<(&'static str, u64)>) {
    for (name, s) in [
        ("stripe_dual", &DUAL),
        ("stripe_triple", &TRIPLE),
        ("stripe_hedge", &HEDGE),
        ("stripe_substitute", &FALLBACK),
        ("stripe_open_failed", &JOIN_FAILED),
        ("stripe_disconnected", &DISCONNECTED),
        ("stripe_reprobe", &PROBES),
        ("stripe_switch", &SWITCH),
        ("stripe_feedback_sessions", &REPORTS),
        ("stripe_remote_narrow", &REMOTE_PARK),
        ("stripe_remote_reprobe", &REMOTE_PROBE),
        ("stripe_remote_switch", &REMOTE_SWITCH),
        ("stripe_remote_rescue_bytes", &REMOTE_RETRY),
        ("stripe_failed", &MISS),
        ("stripe_narrow", &SHRINK),
        ("stripe_rescue_bytes", &REPLAY),
        ("stripe_up_1", &UP[0]),
        ("stripe_up_2", &UP[1]),
        ("stripe_up_3", &UP[2]),
        ("stripe_down_1", &DOWN[0]),
        ("stripe_down_2", &DOWN[1]),
        ("stripe_down_3", &DOWN[2]),
    ] {
        v.push((name, s.load(Relaxed)));
    }
}
