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
pub(super) fn retry(n: usize) {
    REPLAY.fetch_add(n as u64, Relaxed);
}
pub(super) fn narrow() {
    SHRINK.fetch_add(1, Relaxed);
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
