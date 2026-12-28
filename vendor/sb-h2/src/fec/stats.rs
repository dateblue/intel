//! Process totals. No destination, payload, user or ticket is recorded.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
static COUNTS: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
pub fn snapshot() -> [(&'static str, u64); 12] {
    let keys = [
        "whole_bytes",
        "data_piece_bytes",
        "xor_piece_bytes",
        "repair_bytes",
        "reconstructed_bytes",
        "verified_40ms",
        "gap_fills",
        "wide_tx",
        "solo_tx",
        "attach_failed",
        "live_opened",
        "rescued_solo_bytes",
    ];
    std::array::from_fn(|i| (keys[i], COUNTS[i].load(Relaxed)))
}
fn add(i: usize, n: usize) {
    COUNTS[i].fetch_add(n as u64, Relaxed);
}
pub(super) fn wire(frame: &[u8]) {
    if frame.len() > super::HEADER {
        add(
            if frame[0] == b'S' {
                0
            } else if frame[1] == 0x12 {
                2
            } else {
                1
            },
            frame.len() - super::HEADER,
        );
    }
}
pub(super) fn reply(n: usize) {
    add(3, n - super::HEADER);
}
pub(super) fn reconstructed(n: usize) {
    add(4, n);
}
pub(super) fn early() {
    add(5, 1);
}
pub(super) fn gap() {
    add(6, 1);
}
pub(super) fn shift(wide: bool) {
    add(if wide { 7 } else { 8 }, 1);
}
pub(super) fn failed() {
    add(9, 1);
}
pub(super) fn rescued(n: usize) {
    add(11, n);
}
pub(super) fn opened() {
    add(10, 1);
}
