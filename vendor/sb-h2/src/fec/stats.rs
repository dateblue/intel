//! Process totals. No destination, payload, user or ticket is recorded.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
static COUNTS: [AtomicU64; 34] = [const { AtomicU64::new(0) }; 34];
pub fn snapshot() -> [(&'static str, u64); 34] {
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
        "cc_streams",
        "cc_delivered",
        "cc_samples",
        "cc_backoffs",
        "cc_paced",
        "cc_saved_parity",
        "cc_reports",
        "standby_ready",
        "standby_failed",
        "cc_first_grants",
        "delivered_rx",
        "verified_40ms_bytes",
        "cc_timed_reports",
        "cc_return_queued",
        "cc_forward_queued",
        "cc_consumer_busy",
        "cc_budget_skips",
        "cc_probe_lost",
        "mux_retired_headers",
        "mux_first_checks",
        "cc_feedback_bytes",
        "submitted_tx",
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
pub(super) fn early(n: usize) {
    add(5, 1);
    add(23, n);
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

pub(super) fn joined() {
    add(12, 1)
}
pub(super) fn delivered(n: u64) {
    COUNTS[13].fetch_add(n, Relaxed);
}
pub(super) fn sample() {
    add(14, 1)
}
pub(super) fn pressure() {
    add(15, 1)
}
pub(super) fn paced() {
    add(16, 1)
}
pub(super) fn suppressed(n: usize) {
    add(17, n)
}
pub(super) fn reported() {
    add(18, 1)
}
pub fn standby(ready: bool) {
    add(if ready { 19 } else { 20 }, 1)
}
pub(super) fn first_grant() {
    add(21, 1)
}

pub(super) fn submitted(n: usize) {
    add(33, n)
}
pub(super) fn received(n: usize) {
    add(22, n)
}
pub(super) fn timed() {
    add(24, 1)
}
pub(super) fn reverse() {
    add(25, 1)
}
pub(super) fn forward() {
    add(26, 1)
}
pub(super) fn busy() {
    add(27, 1)
}
pub(super) fn cache_full() {
    add(28, 1)
}
pub(super) fn redundant() {
    add(29, 1)
}
pub(crate) fn retired_headers() {
    add(30, 1)
}
pub(crate) fn first_check() {
    add(31, 1)
}
pub(super) fn report_bytes(n: usize) {
    add(32, n)
}
