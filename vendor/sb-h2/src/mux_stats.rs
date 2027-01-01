//! Aggregates for client-side direct XMUX only. No destinations, credentials,
//! IPs or individual request data. Live counters include draining transports.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! define {
    ($($id:ident => $key:literal),+ $(,)?) => {
        $(pub(super) static $id: AtomicU64 = AtomicU64::new(0);)+
        pub fn snapshot() -> Vec<(&'static str, u64)> {
            vec![$(($key, $id.load(Relaxed))),+]
        }
    };
}
define! {
    TCP => "tcp_opened", LIVE => "tcp_live", POSTS => "posts",
    ACTIVE => "in_flight", REUSED => "reused", EXPAND => "expanded",
    AVOID => "busy_avoided", WAIT => "pool_waits", RETRY => "header_retries",
    CHECK => "first_checks", TIMEOUT => "header_timeouts", RESET => "stream_resets",
    TX => "posted_tx", RX => "read_rx",
    PREPARE => "prepared", UP => "bulk_uploads", DOWN => "bulk_downloads",
}

pub fn prepared() {
    PREPARE.fetch_add(1, Relaxed);
}
pub fn expanded() {
    EXPAND.fetch_add(1, Relaxed);
}
pub fn avoided() {
    AVOID.fetch_add(1, Relaxed);
}
pub fn waited() {
    WAIT.fetch_add(1, Relaxed);
}
pub fn retried() {
    RETRY.fetch_add(1, Relaxed);
}

pub(super) struct Physical;
impl Physical {
    pub(super) fn opened() -> Self {
        TCP.fetch_add(1, Relaxed);
        LIVE.fetch_add(1, Relaxed);
        Self
    }
}
impl Drop for Physical {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Relaxed);
    }
}
