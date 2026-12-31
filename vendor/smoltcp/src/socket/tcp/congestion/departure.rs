//! The timer can be late by one poll. Repay at most one millisecond,
//! only while continuously backlogged. Never bank unused time over idle.
pub(super) fn deadline(now: u64, next: u64, queued: bool, spacing: u64) -> u64 {
    let credit = if queued && next != 0 { 1000 } else { 0 };
    next.max(now.saturating_sub(credit)).saturating_add(spacing)
}

pub(super) fn drain_limit(delivered: u64, limited: Option<u64>) -> Option<u64> {
    limited.filter(|end| *end > delivered)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn initial_and_idle_flights_have_no_banked_credit() {
        assert_eq!(deadline(200_000, 0, true, 300), 200_300);
        assert_eq!(deadline(200_000, 50_000, false, 300), 200_300);
        assert_eq!(deadline(200_000, 50_000, true, 300), 199_300);
        assert_eq!(deadline(200_000, 200_100, false, 300), 200_400);
        assert_eq!(deadline(u64::MAX, 0, false, 300), u64::MAX);
    }
    #[test]
    fn drained_tail_does_not_leak_into_next_burst() {
        assert_eq!(drain_limit(7, Some(7)), None);
        assert_eq!(drain_limit(7, Some(6)), None);
        assert_eq!(drain_limit(7, Some(8)), Some(8));
    }
}
