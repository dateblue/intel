//! Estimate *changes* in the forward and feedback queues for one direction
//! of one stream. No clock synchronisation, absolute timestamps or subtraction
//! of timestamps from different machines. Only local bytes determine credit.
use tokio::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(12);
const GAP: Duration = Duration::from_millis(900);
const LOCAL_WAIT: u16 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Evidence {
    Unknown,
    Clear,
    Return,
    Forward,
    Consumer,
}

struct Anchor {
    sent: Instant,
    acknowledged: Instant,
    remote_us: u64,
    held_ms: u16,
    previous: (Instant, u64, Instant),
    min_out: i64,
    min_back: i64,
}

#[derive(Default)]
pub(super) struct Direction(Option<Anchor>);

impl Direction {
    pub(super) fn sample(
        &mut self,
        sent: Instant,
        now: Instant,
        remote_us: u64,
        held_ms: u16,
    ) -> Evidence {
        use Evidence::*;
        let lag = now.saturating_duration_since(sent);
        if held_ms >= LOCAL_WAIT {
            // Local read/flush backpressure is not path loss. Don't let
            // this observation become a baseline for the next burst.
            self.0 = None;
            return Consumer;
        }
        if lag > GAP || lag + Duration::from_millis(2) < Duration::from_millis(held_ms.into()) {
            self.0 = None;
            return Unknown;
        }
        if let Some(a) = &mut self.0 {
            let (prev_sent, prev_remote, prev_ack) = a.previous;
            let remote_step = remote_us.checked_sub(prev_remote);
            if now.saturating_duration_since(a.acknowledged) <= WINDOW
                && now.saturating_duration_since(prev_ack) < GAP
                && sent >= prev_sent
                && sent.saturating_duration_since(prev_sent) < GAP
                && remote_step.is_some_and(|delta| delta <= GAP.as_micros() as u64)
                && remote_us.saturating_sub(a.remote_us) <= 14_000_000
            {
                let rx = (remote_us - a.remote_us) as i64;
                let tx = sent.duration_since(a.sent).as_micros() as i64;
                let ack = now.saturating_duration_since(a.acknowledged).as_micros() as i64;
                // Arrival clock is captured before writing to the application.
                let out = rx - tx;
                let back = ack - rx - (i64::from(held_ms) - i64::from(a.held_ms)) * 1000;
                a.min_out = a.min_out.min(out);
                a.min_back = a.min_back.min(back);
                a.previous = (sent, remote_us, now);
                let forward = out - a.min_out;
                let reverse = back - a.min_back;
                // A single mark may coalesce four milliseconds of data.
                // Reject timings physically incompatible with our local RTT.
                if forward + reverse > lag.as_micros() as i64 + 12_000 {
                    self.0 = None;
                    return Unknown;
                }
                return if forward >= 32_000 {
                    Forward
                } else if reverse >= 32_000 && forward < 16_000 {
                    Return
                } else {
                    Clear
                };
            }
        }
        self.0 = Some(Anchor {
            sent,
            acknowledged: now,
            remote_us,
            held_ms,
            previous: (sent, remote_us, now),
            min_out: 0,
            min_back: 0,
        });
        Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::{Evidence::*, *};
    #[test]
    fn same_rtt_growth_has_different_causes() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        for (extra, hold, expected) in [
            (0, 0, Return),
            (65, 0, Forward),
            (35, 0, Forward),
            (0, 65, Consumer),
        ] {
            let mut path = Direction::default();
            let offset = u64::MAX - 2_000_000;
            assert_eq!(path.sample(t, t + ms(70), offset, 0), Unknown);
            assert_eq!(
                path.sample(
                    t + ms(100),
                    t + ms(235),
                    offset + (100 + extra) * 1000,
                    hold
                ),
                expected
            );
        }
    }
    #[test]
    fn rejects_reversed_clock_and_expires_after_silence() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut d = Direction::default();
        assert_eq!(d.sample(t, t + ms(40), 90_000, 0), Unknown);
        assert_eq!(d.sample(t + ms(50), t + ms(95), 4, 0), Unknown);
        assert_eq!(d.sample(t + ms(60), t + ms(110), u64::MAX, 0), Unknown);
        assert_eq!(d.sample(t + ms(1600), t + ms(1660), 100, 0), Unknown);
    }
}
