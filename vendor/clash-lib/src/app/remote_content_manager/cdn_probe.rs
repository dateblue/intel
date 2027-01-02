//! A manual test may replace one incomplete CDN tunnel, never a target
//! transaction. The caller owns one deadline for both dials, TLS and HTTP.
use super::{AnyOutboundHandler, Probe, Session, ThreadSafeDNSResolver};
use crate::proxy::{ConnectedStream, utils::family_race::TEST_DEADLINE};
use std::{io, time::Duration};
use tokio::time::{Instant, timeout_at};

fn can_repeat(trace: &sb_cdn::probe::Trace, timed_out: bool) -> bool {
    if trace.status.is_some_and(|s| s != 200) {
        return false;
    }
    // No second attempt for a rejection, invalid ENC, certificate failure,
    // changed uplink, target TLS or HTTP response.
    timed_out || (trace.reused && trace.status.is_none() && trace.phase == "get")
}

pub(super) async fn connect(
    outbound: &AnyOutboundHandler,
    sess: &Session,
    resolver: ThreadSafeDNSResolver,
    budget: Duration,
    deadline: Instant,
    sample: &mut Probe,
) -> (io::Result<ConnectedStream>, Duration) {
    let begun = Instant::now();
    let mut isolated = false;
    loop {
        // The built-in UI requests nine seconds. Leave its usual first
        // five seconds intact, reserve the balance for a fresh path.
        let split = !isolated && budget >= Duration::from_secs(8);
        let until = if split {
            (begun + Duration::from_secs(5)).min(deadline)
        } else {
            deadline
        };
        let task = TEST_DEADLINE.scope(until, outbound.connect_stream(sess, resolver.clone()));
        let (result, trace) = sb_cdn::probe::measure(isolated, timeout_at(until, task)).await;
        let result = result.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "CDN probe timed out",
            ))
        });
        let timeout = trace.open_timeout
            || result
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut);
        let status = if timeout {
            "timeout"
        } else if result.is_err() {
            "failed"
        } else {
            "ok"
        };
        let phases: Vec<_> = trace
            .times
            .iter()
            .map(|(name, elapsed)| serde_json::json!([name, elapsed.as_millis()]))
            .collect();
        sample.cdn.push(serde_json::json!({
            "protocol":trace.protocol, "isolated":isolated, "reused":trace.reused,
            "stage":trace.phase, "phases":phases, "status":status, "get_status":trace.status
        }));
        if result.is_err()
            && !isolated
            && can_repeat(&trace, timeout)
            && deadline.saturating_duration_since(Instant::now()) >= Duration::from_millis(1500)
            && sample.network == crate::proxy::utils::quic_dial::epoch()
        {
            isolated = true;
            continue;
        }
        return (result, begun.elapsed());
    }
}
