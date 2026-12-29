//! Bound both address resolution and QUIC establishment, including literals.
use crate::app::dns::ThreadSafeDNSResolver;
use anyhow::{Context, Result};
use std::{future::Future, net::SocketAddr, time::Duration};
use tokio::time::timeout;

pub(crate) static LINK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) fn epoch() -> u64 {
    LINK.load(std::sync::atomic::Ordering::Acquire)
}
pub(crate) fn link_changed() {
    sb_h2::network_changed();
    LINK.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    super::peer::uplink_changed();
}

pub(crate) async fn dial<T, F, Fut>(
    resolver: &ThreadSafeDNSResolver,
    tag: &str,
    host: &str,
    port: u16,
    refresh_v6: bool,
    connect: F,
) -> Result<(T, SocketAddr)>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: Future<Output = Result<T>>,
{
    // Leave the foreground observation in place for a cached IPv4
    // connection's opportunistic IPv6 refresh. HY2 literals bypass this
    // path, so explicitly scope these observations to domain dials.
    let observation = (!refresh_v6
        && host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_err())
    .then(|| super::dial_status::Attempt::new(tag, epoch()));
    let result = timeout(
        Duration::from_secs(14),
        super::peer::dial_inner(
            resolver,
            tag,
            host,
            port,
            super::peer::NodeDial::Quic { refresh_v6 },
            |addr| {
                if let Some(attempt) = &observation {
                    attempt.connecting(addr.ip().to_canonical().is_ipv6());
                }
                connect(addr)
            },
        ),
    )
    .await;
    if let Some(attempt) = observation {
        attempt.finish(match &result {
            Ok(Ok(_)) => "ready",
            Ok(Err(_)) => "failed",
            Err(_) => "timeout",
        });
    }
    result.context("QUIC handshake deadline")?
}
