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
    timeout(
        Duration::from_secs(14),
        super::peer::dial_inner(resolver, tag, host, port, None, refresh_v6, connect),
    )
    .await
    .context("QUIC handshake deadline")?
}
