//! Race independently resolved QUIC handshakes, never user streams.
use crate::app::dns::ThreadSafeDNSResolver;
use std::{future::Future, net::{IpAddr,SocketAddr}, time::Duration};
use anyhow::{Context, Result, bail};
use tokio::time::timeout;

pub(crate) static LINK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) fn epoch() -> u64 {
    LINK.load(std::sync::atomic::Ordering::Acquire)
}
pub(crate) fn link_changed() {
    LINK.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

use super::family_race::race;

pub(crate) async fn dial<T, F, Fut>(
    resolver: &ThreadSafeDNSResolver, host: &str, port: u16, connect: F,
) -> Result<T>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: Future<Output=Result<T>>,
{
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return connect(SocketAddr::new(ip, port)).await;
    }
    let node=crate::app::dns::proxy_server_resolver(resolver);
    let Some(plan)=node.sb_plan() else {
        let ip = node.resolve(host,false).await?.context("QUIC peer has no IP")?;
        return connect(SocketAddr::new(ip, port)).await;
    };
    let strategy=plan.strategy.as_str();
    let attempt = |v6:bool| {
        let node = &node;
        let connect = &connect;
        async move {
            let ip = if v6 {
                IpAddr::V6(node.resolve_v6(host,false).await?.context("no usable AAAA")?)
            } else {
                IpAddr::V4(node.resolve_v4(host,false).await?.context("no usable A")?)
            };
            let family=if v6 {"IPv6"} else {"IPv4"};
            tracing::debug!(family, port, "trying QUIC peer");
            let connected = connect(SocketAddr::new(ip,port)).await?;
            tracing::debug!(family, port, "QUIC peer ready");
            Ok::<T,anyhow::Error>(connected)
        }
    };
    let start = epoch();
    let candidate = timeout(Duration::from_secs(14), async {
        match strategy {
            "ipv4_only" => attempt(false).await,
            "ipv6_only" => attempt(true).await,
            _ => {
                let first = strategy == "prefer_ipv6";
                race(attempt(first),attempt(!first),Duration::from_millis(250)).await
            }
        }
    }).await.context("QUIC handshake deadline")??;
    if start != epoch() { bail!("uplink changed during QUIC handshake") }
    Ok(candidate)
}
