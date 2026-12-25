//! Establish the preferred transport before considering another family.
//! No caller application data is written inside the retry boundary.
use super::{family_race::sequential, quic_dial};
use crate::app::dns::{ThreadSafeDNSResolver, proxy_server_resolver};
use anyhow::{Result, ensure};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
};

pub(crate) async fn dial<T, F, Fut>(
    resolver: &ThreadSafeDNSResolver,
    tag: &str,
    host: &str,
    port: u16,
    connect: F,
) -> Result<(T, SocketAddr)>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: Future<Output = Result<T>>,
{
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let stamp = quic_dial::epoch();
    let current = || {
        ensure!(
            stamp == quic_dial::epoch(),
            "uplink changed during connection"
        );
        Ok::<_, anyhow::Error>(())
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let ready = connect(addr).await?;
        current()?;
        return Ok((ready, addr));
    }

    let node = proxy_server_resolver(resolver);
    let policy = node
        .sb_plan()
        .or_else(|| resolver.sb_plan())
        .map(|p| p.node_strategy(tag))
        .unwrap_or("auto");
    let strict = matches!(policy, "ipv4_only" | "ipv6_only");
    // An OS resolver returns a complete address list in one lookup. The
    // ordered SB resolver instead asks only for the current family's records.
    let system = if node.sb_plan().is_none() {
        Some(node.resolve_all(host, false).await?)
    } else {
        None
    };
    let attempt = |v6: bool| {
        let node = &node;
        let system = &system;
        let connect = &connect;
        async move {
            current()?;
            let ips = match system {
                Some(all) => all
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv6() == v6)
                    .collect(),
                None => node.family_ips(host, v6, strict).await?,
            };
            let mut last = anyhow::anyhow!(if v6 { "no usable AAAA" } else { "no usable A" });
            for ip in ips {
                current()?;
                ensure!(ip.is_ipv6() == v6, "unexpected DNS family");
                let addr = SocketAddr::new(ip, port);
                match connect(addr).await {
                    Ok(value) => return Ok((value, addr)),
                    Err(error) => last = error,
                }
            }
            Err(last)
        }
    };
    let ready = sequential(policy, attempt).await?;
    current()?;
    Ok(ready)
}
