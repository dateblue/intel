//! One DNS question and one socket per candidate. Nothing here carries
//! application bytes. Losing futures are owned locally and dropped on return.
use super::{family_race::race, quic_dial};
use crate::app::dns::{ThreadSafeDNSResolver, proxy_server_resolver};
use anyhow::{Context, Result, ensure};
use std::{future::Future, net::{IpAddr, SocketAddr}, time::Duration};

pub(crate) fn strategy<'a>(resolver: &'a ThreadSafeDNSResolver, tag: &str) -> &'a str {
    resolver.sb_plan().map(|p| p.node_strategy(tag)).unwrap_or("auto")
}

pub(crate) async fn dial<T,F,Fut>(
    resolver: &ThreadSafeDNSResolver, tag:&str, host:&str, port:u16,
    delay: Duration, only: Option<bool>, connect: F,
) -> Result<(T,SocketAddr)>
where F: Fn(SocketAddr)->Fut + Sync, Fut: Future<Output=Result<T>> {
    let host=host.trim_start_matches('[').trim_end_matches(']');
    let stamp=quic_dial::epoch();
    let done = |t,addr| {
        ensure!(stamp==quic_dial::epoch(),"uplink changed during connection");
        Ok((t,addr))
    };
    if let Ok(ip)=host.parse::<IpAddr>() {
        let addr=SocketAddr::new(ip,port);
        return done(connect(addr).await?,addr);
    }
    let node=proxy_server_resolver(resolver);
    if node.sb_plan().is_none() {
        let ip=node.resolve(host,false).await?.context("node has no address")?;
        let addr=SocketAddr::new(ip,port);
        return done(connect(addr).await?,addr);
    }
    let policy=strategy(&node,tag);
    let strict=matches!(policy,"ipv4_only"|"ipv6_only");
    let attempt=|v6:bool|{
        let node=&node;
        let connect=&connect;
        async move {
            let ip=node.peer_ip(host,v6,strict).await?
                .context(if v6 {"no usable AAAA"} else {"no usable A"})?;
            ensure!(ip.is_ipv6()==v6,"unexpected DNS family");
            let addr=SocketAddr::new(ip,port);
            Ok::<_,anyhow::Error>((connect(addr).await?,addr))
        }
    };
    let (transport,addr)=match policy {
        "ipv4_only"=>attempt(false).await,
        "ipv6_only"=>attempt(true).await,
        _=>match only {
            Some(family)=>attempt(family).await,
            None=>{
                let first=policy=="prefer_ipv6";
                race(attempt(first),attempt(!first),delay).await
            }
        }
    }?;
    done(transport,addr)
}
