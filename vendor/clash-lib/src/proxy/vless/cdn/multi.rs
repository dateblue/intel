// One window estimator and separate H2/H3 admission pools per configured IP.
// Only the ordinary outbound connector can opt in. No rerouting of chained traffic.
use super::*;
use anyhow::{Result, ensure};
use std::net::{IpAddr, SocketAddr};

pub(super) struct Edge {
    addr: SocketAddr,
    client: sb_cdn::Client,
    protocol: String,
    h2: xmux::Pool,
    h3: xmux::Pool,
    failed_h3: Mutex<Option<(u64, std::time::Instant)>>,
}
impl Edge {
    pub(super) fn new(ip: IpAddr, port: u16, client: sb_cdn::Client, proto: &str) -> Arc<Self> {
        Arc::new(Self {
            addr: SocketAddr::new(ip, port),
            client,
            protocol: proto.to_owned(),
            h2: Default::default(),
            h3: xmux::Pool::h3(),
            failed_h3: Mutex::new(None),
        })
    }
    async fn open(
        &self,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
        stamp: u64,
        tag: &str,
        stripe: bool,
    ) -> Result<(sb_cdn::Pending, Vec<String>, Option<xmux::Lease>)> {
        let addr = self.addr;
        let client = &self.client;
        let h3 = || {
            self.h3
                .edge(sess, addr, stamp, false, client, stripe, tag, || async {
                    let local = if addr.is_ipv6() {
                        SocketAddr::from(([0u16; 8], 0))
                    } else {
                        SocketAddr::from(([0u8; 4], 0))
                    };
                    let sock = new_udp_socket_blocking(
                        Some(local),
                        sess.iface.as_ref(),
                        sess.so_mark,
                        Some(addr),
                    )?;
                    Ok((client.connect_h3(sock, addr, true).await?, Vec::new()))
                })
        };
        if self.protocol == "h3" {
            return h3().await;
        }
        let try_h3 =
            self.protocol == "auto"
                && self.failed_h3.lock().unwrap().is_none_or(|(link, t)| {
                    link != stamp || t.elapsed() >= Duration::from_secs(120)
                });
        if try_h3 {
            if let Ok(Ok(wire)) = timeout(Duration::from_millis(2200), h3()).await {
                return Ok(wire);
            }
            *self.failed_h3.lock().unwrap() = Some((stamp, std::time::Instant::now()));
        }
        self.h2
            .edge(sess, addr, stamp, false, client, stripe, tag, || async {
                let stream = GLOBAL_DIRECT_CONNECTOR
                    .connect_stream(
                        resolver.clone(),
                        &addr.ip().to_string(),
                        addr.port(),
                        sess.iface.as_ref(),
                        sess.so_mark,
                    )
                    .await?;
                let wire = client
                    .connect_h2_burst(stream.io, true, || {
                        self.h2.cold_edge_load(sess, addr, stamp)
                    })
                    .await?;
                Ok((wire, stream.chain))
            })
            .await
    }
}

pub(super) async fn connect(
    route: &Route,
    h: &Handler,
    sess: &Session,
    resolver: &ThreadSafeDNSResolver,
    stamp: u64,
) -> Result<ConnectedStream> {
    let policy = peer::cdn_policy(resolver, h.name(), stamp);
    let mut candidates: Vec<_> = route
        .peers
        .iter()
        .filter(|e| match policy {
            "ipv4_only" => e.addr.is_ipv4(),
            "ipv6_only" => e.addr.is_ipv6(),
            _ => true,
        })
        .cloned()
        .collect();
    // Cache the ranking for the duration of this dial. Pools can change
    // underneath a concurrent sort and must not change the comparison order.
    candidates.sort_by_cached_key(|e| {
        let h2 = || e.h2.edge_rank(sess, e.addr, stamp);
        let h3 = || e.h3.edge_rank(sess, e.addr, stamp);
        let score = match e.protocol.as_str() {
            "h3" => h3(),
            "auto" => h3().min(h2()),
            _ => h2(),
        };
        (e.addr.is_ipv6() == (policy == "prefer_ipv4"), score)
    });
    let mut selected = None;
    let mut error = None;
    for (i, e) in candidates.iter().enumerate() {
        ensure!(
            stamp == quic_dial::epoch(),
            "uplink changed before CDN dial"
        );
        let result = timeout(
            Duration::from_secs(5),
            e.open(sess, resolver, stamp, h.name(), candidates.len() > 1),
        )
        .await;
        match result {
            Ok(Ok(v)) => {
                selected = Some((i, v));
                break;
            }
            Ok(Err(e)) => error = Some(e),
            Err(e) => error = Some(e.into()),
        }
    }
    let Some((i, (pending, chain, slot))) = selected else {
        return Err(error.unwrap_or_else(|| anyhow::anyhow!("no available CDN peer")));
    };
    let primary = &candidates[i];
    let paired = pending.striped;
    let tunnel = pending.authenticate(&primary.client.key).await?;
    ensure!(
        stamp == quic_dial::epoch(),
        "uplink changed during CDN authentication"
    );
    crate::app::dns::sb::peer_ready(stamp, h.name(), primary.addr);
    let stream: AnyStream = if paired && candidates.len() > 1 {
        // The futures own neither a socket nor a lease until bulk traffic is observed.
        let mut extras: Vec<sb_cdn::OpenLane> = Vec::new();
        for e in candidates
            .iter()
            .skip(i + 1)
            .chain(candidates.iter().take(i))
        {
            let (e, sess, resolver, tag) = (
                e.clone(),
                sess.clone(),
                resolver.clone(),
                h.name().to_owned(),
            );
            extras.push(Box::pin(async move {
                ensure!(stamp == quic_dial::epoch(), "stale CDN lane");
                let (p, _, lease) = e.open(&sess, &resolver, stamp, &tag, true).await?;
                ensure!(p.striped, "secondary CDN edge has no stripe support");
                let io = p.authenticate(&e.client.key).await?;
                ensure!(stamp == quic_dial::epoch(), "stale CDN lane");
                Ok(io.retain(lease))
            }));
        }
        Box::new(tunnel.retain(slot).striped(extras).await?)
    } else {
        // A 2.7.x origin has selected its normal prefix. Do not send a join or retry VLESS.
        let stream: AnyStream = match slot.as_ref().and_then(|s| s.meter.clone()) {
            Some(meter) => Box::new(sb_h2::link::Io::new(tunnel, meter)),
            None => Box::new(tunnel),
        };
        if let Some(slot) = slot {
            slot.track(stream)
        } else {
            stream
        }
    };
    let io: AnyStream = Box::new(SendHeader::new(VlessStream::new(
        stream,
        &h.opts.uuid,
        &sess.destination,
        false,
        None,
    )?));
    Ok(Connected::via(io, h.name(), chain))
}
