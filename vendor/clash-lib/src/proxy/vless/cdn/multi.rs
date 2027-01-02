// One window estimator and separate H2/H3 admission pools per configured IP.
// Only the ordinary outbound connector can opt in. No rerouting of chained traffic.
use super::*;
use anyhow::{Result, ensure};
use std::net::{IpAddr, SocketAddr};

type Histories = std::collections::VecDeque<(xmux::Scope, Arc<sb_cdn::EdgeHistory>)>;
pub(super) struct Edge {
    histories: Mutex<Histories>,
    addr: SocketAddr,
    client: sb_cdn::Client,
    protocol: String,
    h2: xmux::Pool,
    h3: xmux::Pool,
    udp_h2: xmux::Pool,
    udp_h3: xmux::Pool,
    failed_h3: Mutex<Option<(u64, std::time::Instant)>>,
}
impl Edge {
    pub(super) fn new(ip: IpAddr, port: u16, client: sb_cdn::Client, proto: &str) -> Arc<Self> {
        Arc::new(Self {
            histories: Default::default(),
            addr: SocketAddr::new(ip, port),
            client,
            protocol: proto.to_owned(),
            h2: Default::default(),
            h3: xmux::Pool::h3(),
            udp_h2: Default::default(),
            udp_h3: xmux::Pool::h3(),
            failed_h3: Mutex::new(None),
        })
    }
    fn history(
        &self,
        sess: &Session,
        stamp: u64,
        name: &str,
        slot: usize,
    ) -> Arc<sb_cdn::EdgeHistory> {
        let key = xmux::scope_for(sess, self.addr, stamp);
        let mut book = self.histories.lock().unwrap();
        if let Some((_, h)) = book.iter().find(|(k, _)| k == &key) {
            return h.clone();
        }
        if book.len() >= 8 {
            book.pop_front();
        }
        let h = sb_cdn::EdgeHistory::new(stamp, name, slot, self.addr.is_ipv6());
        book.push_back((key, h.clone()));
        h
    }
    async fn open(
        &self,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
        stamp: u64,
        tag: &str,
        stripe: bool,
        udp: bool,
        h3_limit: Duration,
    ) -> Result<(sb_cdn::Pending, Vec<String>, Option<xmux::Lease>)> {
        let addr = self.addr;
        let client = &self.client;
        let h3_pool = if udp { &self.udp_h3 } else { &self.h3 };
        let h2_pool = if udp { &self.udp_h2 } else { &self.h2 };
        let h3 = || {
            h3_pool.edge(sess, addr, stamp, udp, client, stripe, tag, || async {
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
            if let Ok(Ok(wire)) = timeout(h3_limit, h3()).await {
                return Ok(wire);
            }
            *self.failed_h3.lock().unwrap() = Some((stamp, std::time::Instant::now()));
        }
        h2_pool
            .edge(sess, addr, stamp, udp, client, stripe, tag, || async {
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
                        if udp {
                            0
                        } else {
                            self.h2.cold_edge_load(sess, addr, stamp)
                        }
                    })
                    .await?;
                Ok((wire, stream.chain))
            })
            .await
    }
}

// One deadline covers connect, TLS, first response and the fresh ENC
// handshake. Reserve time for the second IP and test target on Yacd dials.
fn budget(alternate: bool) -> Duration {
    let cap = if alternate {
        Duration::from_millis(2200)
    } else {
        Duration::from_secs(8)
    };
    crate::proxy::utils::family_race::TEST_DEADLINE
        .try_with(|until| {
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            cap.min(if alternate {
                left * 2 / 5
            } else {
                left * 3 / 4
            })
        })
        .unwrap_or(cap)
}

pub(super) async fn connect(
    route: &Route,
    h: &Handler,
    sess: &Session,
    resolver: &ThreadSafeDNSResolver,
    stamp: u64,
    udp: bool,
) -> Result<ConnectedStream> {
    let policy = peer::cdn_policy(
        resolver,
        h.name(),
        stamp,
        route.peers.iter().all(|e| e.addr.ip().is_loopback()),
    );
    let mut candidates: Vec<_> = route
        .peers
        .iter()
        .enumerate()
        .filter(|(_, e)| match policy {
            "ipv4_only" => e.addr.is_ipv4(),
            "ipv6_only" => e.addr.is_ipv6(),
            _ => true,
        })
        .map(|(i, e)| {
            let history = e.history(sess, stamp, h.name(), i + 1);
            let rank = history.preference();
            (e.clone(), history, rank)
        })
        .collect();
    // Cache the ranking for the duration of this dial. Pools can change
    // underneath a concurrent sort and must not change the comparison order.
    candidates.sort_by_cached_key(|(e, history, rank)| {
        let h2 = || (if udp { &e.udp_h2 } else { &e.h2 }).edge_rank(sess, e.addr, stamp);
        let h3 = || (if udp { &e.udp_h3 } else { &e.h3 }).edge_rank(sess, e.addr, stamp);
        let score = match e.protocol.as_str() {
            "h3" => h3(),
            "auto" => h3().min(h2()),
            _ => h2(),
        };
        let (cooling, recovering, delivery) = *rank;
        let congested = history.slow() || score.0 >= 3;
        // Do not move a healthy IPv6 flow to a cold IPv4 edge merely
        // because the last short transaction on that edge was fast.
        // Use the pool and recent delivery as a tie breaker within a
        // family. The stable sort retains configured order on a cold start.
        (
            cooling,
            recovering,
            congested,
            if congested {
                (score.0, delivery, score.1)
            } else {
                (0, 0, 0)
            },
            e.addr.is_ipv6() == (policy == "prefer_ipv4"),
            score.0,
            delivery,
            score.1,
            score.2,
        )
    });
    let mut selected = None;
    let mut error = None;
    for (i, (e, history, _)) in candidates.iter().enumerate() {
        ensure!(
            stamp == quic_dial::epoch(),
            "uplink changed before CDN dial"
        );
        // Never redial an already failed candidate as a secondary for this
        // same request. Use the same snapshot for negotiation and enumeration.
        // A cooling edge is still a last resort if every primary dial fails.
        let stripe = !udp && candidates.get(i + 1).is_some_and(|(_, _, rank)| !rank.0);
        let cap = budget(i + 1 < candidates.len());
        let attempt = async {
            let (pending, chain, slot) = e
                .open(
                    sess,
                    resolver,
                    stamp,
                    h.name(),
                    stripe,
                    udp,
                    (cap * 2 / 5).min(Duration::from_millis(2200)),
                )
                .await?;
            ensure!(stamp == quic_dial::epoch(), "stale CDN handshake");
            let paired = pending.striped;
            // Never replay a destination, request or encrypted transcript.
            // Each attempt creates its own authenticated session. A failed
            // validation is fatal, only transport failures/timeouts fall back.
            let tunnel = pending.authenticate(&e.client.key).await;
            Ok::<_, anyhow::Error>((paired, tunnel, chain, slot))
        };
        let result = timeout(cap, attempt).await;
        match result {
            Ok(Ok(v)) => {
                selected = Some((i, v));
                break;
            }
            Ok(Err(e)) => {
                history.failed();
                error = Some(e);
            }
            Err(e) => {
                history.failed();
                error = Some(e.into());
            }
        }
    }
    let Some((i, (paired, tunnel, chain, slot))) = selected else {
        return Err(error.unwrap_or_else(|| anyhow::anyhow!("no available CDN peer")));
    };
    let (primary, primary_history, _) = &candidates[i];
    let tunnel = tunnel.inspect_err(|_| primary_history.failed())?;
    ensure!(
        stamp == quic_dial::epoch(),
        "uplink changed during CDN authentication"
    );
    primary_history.primary_opened();
    crate::app::dns::sb::peer_ready(stamp, h.name(), primary.addr);
    let stream: AnyStream = if paired {
        // Exactly one lazy auxiliary. It owns neither a socket nor a lease
        // until the flow is large enough or delivery starts to stall.
        let Some((e, history, _)) = candidates.get(i + 1).filter(|(_, _, rank)| !rank.0) else {
            anyhow::bail!("unexpected CDN stripe negotiation");
        };
        let paths = [primary_history.clone(), history.clone()];
        let (e, sess, resolver, tag) = (
            e.clone(),
            sess.clone(),
            resolver.clone(),
            h.name().to_owned(),
        );
        let extra: sb_cdn::OpenLane = Box::pin(async move {
            ensure!(stamp == quic_dial::epoch(), "stale CDN lane");
            let (p, _, lease) = e
                .open(
                    &sess,
                    &resolver,
                    stamp,
                    &tag,
                    true,
                    false,
                    Duration::from_millis(1800),
                )
                .await?;
            ensure!(p.striped, "secondary CDN edge has no stripe support");
            let io = p.authenticate(&e.client.key).await?;
            ensure!(stamp == quic_dial::epoch(), "stale CDN lane");
            Ok(io.retain(lease))
        });
        Box::new(tunnel.retain(slot).striped(extra, paths).await?)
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
        udp,
        None,
    )?));
    Ok(Connected::via(io, h.name(), chain))
}
