//! Independent SB-XHTTP direct, CDN H2 and CDN H3 pools. A pool is owned by one immutable outbound (identity,
//! path, transport options and security context). A group is bound to one
//! uplink + peer. Each business flow owns its own VLESS state.
use super::*;
use crate::{
    app::net::OutboundInterface,
    common::socket_mark::SocketMark,
    proxy::{
        ProxyStream,
        transport::XhttpClient,
        utils::{peer, quic_dial},
    },
};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex as AsyncMutex, Notify},
};
mod quality;
mod scope;
use quality::{
    BUSY_WIDTH, FLOWS, Health, Load, MAX_GROUPS, Quality, TCP_WIDTH, UDP_WIDTH, wait_budget,
};
use sb_h2::{link, mux_stats};
use scope::Scope;

struct Pending<'a>(&'a AtomicUsize);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
#[derive(Default)]
pub(super) struct Pool {
    h3: bool,
    groups: Arc<Mutex<Vec<Arc<Group>>>>,
    last_warm: Arc<Mutex<Option<Instant>>>,
    queued: AtomicUsize,
    changed: Arc<Notify>,
}

#[derive(Clone)]
enum Transport {
    Direct(sb_h2::MuxConn),
    Edge(sb_cdn::Carrier),
}
impl Transport {
    fn reusable(&self) -> bool {
        match self {
            Self::Direct(c) => c.reusable(),
            Self::Edge(c) => c.reusable(),
        }
    }
    fn stalled(&self) -> bool {
        matches!(self, Self::Direct(c) if c.stalled())
    }
    fn bulk_mask(&self) -> u8 {
        match self {
            Self::Direct(c) => c.bulk_mask(),
            Self::Edge(c) => c.bulk_mask(),
        }
    }
}

#[derive(Clone)]
struct Carrier {
    meter: link::Lane,
    conn: Transport,
    chain: Vec<String>,
    // Lives exactly as long as this physical socket. A slow reply on a
    // draining connection cannot penalize its replacement.
    quality: Arc<Mutex<Quality>>,
}

struct Group {
    history: link::Path,
    scope: Scope,
    active: AtomicUsize,
    changed: Arc<Notify>,
    lane: AsyncMutex<Option<Carrier>>,
    released: Mutex<Option<Instant>>,
}

pub(super) struct Lease {
    pub(super) meter: Option<link::Lane>,
    group: Arc<Group>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        *self.group.released.lock().unwrap() = Some(Instant::now());
        self.group.active.fetch_sub(1, Ordering::AcqRel);
        self.group.changed.notify_waiters();
    }
}

impl Group {
    fn new(scope: Scope, changed: Arc<Notify>, history: link::Path) -> Arc<Self> {
        Arc::new(Self {
            history,
            scope,
            active: AtomicUsize::new(0),
            changed,
            lane: Default::default(),
            released: Mutex::new(None),
        })
    }

    fn load(&self, now: Instant) -> (Load, Option<usize>) {
        let active = self.active.load(Ordering::Acquire);
        let Ok(slot) = self.lane.try_lock() else {
            return (
                Load {
                    active,
                    health: Health::Opening,
                    bulk: 0,
                },
                None,
            );
        };
        let Some(c) = slot.as_ref().filter(|c| c.conn.reusable()) else {
            return (
                Load {
                    active,
                    health: Health::Cold,
                    bulk: 0,
                },
                None,
            );
        };
        let mut q = c.quality.lock().unwrap();
        if let Transport::Direct(link) = &c.conn {
            q.ping(link.sample(), now);
        }
        let health = if c.conn.stalled() {
            Health::Stalled
        } else if q.impaired(now) {
            Health::Delayed
        } else {
            Health::Warm
        };
        (
            Load {
                active,
                health,
                bulk: c.conn.bulk_mask(),
            },
            q.recent_rtt(now),
        )
    }

    fn rank(&self, load: Load) -> (bool, bool, bool, bool, u64, u8) {
        let (stalled, slow, bulk, packed, slots, dirs) = load.score();
        let wait = self
            .lane
            .try_lock()
            .ok()
            .and_then(|slot| {
                slot.as_ref()
                    .filter(|c| c.conn.reusable() && load.active != 0)
                    .map(|c| c.meter.cost(load.bulk))
            })
            .unwrap_or(0);
        (stalled, slow, bulk, packed, slots as u64 * 8 + wait, dirs)
    }

    fn reserve(self: &Arc<Self>) -> Lease {
        self.active.fetch_add(1, Ordering::AcqRel);
        Lease {
            meter: None,
            group: self.clone(),
        }
    }
}

fn scope_for(sess: &Session, addr: SocketAddr, stamp: u64) -> Scope {
    Scope {
        epoch: stamp,
        peer: addr,
        mark: sess.so_mark,
        interface: sess.iface.as_ref().map(|i| {
            (
                matches!(i, OutboundInterface::Explicit(_)),
                i.name.clone(),
                i.index,
                i.addr_v4,
                i.addr_v6,
            )
        }),
    }
}

impl Pool {
    pub(super) fn h3() -> Self {
        Self { h3: true, ..Self::default() }
    }

    pub(super) fn cold_edge_load(&self, sess: &Session, addr: SocketAddr, stamp: u64) -> usize {
        let scope = scope_for(sess, addr, stamp);
        let groups = self.groups.lock().unwrap();
        let (mut active, mut carriers) = (0, 0);
        for g in groups.iter().filter(|g| g.scope == scope) {
            if active == 0 && g.history.hot(1) {
                return 0;
            }
            let n = g.active.load(Ordering::Acquire);
            carriers += usize::from(n != 0);
            active += n;
        }
        if carriers >= 3 { active } else { 0 }
    }

    async fn acquire(
        &self,
        scope: Scope,
        share: bool,
        udp: bool,
        edge: bool,
        tag: &str,
    ) -> io::Result<Lease> {
        let fresh = || link::Path::client(tag, scope.epoch, edge, scope.peer.is_ipv6());
        if !share {
            let path = fresh();
            return Ok(Group::new(scope, self.changed.clone(), path).reserve());
        }
        let start = tokio::time::Instant::now();
        let mut _waiting = None;
        let mut expand = None;
        loop {
            let wake = self.changed.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            {
                let mut groups = self.groups.lock().unwrap();
                check_epoch(scope.epoch)?;
                groups.retain(|g| g.scope.epoch == scope.epoch);
                let history = groups
                    .iter()
                    .find(|g| g.scope == scope)
                    .map(|g| g.history.clone())
                    .unwrap_or_else(fresh);
                let traffic = groups
                    .iter()
                    .filter(|g| g.scope == scope && g.active.load(Ordering::Acquire) > 0)
                    .fold(0, |mask, g| mask | g.load(Instant::now()).0.bulk);
                // Only idle slots may be removed. Preserve one extra slot for short
                // requests. Exhaustion still falls through to normal admission.
                let learned = history.width(traffic, MAX_GROUPS);
                if !udp && learned < MAX_GROUPS {
                    let mut remaining = groups.iter().filter(|g| g.scope == scope).count();
                    groups.retain(|g| {
                        if remaining > learned
                            && g.scope == scope
                            && g.active.load(Ordering::Acquire) == 0
                            && g.released
                                .lock()
                                .unwrap()
                                .is_some_and(|at| at.elapsed() >= Duration::from_millis(500))
                        {
                            remaining -= 1;
                            return false;
                        }
                        true
                    });
                }
                let mut count = 0;
                let mut best: Option<(Load, &Arc<Group>)> = None;
                let mut rtt = None;
                let mut busy = false;
                let now = Instant::now();
                let mut recent = false;
                for g in groups.iter().filter(|g| g.scope == scope) {
                    count += 1;
                    let (load, sample) = g.load(now);
                    rtt = rtt.or(sample);
                    busy |= load.avoid();
                    if load.active >= (if edge { 4 } else { FLOWS }) {
                        recent |= g.released.lock().unwrap().is_some_and(|t| {
                            now.saturating_duration_since(t) < Duration::from_millis(150)
                        });
                        continue;
                    }
                    if best.is_none_or(|(old, other)| g.rank(load) < other.rank(old)) {
                        best = Some((load, g));
                    }
                }
                let eager = if udp {
                    UDP_WIDTH
                } else if busy {
                    BUSY_WIDTH
                } else {
                    TCP_WIDTH
                };
                let eager = if udp {
                    eager
                } else {
                    history.width(traffic, eager)
                };
                if let Some((load, g)) = best {
                    // Once bulk traffic exists, keep short followers on the same
                    // available sibling instead of racing several extra dials.
                    let parallel = !udp && !self.h3 && !busy && load.spread_opening(count, eager);
                    if !parallel && !load.grow_with_budget(count, udp, eager) {
                        if !edge && busy && !load.avoid() {
                            mux_stats::avoided();
                        }
                        return Ok(g.reserve());
                    }
                }
                let fallback = best.map(|(_, g)| g.clone());
                if count >= eager && expand.is_none() {
                    if !edge {
                        mux_stats::waited();
                    }
                    let queued = self.queued.fetch_add(1, Ordering::Relaxed) + 1;
                    _waiting = Some(Pending(&self.queued));
                    expand = Some(start + wait_budget(rtt, queued, recent));
                }
                if count < eager || expand.is_some_and(|at| tokio::time::Instant::now() >= at) {
                    if groups.len() == MAX_GROUPS
                        && let Some(i) = groups
                            .iter()
                            .position(|g| g.scope != scope && g.active.load(Ordering::Acquire) == 0)
                    {
                        groups.remove(i);
                    }
                    if groups.len() < MAX_GROUPS {
                        if !edge && count > 0 {
                            mux_stats::expanded();
                        }
                        if !edge && busy {
                            mux_stats::avoided();
                        }
                        let g = Group::new(scope, self.changed.clone(), history);
                        let slot = g.reserve();
                        groups.push(g);
                        return Ok(slot);
                    }
                    if let Some(g) = fallback {
                        return Ok(g.reserve());
                    }
                }
            }
            if let Some(at) = expand.filter(|t| *t > tokio::time::Instant::now()) {
                let _ = tokio::time::timeout_at(at, wake).await;
            } else {
                // At the hard cap every group can belong to a stale uplink.
                // A network switch has its own epoch, not a lease release.
                let _ = tokio::time::timeout(Duration::from_millis(250), wake).await;
            }
        }
    }
}

fn check_epoch(stamp: u64) -> io::Result<()> {
    if stamp != quic_dial::epoch() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "uplink changed during SB-XMUX setup",
        ));
    }
    Ok(())
}

struct Dial<'a> {
    x: &'a XhttpClient,
    sess: &'a Session,
    resolver: &'a ThreadSafeDNSResolver,
    connector: &'a dyn RemoteConnector,
    stamp: u64,
    udp: bool,
}

struct Lane {
    io: AnyStream,
    chain: Vec<String>,
    slot: Lease,
}

impl Handler {
    pub(super) async fn open_mux(
        &self,
        x: &XhttpClient,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
        udp: bool,
    ) -> io::Result<ConnectedStream> {
        let stamp = quic_dial::epoch();
        let d = &Dial {
            x,
            sess,
            resolver,
            connector,
            stamp,
            udp,
        };
        let (
            Lane {
                io: primary,
                chain,
                slot,
            },
            addr,
        ) = peer::dial_xhttp(
            resolver,
            self.name(),
            &self.opts.server,
            self.opts.port,
            &self.direct_peers,
            |addr| async move { Ok(self.begin_mux(d, addr).await?) },
        )
        .await
        .map_err(io::Error::other)?;
        check_epoch(stamp)?;
        // No timer or spare socket for ordinary traffic. Only watch large
        // transfers after a real concurrent burst has filled the pool.
        let warm = if !udp
            && std::ptr::addr_eq(connector, GLOBAL_DIRECT_CONNECTOR.as_ref())
            && Warm::full(&self.mux.groups.lock().unwrap(), &slot.group.scope, None)
        {
            Some(Box::new(Warm {
                pool: Arc::downgrade(&self.mux.groups),
                last: self.mux.last_warm.clone(),
                observed: Instant::now(),
                opts: self.opts.clone(),
                resolver: resolver.clone(),
                iface: sess.iface.clone(),
                bytes: [0, 0],
            }))
        } else {
            None
        };
        let io: AnyStream = Box::new(Tracked {
            inner: primary,
            warm,
            _lease: slot,
        });
        crate::app::dns::sb::peer_ready(stamp, self.name(), addr);
        Ok(Connected::via(io, self.name(), chain))
    }

    async fn begin_mux(&self, d: &Dial<'_>, addr: SocketAddr) -> io::Result<Lane> {
        let scope = scope_for(d.sess, addr, d.stamp);
        // Never reuse an ad-hoc connector across different routing decisions.
        let share = std::ptr::addr_eq(d.connector, GLOBAL_DIRECT_CONNECTOR.as_ref());
        let pool = if d.udp { &self.udp_mux } else { &self.mux };
        let lease = pool
            .acquire(scope, share, d.udp, false, self.name())
            .await?;
        let mut retry = true;
        let x = d.x;
        let vision = self.opts.flow.as_deref() == Some(sb_vision::FLOW);
        let (h2, cert, chain, meter) = loop {
            // Lock only one slot during physical dial. Never serialize requests
            // behind another stream's headers, Vision or destination access.
            let carrier = {
                let mut slot = lease.group.lane.lock().await;
                check_epoch(d.stamp)?;
                if let Some(c) = slot
                    .as_ref()
                    .filter(|c| c.conn.reusable() && !c.conn.stalled())
                {
                    c.clone()
                } else {
                    let started = Instant::now();
                    let tcp = self.tcp_peer(d.sess, d.resolver, d.connector, addr).await?;
                    let Some(TransportLayer::Reality(tls)) = self.opts.tls.as_ref() else {
                        return Err(io::Error::other("SB-XHTTP requires REALITY"));
                    };
                    let io = tls.sb_h2(tcp.io).await?;
                    check_epoch(d.stamp)?;
                    let hint = x.hint.for_peer(addr, started.elapsed());
                    let active = if share && !d.udp && x.window == 0 && !lease.group.history.hot(1) {
                        pool.groups
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|g| g.scope == lease.group.scope)
                            .map(|g| g.active.load(Ordering::Acquire))
                            .sum::<usize>()
                    } else {
                        0
                    };
                    let conn = sb_h2::MuxConn::with_load(
                        io,
                        &x.host,
                        x.path.as_str(),
                        x.window,
                        x.fast,
                        &hint,
                        active,
                    )
                    .await?;
                    let c = Carrier {
                        meter: lease.group.history.lane(),
                        conn: Transport::Direct(conn),
                        chain: tcp.chain,
                        quality: Default::default(),
                    };
                    *slot = Some(c.clone());
                    c
                }
            };
            let Transport::Direct(conn) = &carrier.conn else {
                return Err(io::Error::other("XMUX pool transport mismatch"));
            };
            match conn.open_link(vision, !d.udp).await {
                Ok((h2, cert)) => {
                    if h2.early() {
                        carrier.meter.early();
                    } else {
                        carrier
                            .quality
                            .lock()
                            .unwrap()
                            .observe(h2.header_ms(), Instant::now());
                    }
                    break (h2, cert, carrier.chain, carrier.meter);
                }
                Err(e)
                    if retry
                        && !carrier.conn.reusable()
                        && e.kind() != io::ErrorKind::InvalidData =>
                {
                    // Exactly one retry before any VLESS bytes. No payload replay.
                    retry = false;
                    mux_stats::retried();
                }
                Err(e) => return Err(e),
            }
        };
        check_epoch(d.stamp)?;
        let h2: AnyStream = if h2.adaptive() {
            let meter = meter.client_repair(h2.repair()).client_guard(h2.queue_guard());
            Box::new(link::Io::new(h2, meter))
        } else {
            Box::new(h2)
        };
        let io: AnyStream = if vision {
            let cert = cert.ok_or_else(|| io::Error::other("missing Vision certificate"))?;
            sb_vision::client(h2, cert, &self.opts.uuid, &d.sess.destination, d.udp).await?
        } else {
            Box::new(SendHeader::new(VlessStream::new(
                h2,
                &self.opts.uuid,
                &d.sess.destination,
                d.udp,
                None,
            )?))
        };
        Ok(Lane {
            io,
            chain,
            slot: lease,
        })
    }
}

impl Lease {
    pub(super) fn track(self, inner: AnyStream) -> AnyStream {
        Box::new(Tracked {
            inner,
            warm: None,
            _lease: self,
        })
    }
}

impl Pool {
    /// The carrier is shared only after TLS/QUIC and ALPN. Each GET has a
    /// fresh session ID. Retry a stale reused carrier before authentication
    /// only. Never retry authenticated data or affect established siblings.
    pub(super) async fn edge<F, Fut>(
        &self,
        sess: &Session,
        addr: SocketAddr,
        stamp: u64,
        udp: bool,
        client: &sb_cdn::Client,
        tag: &str,
        connect: F,
    ) -> anyhow::Result<(sb_cdn::Pending, Vec<String>, Option<Lease>)>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<(sb_cdn::Carrier, Vec<String>)>>,
    {
        sb_cdn::probe::phase("pool");
        let mut lease = self
            .acquire(scope_for(sess, addr, stamp), true, udp, true, tag)
            .await?;
        for attempt in 0..2 {
            let (carrier, reused) = {
                let mut slot = lease.group.lane.lock().await;
                check_epoch(stamp)?;
                if let Some(c) = slot.as_ref().filter(|c| c.conn.reusable()) {
                    (c.clone(), true)
                } else {
                    let (link, chain) = connect().await?;
                    if link.ws() {
                        lease.group.history.mark_ws();
                    } else if link.h3() {
                        lease.group.history.mark_h3();
                    }
                    check_epoch(stamp)?;
                    let c = Carrier {
                        meter: lease.group.history.lane(),
                        conn: Transport::Edge(link),
                        chain,
                        quality: Default::default(),
                    };
                    *slot = Some(c.clone());
                    (c, false)
                }
            };
            let Transport::Edge(wire) = &carrier.conn else {
                anyhow::bail!("CDN pool transport mismatch")
            };
            let start = Instant::now();
            if reused { sb_cdn::probe::reuse(); }
            let open = client.start_link(wire, !udp);
            let result = if reused {
                // Only shorten the first GET on an idle, known H2 carrier.
                // No ENC, VLESS header or application data has been submitted.
                let isolated = !wire.h3() && lease.group.active.load(Ordering::Acquire) == 1;
                let limit = if isolated {
                    carrier.quality.lock().unwrap().idle_cdn_budget(start)
                } else {
                    Duration::from_secs(3)
                };
                match tokio::time::timeout(limit, open).await {
                    Ok(r) => r,
                    Err(e) => {
                        sb_cdn::probe::open_timeout();
                        Err(e.into())
                    }
                }
            } else {
                open.await
            };
            match result {
                Ok(pending) => {
                    check_epoch(stamp)?;
                    carrier
                        .quality
                        .lock()
                        .unwrap()
                        .observe(start.elapsed().as_millis() as usize, Instant::now());
                    if pending.adaptive {
                        lease.meter = Some(
                            carrier.meter.client_repair(pending.repair).client_guard(pending.queue_guard)
                        );
                    }
                    return Ok((pending, carrier.chain, Some(lease)));
                }
                Err(e) => {
                    // The manual probe owns its single retry and its budget.
                    // A failed probe must not drain an active business carrier.
                    if sb_cdn::probe::active() {
                        if reused && lease.group.active.load(Ordering::Acquire) == 1 {
                            wire.retire();
                        }
                        return Err(e);
                    }
                    wire.retire();
                    if !reused || attempt != 0 {
                        return Err(e);
                    }
                }
            }
        }
        anyhow::bail!("CDN setup retry limit")
    }
}

// At most one extra authenticated transport, only for the exact peer
// already in use. Never open a POST or send an application destination.
struct Warm {
    pool: std::sync::Weak<Mutex<Vec<Arc<Group>>>>,
    last: Arc<Mutex<Option<Instant>>>,
    observed: Instant,
    opts: Arc<HandlerOptions>,
    resolver: ThreadSafeDNSResolver,
    iface: Option<OutboundInterface>,
    bytes: [usize; 2],
}
impl Warm {
    fn full(groups: &[Arc<Group>], scope: &Scope, observed: Option<Instant>) -> bool {
        if groups.len() < 3 || groups.len() >= MAX_GROUPS {
            return false;
        }
        let mut count = 0;
        let now = Instant::now();
        for g in groups.iter().filter(|g| &g.scope == scope) {
            let n = g.active.load(Ordering::Acquire);
            if n == 0 {
                return false;
            }
            // A completed/cancelled request frees capacity. Do not create
            // a spare from a stale view of the preceding demand burst.
            if let Some(start) = observed {
                if g.released.lock().unwrap().is_some_and(|at| at >= start)
                    || g.load(now).0.bulk == 0
                {
                    return false;
                }
            }
            count += 1;
        }
        // At least three distinct occupied sockets. Recheck actual bulk on
        // every carrier before dialing the one idle sibling.
        (3..=TCP_WIDTH).contains(&count)
    }
    fn schedule(self: Box<Self>, source: &Arc<Group>) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let scope = source.scope.clone();
        let mask = source.load(Instant::now()).0.bulk;
        if source.history.width(mask, BUSY_WIDTH) <= TCP_WIDTH {
            return;
        }
        let group = Group::new(scope, source.changed.clone(), source.history.clone());
        // Publish a single opening slot under its lane lock. An arriving
        // request can join the handshake instead of racing another socket.
        // The ordinary foreground dial takes over if preparation fails.
        tokio::spawn(async move {
            let mut lane = group.lane.lock().await;
            {
                let mut last = self.last.lock().unwrap();
                let mut groups = pool.lock().unwrap();
                if last.is_some_and(|t| t.elapsed() < Duration::from_secs(12))
                    || check_epoch(group.scope.epoch).is_err()
                    || !Self::full(&groups, &group.scope, Some(self.observed))
                {
                    return;
                }
                *last = Some(Instant::now());
                groups.push(group.clone());
                mux_stats::expanded();
                group.changed.notify_waiters();
            }
            drop(pool);
            let prepare = async {
                let addr = group.scope.peer;
                check_epoch(group.scope.epoch)?;
                let Some(TransportLayer::Xhttp(x)) = self.opts.transport.as_ref() else {
                    return Err(io::Error::other("not direct"));
                };
                let Some(TransportLayer::Reality(tls)) = self.opts.tls.as_ref() else {
                    return Err(io::Error::other("missing reality"));
                };
                let started = Instant::now();
                let tcp = GLOBAL_DIRECT_CONNECTOR
                    .connect_stream(
                        self.resolver.clone(),
                        &addr.ip().to_string(),
                        addr.port(),
                        self.iface.as_ref(),
                        group.scope.mark,
                    )
                    .await?;
                let io = tls.sb_h2(tcp.io).await?;
                check_epoch(group.scope.epoch)?;
                let hint = x.hint.for_peer(addr, started.elapsed());
                let conn = sb_h2::MuxConn::new(
                    io,
                    &x.host,
                    x.path.as_str(),
                    x.window,
                    x.fast,
                    &hint,
                    false,
                )
                .await?;
                Ok::<_, io::Error>(Carrier {
                    meter: group.history.lane(),
                    conn: Transport::Direct(conn),
                    chain: tcp.chain,
                    quality: Default::default(),
                })
            };
            let ready = tokio::time::timeout(Duration::from_millis(1250), prepare).await;
            if let Ok(Ok(carrier)) = ready
                && check_epoch(group.scope.epoch).is_ok()
            {
                *lane = Some(carrier);
                mux_stats::prepared();
            } else if let Some(pool) = self.pool.upgrade() {
                // Keep the empty slot only if a real caller is waiting on
                // it. That caller will perform the normal direct dial.
                let mut groups = pool.lock().unwrap();
                if group.active.load(Ordering::Acquire) == 0 {
                    groups.retain(|g| !Arc::ptr_eq(g, &group));
                }
            }
            group.changed.notify_waiters();
        });
    }
}

struct Tracked {
    inner: AnyStream,
    warm: Option<Box<Warm>>,
    _lease: Lease,
}
impl Tracked {
    fn moved(&mut self, dir: usize, n: usize) {
        if let Some(warm) = &mut self.warm {
            warm.bytes[dir] = warm.bytes[dir].saturating_add(n);
            if warm.bytes[dir] >= 160 * 1024 {
                if let Some(w) = self.warm.take() {
                    w.schedule(&self._lease.group);
                }
            }
        }
    }
}
impl ProxyStream for Tracked {}
impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = b.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, b);
        if result.is_ready() {
            self.moved(1, b.filled().len() - before);
        }
        result
    }
}
impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = result {
            self.moved(0, n);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
