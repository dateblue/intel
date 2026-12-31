//! SB-XHTTP direct only. A pool is owned by one immutable outbound (identity,
//! path, transport options and security context). A group is bound to one
//! uplink + peer. Every business flow owns its own POST(s) and VLESS state.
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
        Mutex, Weak,
        atomic::{AtomicU8, AtomicUsize, Ordering},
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
use quality::Quality;
use scope::Scope;

// Two groups absorb bursts without queuing. If both remain full, grow
// gradually instead of stranding a web request behind 16 long-lived sockets.
const EAGER_GROUPS: usize = 2;
const UDP_PACK: usize = 2;
const UDP_EAGER: usize = 4;

fn wait_budget(rtt: Option<usize>, queued: usize, recent_release: bool) -> Duration {
    // Reserve a little longer when connections are turning over, but bound
    // admission delay even on a long path. A burst earns earlier expansion.
    let base = (rtt.unwrap_or(45) * 2).clamp(60, 180);
    Duration::from_millis(if queued >= 4 {
        (base / 2).max(40)
    } else if recent_release {
        (base + 30).min(200)
    } else {
        base
    } as u64)
}
struct Pending<'a>(&'a AtomicUsize);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
const FLOWS: usize = 8;
const MAX_GROUPS: usize = 8;

#[derive(Default)]
pub(super) struct Pool {
    groups: Mutex<Vec<Arc<Group>>>,
    queued: AtomicUsize,
    changed: Arc<Notify>,
}

#[derive(Clone)]
struct Carrier {
    conn: sb_h2::MuxConn,
    chain: Vec<String>,
}

#[derive(Default)]
struct Feedback {
    monitoring: bool,
    quality: Quality,
    modes: Vec<Weak<AtomicU8>>,
    warm_at: Option<Instant>,
}

struct Group {
    scope: Scope,
    active: AtomicUsize,
    changed: Arc<Notify>,
    lanes: [AsyncMutex<Option<Carrier>>; 3],
    feedback: Mutex<Feedback>,
    budget: Arc<sb_h2::fec::Budget>,
    path: Arc<Mutex<quality::Path>>,
    activate: Arc<Notify>,
    standby: Notify,
    auto: bool,
    // Last authenticated adaptive POST on this group. 0 unknown, 1 legacy,
    // 2 negotiated a duplex side stream on the existing parity carrier,
    // 3 supports authenticated standby and primary-first elastic flows.
    capability: AtomicU8,
    released: Mutex<Option<Instant>>,
}

pub(super) struct Lease {
    group: Arc<Group>,
    flag: Option<Arc<AtomicU8>>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.group.auto {
            self.group.update(None);
        }
        if self.flag.is_some() {
            self.flag.take();
            self.group
                .feedback
                .lock()
                .unwrap()
                .modes
                .retain(|f| f.strong_count() > 0);
        }
        *self.group.released.lock().unwrap() = Some(Instant::now());
        self.group.active.fetch_sub(1, Ordering::AcqRel);
        self.group.changed.notify_waiters();
    }
}

impl Group {
    fn new(scope: Scope, changed: Arc<Notify>, auto: bool) -> Arc<Self> {
        Self::shared(scope, changed, auto, Default::default())
    }
    fn shared(
        scope: Scope,
        changed: Arc<Notify>,
        auto: bool,
        path: Arc<Mutex<quality::Path>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            scope,
            path,
            budget: Default::default(),
            activate: Default::default(),
            standby: Notify::new(),
            active: AtomicUsize::new(0),
            changed,
            auto,
            lanes: Default::default(),
            feedback: Mutex::default(),
            capability: AtomicU8::new(0),
            released: Mutex::new(None),
        })
    }

    // Prefer a healthy warm connection over a recently delayed connection
    // or a cold dial. Keep packing the first bundle when quality is equal.
    // This comparison never changes the selected peer or the address family.
    fn rank(&self) -> (u8, bool) {
        let Ok(lane) = self.lanes[0].try_lock() else {
            return (2, false);
        };
        let Some(c) = lane.as_ref().filter(|c| c.conn.reusable()) else {
            return (3, false);
        };
        if c.conn.stalled() {
            return (4, false);
        }
        (
            u8::from(
                self.feedback
                    .lock()
                    .unwrap()
                    .quality
                    .impaired(Instant::now()),
            ),
            c.conn.bulk_active(),
        )
    }

    fn reserve(self: &Arc<Self>) -> Lease {
        if self.active.fetch_add(1, Ordering::AcqRel) == 0 && self.auto {
            // Keep just one monitor across repeated short sessions. Serialize
            // exit with the transition from zero to one active flow.
            let mut f = self.feedback.lock().unwrap();
            if !f.monitoring {
                f.monitoring = true;
                let weak = Arc::downgrade(self);
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let Some(g) = weak.upgrade() else { break };
                        {
                            let mut f = g.feedback.lock().unwrap();
                            if g.active.load(Ordering::Acquire) == 0 {
                                f.monitoring = false;
                                break;
                            }
                        }
                        g.update(None);
                    }
                });
            }
        }
        Lease {
            group: self.clone(),
            flag: None,
        }
    }

    fn update(&self, header: Option<(usize, usize)>) -> (bool, u8) {
        let mut f = self.feedback.lock().unwrap();
        let now = Instant::now();
        let mut bulk = false;
        for (i, lane) in self.lanes.iter().enumerate() {
            if let Ok(slot) = lane.try_lock()
                && let Some(c) = slot.as_ref()
            {
                f.quality.ping(i, c.conn.sample(), c.conn.stalled(), now);
                if i == 0 {
                    bulk = c.conn.bulk_active();
                }
            }
        }
        if let Some((i, ms)) = header {
            f.quality.observe(i, ms, now);
        }
        let Feedback { quality, modes, .. } = &mut *f;
        modes.retain(|w| {
            let Some(mode) = w.upgrade() else {
                return false;
            };
            let bit = sb_h2::fec::LATE_REPAIR;
            if mode.fetch_and(!bit, Ordering::AcqRel) & bit != 0 {
                quality.repaired(now);
            }
            true
        });
        let decision = self.path.lock().unwrap().combine(quality, now);
        for mode in modes.iter().filter_map(Weak::upgrade) {
            let _ = mode.try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                Some((old & !11) | decision.1 | if decision.0 { sb_h2::fec::WIDE } else { 0 })
            });
        }
        if decision.0 {
            self.activate.notify_waiters();
        } else if bulk
            && decision.1 != 2
            && self.capability.load(Ordering::Acquire) == 3
            && self.scope.epoch == quic_dial::epoch()
        {
            // Use the existing group monitor. Only a sustained transfer earns
            // two standby dials, never an idle dashboard or a URL test.
            let when = f.warm_at.get_or_insert(now + Duration::from_millis(400));
            if now >= *when {
                *when = now + Duration::from_secs(45);
                self.standby.notify_one();
            }
        }
        decision
    }
}

impl Pool {
    async fn acquire(&self, scope: Scope, share: bool, auto: bool, udp: bool) -> io::Result<Lease> {
        if !share {
            return Ok(Group::new(scope, self.changed.clone(), auto).reserve());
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
                let mut count = 0;
                let mut best = None;
                let mut rtt = None;
                let now = Instant::now();
                let mut recent = false;
                for g in groups.iter().filter(|g| g.scope == scope) {
                    count += 1;
                    let active = g.active.load(Ordering::Acquire);
                    if active >= FLOWS {
                        rtt = rtt.or_else(|| g.feedback.lock().unwrap().quality.recent_rtt(now));
                        recent |= g.released.lock().unwrap().is_some_and(|t| {
                            now.saturating_duration_since(t) < Duration::from_millis(150)
                        });
                        continue;
                    }
                    let (rank, bulk) = g.rank();
                    let loaded = bulk && active != 0;
                    let score = (rank >= 4, loaded, rank, active);
                    if best.as_ref().is_none_or(|(old, _)| score < *old) {
                        best = Some((score, g.clone()));
                    }
                }
                let eager = if udp { UDP_EAGER } else { EAGER_GROUPS };
                if let Some(((stalled, heavy, _, active), ref g)) = best {
                    // UDP uses a distinct pool with a soft two-association limit.
                    // Do not fan out without bound; prefer reusing the least
                    // loaded group beyond that limit to blocking a new flow.
                    let isolate = heavy || stalled || (udp && active >= UDP_PACK);
                    if !isolate || count >= eager {
                        return Ok(g.reserve());
                    }
                }
                if count >= eager && expand.is_none() {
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
                        let path = groups
                            .iter()
                            .find(|g| g.scope == scope)
                            .map(|g| g.path.clone())
                            .unwrap_or_default();
                        let g = Group::shared(scope, self.changed.clone(), auto, path);
                        let slot = g.reserve();
                        groups.push(g);
                        return Ok(slot);
                    }
                    if let Some((_, g)) = best {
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
    feedback: bool,
    elastic: bool,
    coordinated: bool,
    timed: bool,
    standby: bool,
}
struct Extra {
    b: AnyStream,
    c: AnyStream,
    control: Option<AnyStream>,
}
struct Started {
    first: Lane,
    slot: Lease,
    coded: bool,
    extra: Option<Extra>,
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
            Started {
                first,
                slot,
                coded,
                extra,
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
        let Lane {
            io: primary,
            chain,
            feedback,
            elastic,
            coordinated,
            timed,
            standby,
        } = first;
        let budget = coordinated.then(|| slot.group.budget.for_post(timed));
        let io: AnyStream = if coded {
            let Extra { b, c, control } = match extra {
                Some(e) if e.control.is_some() == feedback => e,
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "inconsistent FEC capability",
                    ));
                }
                None => self.extras(d, &slot.group, feedback).await?,
            };
            check_epoch(stamp)?;
            slot.group
                .capability
                .store(if feedback { 2 } else { 1 }, Ordering::Release);
            fec::client_profile(
                [primary, b, c],
                slot.flag.clone(),
                Some(slot),
                control,
                budget,
            )
            .await?
        } else if elastic {
            if standby {
                slot.group.capability.store(3, Ordering::Release);
            }
            let handler = Self::from_shared(self.opts.clone());
            let session = sess.clone();
            let resolver = resolver.clone();
            let group = slot.group.clone();
            let mode = slot
                .flag
                .clone()
                .ok_or_else(|| io::Error::other("missing live state"))?;
            let state = mode.clone();
            let open = move |ticket| async move {
                check_epoch(stamp)?;
                let Some(TransportLayer::Xhttp(x)) = handler.opts.transport.as_ref() else {
                    return Err(io::Error::other("live requires XHTTP"));
                };
                let d = &Dial {
                    x,
                    sess: &session,
                    resolver: &resolver,
                    connector: GLOBAL_DIRECT_CONNECTOR.as_ref(),
                    stamp,
                    udp: false,
                };
                // Register the primary before waiting here. WIDE preempts any
                // optional warm-up, including a slow auxiliary handshake.
                let promote = async {
                    loop {
                        let signal = group.activate.notified();
                        let bits = state.load(Ordering::Acquire);
                        if bits & sb_h2::fec::WIDE != 0 && bits & 3 != 2 {
                            return;
                        }
                        signal.await;
                    }
                };
                let warm = async {
                    loop {
                        group.standby.notified().await;
                        if !standby
                            || check_epoch(stamp).is_err()
                            || state.load(Ordering::Acquire) & 3 == 2
                            || group.budget.congested()
                            || !group.lanes[0].try_lock().is_ok_and(|slot| {
                                slot.as_ref()
                                    .is_some_and(|c| c.conn.bulk_active() && !c.conn.stalled())
                            })
                        {
                            continue;
                        }
                        let probe = async |i| {
                            // Optional probes are not evidence of data-path delay.
                            let lane = handler.lane(d, &group, i, false, true, true).await?;
                            if !lane.standby {
                                return Err(io::Error::other("standby not negotiated"));
                            }
                            fec::standby(lane.io, ticket).await
                        };
                        let result = tokio::time::timeout(Duration::from_secs(5), async {
                            tokio::try_join!(probe(1), probe(2))
                        })
                        .await;
                        let ok = matches!(result, Ok(Ok(_)));
                        sb_h2::fec::stats::standby(ok);
                        if std::env::var_os("SB_TEST_TRACE").is_some() {
                            eprintln!("SB-AUTO standby ready={ok} result={result:?}");
                        }
                    }
                };
                tokio::select! { biased; _ = promote => {}, _ = warm => unreachable!() }
                check_epoch(stamp)?;
                tokio::time::timeout(Duration::from_secs(10), async {
                    let (b, c, ctrl) = tokio::try_join!(
                        handler.lane(d, &group, 1, false, false, true),
                        handler.lane(d, &group, 2, false, false, true),
                        handler.lane(d, &group, 2, false, true, true)
                    )?;
                    check_epoch(stamp)?;
                    Ok([b.io, c.io, ctrl.io])
                })
                .await?
            };
            fec::elastic(primary, mode, slot, budget, move |ticket| {
                Box::pin(open(ticket))
            })
            .await?
        } else {
            Box::new(Tracked {
                inner: primary,
                _lease: slot,
            })
        };
        check_epoch(stamp)?;
        crate::app::dns::sb::peer_ready(stamp, self.name(), addr);
        Ok(Connected::via(io, self.name(), chain))
    }

    async fn extras(&self, d: &Dial<'_>, group: &Group, feedback: bool) -> io::Result<Extra> {
        // The fourth H2 stream is on the parity socket. It has its own
        // receive window, so a future parity stripe cannot block a repair.
        let optional = async {
            if feedback {
                Ok::<_, io::Error>(Some(self.lane(d, group, 2, true, true, false).await?))
            } else {
                Ok(None)
            }
        };
        let (b, c, ctrl) = tokio::try_join!(
            self.lane(d, group, 1, true, false, false),
            self.lane(d, group, 2, true, false, false),
            optional
        )?;
        if b.feedback != feedback
            || c.feedback != feedback
            || ctrl.as_ref().is_some_and(|v| !v.feedback)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FEC lane negotiation mismatch",
            ));
        }
        Ok(Extra {
            b: b.io,
            c: c.io,
            control: ctrl.map(|v| v.io),
        })
    }

    async fn begin_mux(&self, d: &Dial<'_>, addr: SocketAddr) -> io::Result<Started> {
        let scope = Scope {
            epoch: d.stamp,
            peer: addr,
            mark: d.sess.so_mark,
            interface: d.sess.iface.as_ref().map(|i| {
                (
                    matches!(i, OutboundInterface::Explicit(_)),
                    i.name.clone(),
                    i.index,
                    i.addr_v4,
                    i.addr_v6,
                )
            }),
        };
        // Never reuse an ad-hoc connector across different routing decisions.
        let share = std::ptr::addr_eq(d.connector, GLOBAL_DIRECT_CONNECTOR.as_ref());
        let pool = if d.udp { &self.udp_mux } else { &self.mux };
        let mut slot = pool
            .acquire(scope, share, d.x.fec_auto && !d.udp, d.udp)
            .await?;
        let coded = if d.udp {
            false
        } else if d.x.fec_auto {
            let (coded, mode) = slot.group.update(None);
            if coded || share {
                let flag = Arc::new(AtomicU8::new(
                    mode | if coded { sb_h2::fec::WIDE } else { 0 },
                ));
                slot.group
                    .feedback
                    .lock()
                    .unwrap()
                    .modes
                    .push(Arc::downgrade(&flag));
                slot.flag = Some(flag);
            }
            let cap = slot.group.capability.load(Ordering::Acquire);
            let primary_first = share && (cap == 3 || cap == 0);
            if std::env::var_os("SB_TEST_TRACE").is_some() {
                eprintln!(
                    "SB-AUTO lanes={} mode={mode} primary_first={primary_first}",
                    if coded { 3 } else { 1 }
                );
            }
            coded && !primary_first
        } else {
            d.x.fec
        };
        let cap = slot.group.capability.load(Ordering::Acquire);
        let warm = coded
            && (!d.x.fec_auto || cap != 0)
            && slot.group.lanes.iter().all(|l| {
                l.try_lock().is_ok_and(|v| {
                    v.as_ref()
                        .is_some_and(|c| c.conn.reusable() && !c.conn.stalled())
                })
            });
        // No ticket or target bytes are sent while selecting a peer.
        let (first, extra) = if warm {
            let (a, other) = tokio::try_join!(
                self.lane(d, &slot.group, 0, true, false, false),
                self.extras(d, &slot.group, cap == 2)
            )?;
            (a, Some(other))
        } else {
            (
                self.lane(
                    d,
                    &slot.group,
                    0,
                    coded,
                    false,
                    !coded && share && d.x.fec_auto && !d.udp,
                )
                .await?,
                None,
            )
        };
        Ok(Started {
            first,
            slot,
            coded,
            extra,
        })
    }

    // Keep the TLS and Vision handshake state out of the nested parallel
    // joins. In particular, a Windows worker should never need four copies
    // of that state in its stack frame.
    fn lane<'a>(
        &'a self,
        d: &'a Dial<'_>,
        group: &'a Group,
        index: usize,
        coded: bool,
        control: bool,
        offer_live: bool,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Lane>> + Send + 'a>> {
        Box::pin(async move {
            let x = d.x;
            let vision = self.opts.flow.as_deref() == Some(sb_vision::FLOW);
            let mut retry = true;
            let (h2, cert, chain, feedback, elastic) = loop {
                // Serialize only physical dials. Header, Vision and target work
                // execute concurrently without the slot lock.
                let carrier = {
                    let mut slot = group.lanes[index].lock().await;
                    check_epoch(d.stamp)?;
                    if let Some(c) = slot.as_ref().filter(|c| {
                        // Do not replace both side carriers for one delayed
                        // probe. A side with expired headers retires itself.
                        c.conn.reusable() && !(index == 0 && group.auto && c.conn.stalled())
                    }) {
                        c.clone()
                    } else {
                        let started = Instant::now();
                        let addr = group.scope.peer;
                        let tcp = self.tcp_peer(d.sess, d.resolver, d.connector, addr).await?;
                        let Some(TransportLayer::Reality(tls)) = self.opts.tls.as_ref() else {
                            return Err(io::Error::other("SB-XHTTP requires REALITY"));
                        };
                        let io = tls.sb_h2(tcp.io).await?;
                        let hint = x.hint.for_peer(addr, started.elapsed());
                        let conn = sb_h2::MuxConn::new(
                            io,
                            &x.host,
                            x.path.as_str(),
                            x.window,
                            x.fast,
                            &hint,
                        )
                        .await?;
                        let c = Carrier {
                            conn,
                            chain: tcp.chain,
                        };
                        group.feedback.lock().unwrap().quality.reset(index);
                        *slot = Some(c.clone());
                        c
                    }
                };
                let auto = x.fec_auto && !d.udp;
                match carrier
                    .conn
                    .open_extended(vision, coded, auto, auto && coded, offer_live)
                    .await
                {
                    Ok((h2, cert, feedback, elastic)) => {
                        if index != 0 && offer_live && !elastic {
                            return Err(io::Error::other("live attachment unsupported"));
                        }
                        let ms = h2.header_ms();
                        if group.auto && !control {
                            group.update(Some((index, ms)));
                        } else if index == 0 {
                            group
                                .feedback
                                .lock()
                                .unwrap()
                                .quality
                                .observe(0, ms, Instant::now());
                        }
                        break (h2, cert, carrier.chain, feedback, elastic);
                    }
                    Err(e)
                        if retry
                            && !carrier.conn.reusable()
                            && e.kind() != io::ErrorKind::InvalidData =>
                    {
                        retry = false;
                    }
                    Err(e) => return Err(e),
                }
            };
            let coordinated = h2.coordinated();
            let timed = h2.timed();
            let standby = h2.standby();
            if index == 0 && offer_live && !standby {
                group.capability.store(1, Ordering::Release);
            }
            let io: AnyStream = if vision {
                let cert = cert.ok_or_else(|| io::Error::other("missing Vision certificate"))?;
                sb_vision::client(h2, cert, &self.opts.uuid, &d.sess.destination, d.udp).await?
            } else {
                Box::new(SendHeader::new(VlessStream::new(
                    Box::new(h2),
                    &self.opts.uuid,
                    &d.sess.destination,
                    d.udp,
                    None,
                )?))
            };
            Ok(Lane {
                io,
                chain,
                feedback,
                elastic,
                coordinated,
                timed,
                standby,
            })
        })
    }
}

struct Tracked {
    inner: AnyStream,
    _lease: Lease,
}
impl ProxyStream for Tracked {}
impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, b)
    }
}
impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
