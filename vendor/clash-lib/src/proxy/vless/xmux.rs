//! SB-XHTTP direct only. A pool is owned by one immutable outbound (identity,
//! path, transport options and security context). A group is bound to one
//! uplink + peer. Every business flow owns its own POST(s) and VLESS state.
use super::*;
use crate::{
    app::net::OutboundInterface,
    proxy::{
        ProxyStream,
        transport::XhttpClient,
        utils::{peer, quic_dial},
    },
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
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
use quality::Quality;

// Two groups absorb bursts without queuing. If both remain full, grow
// gradually instead of stranding a web request behind 16 long-lived sockets.
const EAGER_GROUPS: usize = 2;
const OVERFLOW_WAIT: Duration = Duration::from_millis(800);
const FLOWS: usize = 8;
const MAX_GROUPS: usize = 8;

#[derive(PartialEq, Eq)]
struct Scope {
    peer: SocketAddr,
    epoch: u64,
    interface: Option<(bool, String, u32, Option<Ipv4Addr>, Option<Ipv6Addr>)>,
    mark: Option<u32>,
}
#[derive(Default)]
pub(super) struct Pool {
    groups: Mutex<Vec<Arc<Group>>>,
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
}

struct Group {
    scope: Scope,
    active: AtomicUsize,
    changed: Arc<Notify>,
    lanes: [AsyncMutex<Option<Carrier>>; 3],
    feedback: Mutex<Feedback>,
    auto: bool,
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
        self.group.active.fetch_sub(1, Ordering::AcqRel);
        self.group.changed.notify_waiters();
    }
}

impl Group {
    fn new(scope: Scope, changed: Arc<Notify>, auto: bool) -> Arc<Self> {
        Arc::new(Self {
            scope,
            active: AtomicUsize::new(0),
            changed,
            auto,
            lanes: Default::default(),
            feedback: Mutex::default(),
        })
    }

    // Prefer a healthy warm connection over a recently delayed connection
    // or a cold dial. Keep packing the first bundle when quality is equal.
    // This comparison never changes the selected peer or the address family.
    fn rank(&self) -> u8 {
        let Ok(lane) = self.lanes[0].try_lock() else {
            return 2;
        };
        let Some(c) = lane.as_ref().filter(|c| c.conn.reusable()) else {
            return 3;
        };
        if c.conn.stalled() {
            return 4;
        }
        u8::from(
            self.feedback
                .lock()
                .unwrap()
                .quality
                .impaired(Instant::now()),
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
                        tokio::time::sleep(Duration::from_millis(500)).await;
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
        for (i, lane) in self.lanes.iter().enumerate() {
            if let Ok(slot) = lane.try_lock()
                && let Some(c) = slot.as_ref()
            {
                f.quality.ping(i, c.conn.sample(), c.conn.stalled(), now);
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
        let decision = quality.decision(now);
        for mode in modes.iter().filter_map(Weak::upgrade) {
            let _ = mode.try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                Some((old & !3) | decision.1)
            });
        }
        decision
    }
}

impl Pool {
    async fn acquire(&self, scope: Scope, share: bool, auto: bool) -> io::Result<Lease> {
        if !share {
            return Ok(Group::new(scope, self.changed.clone(), auto).reserve());
        }
        let expand = tokio::time::Instant::now() + OVERFLOW_WAIT;
        loop {
            let overflow = tokio::time::Instant::now() >= expand;
            let wake = self.changed.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            {
                let mut groups = self.groups.lock().unwrap();
                check_epoch(scope.epoch)?;
                groups.retain(|g| g.scope.epoch == scope.epoch);
                let mut count = 0;
                let mut best = None;
                for g in groups.iter().filter(|g| g.scope == scope) {
                    count += 1;
                    if g.active.load(Ordering::Acquire) < FLOWS {
                        let rank = g.rank();
                        if rank == 0 {
                            return Ok(g.reserve());
                        }
                        if best.is_none_or(|(r, _)| rank < r) {
                            best = Some((rank, g));
                        }
                    }
                }
                if let Some((_, group)) = best {
                    return Ok(group.reserve());
                }
                if count < EAGER_GROUPS || overflow {
                    if groups.len() == MAX_GROUPS
                        && let Some(i) = groups
                            .iter()
                            .position(|g| g.scope != scope && g.active.load(Ordering::Acquire) == 0)
                    {
                        groups.remove(i);
                    }
                    if groups.len() < MAX_GROUPS {
                        let group = Group::new(scope, self.changed.clone(), auto);
                        let slot = group.reserve();
                        groups.push(group);
                        return Ok(slot);
                    }
                }
            }
            if overflow {
                wake.await;
            } else {
                let _ = tokio::time::timeout_at(expand, wake).await;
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
}

impl Handler {
    pub(super) async fn open_mux(
        &self,
        x: &XhttpClient,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        let stamp = quic_dial::epoch();
        let d = &Dial {
            x,
            sess,
            resolver,
            connector,
            stamp,
        };
        let ((primary, chain, slot, coded), addr) = peer::dial_xhttp(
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
        let io: AnyStream = if coded {
            // Additional lanes are pinned to the winning peer. Registration
            // occurs only after every POST has acknowledged its exact mode.
            let (b, c) = tokio::try_join!(
                self.lane(d, &slot.group, 1, true),
                self.lane(d, &slot.group, 2, true)
            )?;
            check_epoch(stamp)?;
            fec::client_profile([primary, b.0, c.0], slot.flag.clone(), Some(slot)).await?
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

    async fn begin_mux(
        &self,
        d: &Dial<'_>,
        addr: SocketAddr,
    ) -> io::Result<(AnyStream, Vec<String>, Lease, bool)> {
        let scope = Scope {
            epoch: d.stamp,
            peer: addr,
            mark: d.sess.so_mark.map(u32::from),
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
        let mut slot = self.mux.acquire(scope, share, d.x.fec_auto).await?;
        let coded = if d.x.fec_auto {
            let (coded, mode) = slot.group.update(None);
            if coded {
                let flag = Arc::new(AtomicU8::new(mode));
                slot.group
                    .feedback
                    .lock()
                    .unwrap()
                    .modes
                    .push(Arc::downgrade(&flag));
                slot.flag = Some(flag);
            }
            if std::env::var_os("SB_TEST_TRACE").is_some() {
                eprintln!("SB-AUTO lanes={} mode={mode}", if coded { 3 } else { 1 });
            }
            coded
        } else {
            d.x.fec
        };
        let (io, chain) = self.lane(d, &slot.group, 0, coded).await?;
        Ok((io, chain, slot, coded))
    }

    async fn lane(
        &self,
        d: &Dial<'_>,
        group: &Group,
        index: usize,
        coded: bool,
    ) -> io::Result<(AnyStream, Vec<String>)> {
        let x = d.x;
        let vision = self.opts.flow.as_deref() == Some(sb_vision::FLOW);
        let mut retry = true;
        let (h2, cert, chain) = loop {
            // Serialize only physical dials. Header, Vision and target work
            // execute concurrently without the slot lock.
            let carrier = {
                let mut slot = group.lanes[index].lock().await;
                check_epoch(d.stamp)?;
                if let Some(c) = slot.as_ref().filter(|c| c.conn.reusable()) {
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
                    let conn =
                        sb_h2::MuxConn::new(io, &x.host, x.path.as_str(), x.window, x.fast, &hint)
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
            let start = Instant::now();
            match carrier.conn.open(vision, coded, x.fec_auto).await {
                Ok((h2, cert)) => {
                    let ms = start.elapsed().as_millis() as usize;
                    if group.auto {
                        group.update(Some((index, ms)));
                    } else if index == 0 {
                        group
                            .feedback
                            .lock()
                            .unwrap()
                            .quality
                            .observe(0, ms, Instant::now());
                    }
                    break (h2, cert, carrier.chain);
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
        let io: AnyStream = if vision {
            let cert = cert.ok_or_else(|| io::Error::other("missing Vision certificate"))?;
            sb_vision::client(h2, cert, &self.opts.uuid, &d.sess.destination, false).await?
        } else {
            Box::new(SendHeader::new(VlessStream::new(
                Box::new(h2),
                &self.opts.uuid,
                &d.sess.destination,
                false,
                None,
            )?))
        };
        Ok((io, chain))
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
