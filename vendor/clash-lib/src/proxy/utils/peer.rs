//! Establish the preferred transport before considering another family.
//! No caller application data is written inside the retry boundary.
use super::{family_race, quic_dial};
use crate::app::dns::{ThreadSafeDNSResolver, proxy_server_resolver};
use anyhow::{Result, bail, ensure};
use std::{
    collections::HashSet,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{Instant, sleep},
};

static UPLINK: Notify = Notify::const_new();

pub(super) fn uplink_changed() {
    UPLINK.notify_waiters();
}

// A URL-test batch can open many streams at once. Share only a brief OS
// snapshot, never a node's DNS result or a prior successful address family.
#[cfg(any(target_os = "linux", windows))]
fn physical_v4_only(stamp: u64, tun: &str) -> bool {
    struct Sample {
        epoch: u64,
        tun: String,
        at: Instant,
        v4_only: bool,
    }
    static LAST: Mutex<Option<Sample>> = Mutex::new(None);
    let now = Instant::now();
    {
        let last = LAST.lock().unwrap();
        if let Some(s) = last.as_ref()
            && s.epoch == stamp
            && s.tun == tun
            && now.saturating_duration_since(s.at) < Duration::from_secs(1)
        {
            return s.v4_only;
        }
    }
    #[cfg(windows)]
    let v4_only = super::uplink::probe(crate::app::net::sys::is_receiving_tun);
    #[cfg(target_os = "linux")]
    let v4_only = {
        use crate::app::net::sys::route_snapshot;
        let (Ok(Some(four)), Ok(six)) = (route_snapshot(false), route_snapshot(true)) else {
            return false;
        };
        if four.name.eq_ignore_ascii_case(tun)
            || six
                .as_ref()
                .is_some_and(|i| i.name.eq_ignore_ascii_case(tun))
        {
            return false;
        }
        let v4 = four.addr_v4.map(|ip| (four.index, IpAddr::V4(ip)));
        let v6 = six.and_then(|i| i.addr_v6.map(|ip| (i.index, IpAddr::V6(ip))));
        super::uplink::only_v4(v4.into_iter().chain(v6), |_| false)
    };
    *LAST.lock().unwrap() = Some(Sample {
        epoch: stamp,
        tun: tun.into(),
        at: now,
        v4_only,
    });
    v4_only
}

// No task survives the dial. Register before checking the generation so a
// handover between the check and the first pending read cannot be missed.
async fn on_link<T>(
    changes: &Notify,
    current: impl Fn() -> bool,
    task: impl Future<Output = Result<T>>,
) -> Result<T> {
    let changed = async {
        loop {
            let wake = changes.notified();
            if !current() {
                break;
            }
            wake.await;
        }
    };
    tokio::select! {
        biased;
        _ = changed => bail!("uplink changed during SB-XHTTP dial"),
        result = task => result,
    }
}

#[derive(Clone, Copy)]
struct Success {
    ip: IpAddr,
    link: u64,
    at: Instant,
    handshake: Duration,
}

// One record per address family, owned by a single outbound. Never add
// addresses to a DNS answer, and never move one family ahead of another.
#[derive(Default)]
pub(crate) struct DirectPeers(Mutex<[Option<Success>; 2]>);

impl DirectPeers {
    fn order(&self, ips: &mut [IpAddr], link: u64) -> Duration {
        let hint = self.0.lock().unwrap()[ips[0].is_ipv6() as usize];
        if let Some(h) = hint
            && h.link == link
            && h.at.elapsed() < Duration::from_secs(120)
            && let Some(i) = ips.iter().position(|ip| *ip == h.ip)
        {
            ips[..=i].rotate_right(1);
            return (h.handshake * 2)
                .clamp(Duration::from_millis(350), Duration::from_millis(1200));
        }
        Duration::from_millis(600)
    }

    fn remember(&self, ip: IpAddr, link: u64, handshake: Duration) {
        let mut hints = self.0.lock().unwrap();
        let hint = &mut hints[ip.is_ipv6() as usize];
        if hint.is_none_or(|old| old.link <= link) {
            *hint = Some(Success {
                ip,
                link,
                at: Instant::now(),
                handshake,
            });
        }
    }
}

// Only the transport handshake is speculative. Keep at most one backup
// beside the primary. A failed slot can be filled immediately. For long DNS
// lists, rotate a stalled backup but leave one slow handshake uninterrupted.
async fn stagger<T, F, Fut>(
    ips: Vec<IpAddr>,
    port: u16,
    delay: Duration,
    connect: F,
) -> Result<(T, SocketAddr, Duration)>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: Future<Output = Result<T>>,
{
    let start = |ip| {
        let addr = SocketAddr::new(ip, port);
        let connect = &connect;
        Box::pin(async move {
            let at = Instant::now();
            let stream = connect(addr).await?;
            Ok::<_, anyhow::Error>((stream, addr, at.elapsed()))
        })
    };
    let mut rest = ips.into_iter();
    let mut primary = start(rest.next().expect("non-empty DNS answer"));
    while rest.len() > 0 {
        tokio::select! {
            biased;
            done = &mut primary => match done {
                Ok(value) => return Ok(value),
                Err(_) => primary = start(rest.next().unwrap()),
            },
            _ = sleep(delay) => break,
        }
    }
    let rotate = (delay * 3).clamp(Duration::from_millis(1500), Duration::from_secs(3));
    while let Some(ip) = rest.next() {
        let mut backup = start(ip);
        tokio::select! {
            biased;
            done = &mut primary => match done {
                Ok(value) => return Ok(value),
                Err(_) => primary = backup,
            },
            done = &mut backup => if let Ok(value) = done { return Ok(value); },
            _ = sleep(rotate), if rest.len() > 0 => {}
        }
    }
    primary.await
}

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
    dial_inner(resolver, tag, host, port, NodeDial::Tcp, connect).await
}

pub(crate) async fn dial_xhttp<T, F, Fut>(
    resolver: &ThreadSafeDNSResolver,
    tag: &str,
    host: &str,
    port: u16,
    peers: &DirectPeers,
    connect: F,
) -> Result<(T, SocketAddr)>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: Future<Output = Result<T>>,
{
    let stamp = quic_dial::epoch();
    on_link(
        &UPLINK,
        || stamp == quic_dial::epoch(),
        dial_inner(resolver, tag, host, port, NodeDial::Xhttp(peers), connect),
    )
    .await
}

#[derive(Clone, Copy)]
pub(super) enum NodeDial<'a> {
    Tcp,
    Xhttp(&'a DirectPeers),
    Quic { refresh_v6: bool },
}

// Explicit CDN candidates retain the configured family policy. A numeric
// node normally skips DNS and consequently does not enter dial_inner's
// per-domain family selection. Never probe a public v6 edge on known v4-only.
pub(crate) fn cdn_policy(resolver: &ThreadSafeDNSResolver, tag: &str, stamp: u64, loopback: bool) -> &'static str {
    let node = proxy_server_resolver(resolver);
    let plan = node.sb_plan().or_else(|| resolver.sb_plan());
    let policy = plan.map(|p| p.node_strategy(tag)).unwrap_or("auto");
    match policy {
        "ipv6_only" => "ipv6_only",
        "ipv4_only" => "ipv4_only",
        "prefer_ipv4" => "prefer_ipv4",
        // A loopback pair does not use the physical uplink. Explicit restrictions still win.
        _ if loopback => "prefer_ipv6",
        _ => {
            #[cfg(any(target_os = "linux", windows))]
            if physical_v4_only(stamp, plan.map_or("", |p| p.tun_name.as_str())) {
                return "ipv4_only";
            }
            #[cfg(target_os = "android")]
            if plan.and_then(|p| p.events.as_ref()).is_some_and(|rx| *rx.borrow() == 1) {
                return "ipv4_only";
            }
            let _ = stamp;
            "prefer_ipv6"
        }
    }
}

pub(super) async fn dial_inner<T, F, Fut>(
    resolver: &ThreadSafeDNSResolver,
    tag: &str,
    host: &str,
    port: u16,
    kind: NodeDial<'_>,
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
    let plan = node.sb_plan().or_else(|| resolver.sb_plan());
    let policy = plan.map(|p| p.node_strategy(tag)).unwrap_or("auto");
    let policy = super::uplink::effective(policy, host, || {
        // Private/loopback node mappings need no public default route.
        if plan
            .and_then(|p| {
                p.hosts
                    .get(&host.trim_end_matches('.').to_ascii_lowercase())
            })
            .is_some_and(|ips| {
                ips.iter()
                    .any(|ip| ip.is_ipv6() && crate::app::dns::sb::private(*ip))
            })
        {
            return false;
        }
        #[cfg(any(target_os = "linux", windows))]
        {
            physical_v4_only(stamp, plan.map_or("", |p| p.tun_name.as_str()))
        }
        #[cfg(target_os = "android")]
        {
            plan.and_then(|p| p.events.as_ref())
                .is_some_and(|rx| *rx.borrow() == 1)
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "android")))]
        {
            false
        }
    });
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
            let mut ips: Vec<IpAddr> = match system {
                Some(all) => all
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv6() == v6)
                    .collect(),
                // Selection already excluded AAAA on a confirmed v4-only
                // uplink. A stale start-up mask cannot block restored IPv6.
                None => node.family_ips(host, v6, strict || v6).await?,
            };
            if let NodeDial::Xhttp(peers) = kind
                && ips.len() > 1
            {
                ensure!(
                    ips.iter().all(|ip| ip.is_ipv6() == v6),
                    "unexpected DNS family"
                );
                let mut unique = HashSet::new();
                ips.retain(|ip| unique.insert(*ip));
                if ips.len() > 1 {
                    let delay = peers.order(&mut ips, stamp);
                    let (ready, addr, elapsed) = stagger(ips, port, delay, |addr| async move {
                        current()?;
                        connect(addr).await
                    })
                    .await?;
                    current()?;
                    peers.remember(addr.ip(), stamp, elapsed);
                    return Ok((ready, addr));
                }
            }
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
    let windows_quic = cfg!(windows)
        && matches!(kind, NodeDial::Quic { .. })
        && matches!(policy, "auto" | "prefer_ipv6");
    let budget = family_race::node_budget(windows_quic);
    let ready = if matches!(kind, NodeDial::Quic { refresh_v6: true }) {
        ensure!(
            matches!(policy, "prefer_ipv6" | "ipv6_only" | "auto"),
            "IPv6 is not preferred"
        );
        tokio::time::timeout(budget, attempt(true)).await??
    } else {
        family_race::with_budget(policy, budget, attempt).await?
    };
    current()?;
    Ok(ready)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use tokio::time::timeout;

    fn v6() -> [IpAddr; 3] {
        ["2001:db8::1", "2001:db8::2", "2001:db8::3"].map(|ip| ip.parse().unwrap())
    }

    #[test]
    fn hint_is_scoped_by_outbound_answer_family_and_link() {
        let peers = DirectPeers::default();
        let [a, b, c] = v6();
        peers.remember(c, 4, Duration::from_millis(90));
        let mut ips = [a, b, c];
        assert_eq!(peers.order(&mut ips, 4), Duration::from_millis(350));
        assert_eq!(ips, [c, a, b]);
        let cold = Duration::from_millis(600);
        assert_eq!(DirectPeers::default().order(&mut ips, 4), cold);
        assert_eq!(peers.order(&mut [a, b], 4), cold);
        assert_eq!(peers.order(&mut [a, b, c], 5), cold);
        let v4 = "192.0.2.1".parse().unwrap();
        peers.remember(v4, 4, Duration::from_secs(2));
        assert_eq!(peers.order(&mut [v4], 4), Duration::from_millis(1200));
        peers.remember(a, 3, Duration::from_secs(1));
        assert_eq!(peers.order(&mut [a, b, c], 4), Duration::from_millis(350));
        peers.0.lock().unwrap()[1].as_mut().unwrap().at -= Duration::from_secs(121);
        assert_eq!(peers.order(&mut [a, b, c], 4), cold);
    }

    struct Active<'a>(&'a AtomicUsize);
    impl Drop for Active<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, SeqCst);
        }
    }

    #[tokio::test]
    async fn silent_primary_failed_backup_then_success_stays_ipv6() {
        let active = AtomicUsize::new(0);
        let [a, b, c] = v6();
        let race = family_race::sequential("prefer_ipv6", |family| {
            assert!(family, "speculative fallback to IPv4");
            stagger(vec![a, b, c], 443, Duration::from_millis(5), |addr| {
                let n = active.fetch_add(1, SeqCst);
                let lease = Active(&active);
                async move {
                    let _lease = lease;
                    assert_eq!(n, usize::from(addr.ip() != a));
                    if addr.ip() == a {
                        std::future::pending::<()>().await;
                    }
                    ensure!(addr.ip() != b, "handshake failed");
                    Ok(123)
                }
            })
        });
        let (stream, selected, _) = timeout(Duration::from_secs(1), race)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stream, 123);
        assert_eq!(selected.ip(), c);
        assert_eq!(active.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn immediate_failure_advances_without_delay_and_success_stops() {
        let [a, b, c] = v6();
        let race = stagger(
            vec![a, b, c],
            443,
            Duration::from_secs(8),
            |addr| async move {
                assert_ne!(addr.ip(), c, "unexpected extra handshake");
                ensure!(addr.ip() == b, "first address failed");
                Ok(())
            },
        );
        let (_, selected, _) = timeout(Duration::from_secs(1), race)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(selected.ip(), b);
    }

    #[tokio::test]
    async fn change_cancels_both_transports_before_a_late_success() {
        let live = AtomicBool::new(true);
        let signals = Notify::new();
        let active = AtomicUsize::new(0);
        let race = stagger(v6().to_vec(), 443, Duration::from_millis(5), |_| {
            let n = active.fetch_add(1, SeqCst);
            let lease = Active(&active);
            if n == 1 {
                live.store(false, SeqCst);
                signals.notify_waiters();
            }
            async move {
                let _lease = lease;
                std::future::pending::<Result<()>>().await
            }
        });
        let task = on_link(&signals, || live.load(SeqCst), race);
        assert!(
            timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .is_err()
        );
        assert!(!live.load(SeqCst));
        assert_eq!(active.load(SeqCst), 0);
    }
}
