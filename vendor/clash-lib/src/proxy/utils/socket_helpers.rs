use super::platform::must_bind_socket_on_interface;
use crate::{app::net::OutboundInterface, common::socket_mark::SocketMark};

use futures::io;
use socket2::TcpKeepalive;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};
use tracing::{debug, error, instrument, trace};

static TCP_KEEPALIVE_DISABLED: AtomicBool =
    AtomicBool::new(crate::config::def::DEFAULT_DISABLE_KEEP_ALIVE);

pub(crate) fn set_tcp_keepalive_disabled(disabled: bool) {
    TCP_KEEPALIVE_DISABLED.store(disabled, Ordering::Relaxed);
}

enum TcpSide {
    Inbound,
    Outbound,
}

impl TcpSide {
    fn apply_keepalive(
        &self,
        socket: &socket2::Socket,
        disabled: bool,
    ) -> io::Result<()> {
        if disabled {
            // Accepted sockets may inherit SO_KEEPALIVE from their listener.
            return socket.set_keepalive(false);
        }

        let (idle, interval, retries) = match self {
            Self::Inbound => (10, 1, 3),
            Self::Outbound => (30, 10, 6),
        };
        let keepalive = TcpKeepalive::new()
            .with_time(Duration::from_secs(idle))
            .with_interval(Duration::from_secs(interval));
        #[cfg(not(target_os = "windows"))]
        let keepalive = keepalive.with_retries(retries);
        #[cfg(target_os = "windows")]
        let _ = retries;

        match self {
            Self::Inbound => socket.set_tcp_keepalive(&keepalive),
            Self::Outbound => {
                // Keep OS defaults if tuning individual parameters fails.
                socket.set_keepalive(true)?;
                if let Err(err) = socket.set_tcp_keepalive(&keepalive) {
                    debug!("failed to configure outbound tcp keepalive: {err}");
                }
                Ok(())
            }
        }
    }
}

pub fn apply_tcp_options(s: &TcpStream) -> std::io::Result<()> {
    TcpSide::Inbound.apply_keepalive(
        &socket2::SockRef::from(s),
        TCP_KEEPALIVE_DISABLED.load(Ordering::Relaxed),
    )?;
    // Disable Nagle's algorithm so that small writes (e.g. HTTP response
    // headers arriving from the proxy side) are forwarded to the client
    // immediately without waiting for a full TCP segment.
    s.set_nodelay(true)
}

/// Only Linux routes by socket marks.
fn mark_value(so_mark: Option<SocketMark>) -> Option<u32> {
    #[cfg(target_os = "linux")]
    return so_mark.map(u32::from);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = so_mark;
        None
    }
}

/// The interface a socket sending to `dst` must be bound to, if any.
///
/// A detected interface only keeps our traffic out of the TUN: it is bound
/// only where the TUN would capture `dst`, so destinations routed elsewhere
/// (LAN, other VPNs) keep their route. Android routes for us, and loopback
/// is unreachable through a physical interface.
fn binding_for(
    iface: Option<&OutboundInterface>,
    dst: Option<SocketAddr>,
    protocol: socket2::Protocol,
    so_mark: Option<SocketMark>,
) -> Option<&OutboundInterface> {
    let iface = iface.filter(|_| !cfg!(target_os = "android"))?;
    match dst {
        Some(dst) if dst.ip().is_loopback() => None,
        Some(dst)
            if matches!(iface, OutboundInterface::Detected(_))
                && !crate::app::net::sys::routes_into_tun(
                    dst,
                    protocol,
                    mark_value(so_mark),
                ) =>
        {
            None
        }
        _ => Some(iface),
    }
}

#[instrument(skip(so_mark))]
pub async fn new_tcp_stream(
    endpoint: SocketAddr,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<TcpStream> {
    let family = socket2::Domain::for_address(endpoint);
    let socket = socket2::Socket::new(family, socket2::Type::STREAM, None)?;
    debug!("created tcp socket");

    if let Some(iface) =
        binding_for(iface, Some(endpoint), socket2::Protocol::TCP, so_mark)
    {
        #[cfg(any(target_os="linux",windows))]
        let selected = crate::app::dns::sb::binding_for_family(iface, endpoint.is_ipv6());
        #[cfg(any(target_os="linux",windows))]
        let iface = selected.as_ref().unwrap_or(iface);
        must_bind_socket_on_interface(&socket, iface, family)?;
        trace!("tcp socket bound to interface: {socket:?}");
    }

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    TcpSide::Outbound
        .apply_keepalive(&socket, TCP_KEEPALIVE_DISABLED.load(Ordering::Relaxed))?;
    socket.set_tcp_nodelay(true)?;
    socket.set_nonblocking(true)?;

    timeout(
        Duration::from_secs(10),
        TcpSocket::from_std_stream(socket.into()).connect(endpoint),
    )
    .await?
}

/// Try all IPv6 endpoints in resolver order, then IPv4. This is the
/// generic connector for pre-resolved lists. SB node policies supply a
/// single address at a time after their own family selection.
#[instrument(skip(so_mark))]
pub async fn new_tcp_stream_ordered(
    endpoints: &[SocketAddr],
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<TcpStream> {
    let attempt = |v6: bool| async move {
        let mut last = std::io::Error::other("no destination address provided");
        for &addr in endpoints.iter().filter(|addr| addr.is_ipv6() == v6) {
            match new_tcp_stream(addr, iface, so_mark).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    let v4 = endpoints.iter().any(SocketAddr::is_ipv4);
    let v6 = endpoints.iter().any(SocketAddr::is_ipv6);
    if v4 && v6 {
        // Cancel the IPv6 socket before opening the first IPv4 one.
        if let Ok(Ok(s)) = timeout(super::family_race::PREFERRED_TIMEOUT, attempt(true)).await {
            return Ok(s);
        }
    }
    attempt(!v4).await
}

/// Ask the OS to select a source without sending a probe or replaying a datagram.
pub fn udp_route(ip: std::net::IpAddr) -> bool {
    let any = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    std::net::UdpSocket::bind(any).and_then(|s| s.connect((ip, 443))).is_ok()
}

/// Synchronous core of [`new_udp_socket`], for callers that cannot await
pub fn new_udp_socket_blocking(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<std::net::UdpSocket> {
    // Determine the socket family based on the source address or interface
    // logic:
    // - If family_hint is provided, use it.
    // - Use the explicit source family on Windows and Android, or IPv6 for an
    //   IPv6 source.
    // - If iface is provided and is IPv6, use IPv6.
    // - Otherwise, default to IPv4.
    let (socket, family) = match (family_hint, src, iface) {
        (Some(family_hint), ..) => {
            let domain = socket2::Domain::for_address(family_hint);
            (
                socket2::Socket::new(domain, socket2::Type::DGRAM, None)?,
                domain,
            )
        }
        (None, Some(src), _)
            if src.is_ipv6() || cfg!(any(windows, target_os = "android")) =>
        {
            (
                try_create_dualstack_socket(src, socket2::Type::DGRAM)?.0,
                socket2::Domain::for_address(src),
            )
        }
        // Dual-stack: the destination may still be IPv4, and Windows makes
        // IPv6 sockets IPv6-only by default.
        (None, _, Some(iface)) if iface.addr_v6.is_some() => (
            try_create_dualstack_socket(
                (Ipv6Addr::UNSPECIFIED, 0).into(),
                socket2::Type::DGRAM,
            )?
            .0,
            socket2::Domain::IPV6,
        ),
        _ => (
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?,
            socket2::Domain::IPV4,
        ),
    };
    debug!("created udp socket");

    let bind_iface =
        binding_for(iface, family_hint, socket2::Protocol::UDP, so_mark);
    if let Some(iface) = bind_iface {
        #[cfg(any(target_os="linux",windows))]
        let selected = family_hint.and_then(|dst| crate::app::dns::sb::binding_for_family(iface, dst.is_ipv6()));
        #[cfg(any(target_os="linux",windows))]
        let iface = selected.as_ref().unwrap_or(iface);
        must_bind_socket_on_interface(&socket, iface, family).inspect_err(
            |error| {
                error!("failed to bind socket to interface: {error}");
            },
        )?;
    }

    // Winsock interface options do not assign a local port. QUIC needs a
    // usable local address even when no specific source was requested.
    #[cfg(windows)]
    let bind_addr = Some(src.unwrap_or_else(|| {
        if family == socket2::Domain::IPV6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }
    }));
    #[cfg(not(windows))]
    let bind_addr = src.filter(|_| bind_iface.is_none());
    if let Some(addr) = bind_addr {
        socket.bind(&addr.into())?;
        trace!(?addr, "udp socket bound: {socket:?}");
    }

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;

    Ok(socket.into())
}

#[instrument(skip(so_mark))]
pub async fn new_udp_socket(
    src: Option<SocketAddr>,
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
    // Optional family hint for the socket.
    // If not provided, the family will be determined based on the source
    // address or interface.
    family_hint: Option<std::net::SocketAddr>,
) -> std::io::Result<UdpSocket> {
    let std_socket = new_udp_socket_blocking(src, iface, so_mark, family_hint)?;
    UdpSocket::from_std(std_socket)
}

/// Convert ipv6 mapped ipv4 address back to ipv4. Other address remain
/// unchanged. e.g. ::ffff:127.0.0.1 -> 127.0.0.1
pub trait ToCanonical {
    fn to_canonical(self) -> SocketAddr;
}

impl ToCanonical for SocketAddr {
    fn to_canonical(mut self) -> SocketAddr {
        self.set_ip(self.ip().to_canonical());
        self
    }
}

/// Create dualstack socket if it can
/// If failed, fallback to single stack silently
pub fn try_create_dualstack_socket(
    addr: SocketAddr,
    tcp_or_udp: socket2::Type,
) -> std::io::Result<(socket2::Socket, bool)> {
    let domain = socket2::Domain::for_address(addr);
    let mut dualstack = false;
    let socket = socket2::Socket::new(domain, tcp_or_udp, None)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        if let Err(e) = socket.set_only_v6(false) {
            // If setting dualstack fails, fallback to single stack
            tracing::warn!(
                "dualstack not supported, falling back to ipv6 only: {e}"
            );
        } else {
            dualstack = true;
        }
    };
    Ok((socket, dualstack))
}

/// Create a dual-stack UDP socket bound to `[::]`, falling back to an IPv4
/// socket bound to `0.0.0.0` if IPv6 is unavailable.  The resulting socket
/// can send to both IPv4 and IPv6 destinations without EAFNOSUPPORT, which
/// is required when one outbound socket is reused across destinations with
/// different address families (e.g. in the DIRECT handler).
pub fn new_dual_stack_udp_socket(
    iface: Option<&OutboundInterface>,
    so_mark: Option<SocketMark>,
) -> std::io::Result<UdpSocket> {
    let dual_stack = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let ipv4_only = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));

    let (socket, bind_addr) =
        match try_create_dualstack_socket(dual_stack, socket2::Type::DGRAM) {
            Ok((s, true)) => (s, dual_stack),
            Ok((_, false)) | Err(_) => (
                socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    None,
                )?,
                ipv4_only,
            ),
        };

    if let Some(iface) = iface {
        let family = socket2::Domain::for_address(bind_addr);
        must_bind_socket_on_interface(&socket, iface, family).inspect_err(|x| {
            error!("failed to bind socket to interface: {}", x);
        })?;
    }
    // must_bind_socket_on_interface only sets a socket option (SO_BINDTODEVICE
    // / IP_BOUND_IF / IPV6_UNICAST_IF); it does not assign a local port.
    // Always bind explicitly so the socket has a valid local address on all
    // platforms — required on Windows to avoid WSAEINVAL (10022) from sendto.
    socket.bind(&bind_addr.into())?;

    if let Some(mark) = so_mark {
        mark.apply_to(&socket)?;
    }

    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

pub fn try_create_dualstack_tcplistener(
    addr: SocketAddr,
) -> io::Result<TcpListener> {
    let (socket, _dualstack) =
        try_create_dualstack_socket(addr, socket2::Type::STREAM)?;

    socket.set_nonblocking(true)?;
    // For fast restart avoid Address In Use Error
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;

    let listener = TcpListener::from_std(socket.into())?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddrV6, time::Duration};

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_udp_interface_gets_local_port_before_io() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        for (hint, loopback) in [
            ("192.0.2.1:443", SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            (
                "[2001:db8::1]:443",
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            ),
        ] {
            // A non-loopback hint selects the interface-binding path.
            let socket = new_udp_socket(
                None,
                Some(&iface),
                None,
                Some(hint.parse().unwrap()),
            )
            .await?;
            let local = socket.local_addr()?;
            assert_eq!(local.is_ipv4(), loopback.is_ipv4());
            assert!(local.ip().is_unspecified());
            assert_ne!(local.port(), 0);

            let peer = UdpSocket::bind(loopback).await?;
            peer.send_to(b"ping", SocketAddr::new(loopback.ip(), local.port()))
                .await?;
            let mut buf = [0; 4];
            let (n, from) =
                timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                    .await??;
            assert_eq!(&buf[..n], b"ping");
            assert_eq!(from, peer.local_addr()?);
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    #[tokio::test]
    async fn android_udp_binds_explicit_source() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        for src in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            for iface in [None, Some(&iface)] {
                let socket = new_udp_socket(Some(src), iface, None, None).await?;
                let local = socket.local_addr()?;
                assert_eq!(local.ip(), src.ip());
                assert_ne!(local.port(), 0);

                let peer = UdpSocket::bind(src).await?;
                peer.send_to(b"ping", local).await?;
                let mut buf = [0; 4];
                let (n, from) =
                    timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
                        .await??;
                assert_eq!(&buf[..n], b"ping");
                assert_eq!(from, peer.local_addr()?);
                let err = new_udp_socket_blocking(Some(local), iface, None, None)
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
            }
        }
        Ok(())
    }

    #[cfg(all(target_os = "android", socket_mark))]
    #[tokio::test]
    #[ignore = "requires SO_MARK, an active Android network and an available bit 29"]
    async fn android_mark_preserves_netd_selection() {
        const MARK: u32 = 1 << 29;
        // Check the pre-connect merge on a socket that already has a netId.
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                .unwrap();
        socket.set_mark(100).unwrap();
        let reserved_bit = 1 << 28;
        SocketMark::from(reserved_bit).apply_to(&socket).unwrap();
        SocketMark::from(MARK).apply_to(&socket).unwrap();
        assert_eq!(socket.mark().unwrap(), 100 | reserved_bit | MARK);

        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(addr).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let control = new_tcp_stream(addr, None, None).await.unwrap();
            let expected = socket2::SockRef::from(&control).mark().unwrap();
            assert_ne!(expected & 0xffff, 0, "netd must select a network");
            assert_eq!(expected & MARK, 0);

            let marked =
                new_tcp_stream(addr, None, Some(MARK.into())).await.unwrap();
            assert_eq!(
                socket2::SockRef::from(&marked).mark().unwrap(),
                expected | MARK
            );

            let err = new_tcp_stream(addr, None, Some(256.into()))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    #[cfg(feature = "tun")]
    fn detected_interfaces_are_bound_only_where_the_tun_would_capture() {
        let dst: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let tcp = socket2::Protocol::TCP;
        let Ok(index) = crate::app::net::sys::route_interface(dst, tcp, None) else {
            return; // no route lookup or no route here
        };
        let uplink = OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            name: "uplink".into(),
            addr_v4: Some("192.0.2.1".parse().unwrap()),
            addr_v6: None,
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            index: 9999,
            mac_addr: None,
        });
        let detected = uplink.clone().detected();
        let android = cfg!(target_os = "android");

        // Chosen explicitly: always bound.
        assert_eq!(
            binding_for(Some(&uplink), Some(dst), tcp, None).is_some(),
            !android
        );
        // Detected, and no TUN of ours on the route: the system routes it.
        assert!(binding_for(Some(&detected), Some(dst), tcp, None).is_none());
        // Unknown destination: bound, to be safe.
        assert_eq!(
            binding_for(Some(&detected), None, tcp, None).is_some(),
            !android
        );
        assert!(
            binding_for(
                Some(&uplink),
                Some("127.0.0.1:443".parse().unwrap()),
                tcp,
                None
            )
            .is_none()
        );

        // Pretend the route's interface is our TUN.
        let _tun = crate::app::net::ReceivingTun::register(index);
        assert_eq!(
            binding_for(Some(&detected), Some(dst), tcp, None).is_some(),
            !android
        );
    }

    /// Locate the loopback network interface on the current host.
    /// Returns `None` if the interface cannot be found or enumeration fails.
    fn find_loopback_iface() -> Option<OutboundInterface> {
        use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
        let ifaces = NetworkInterface::show().ok()?;
        let lo = ifaces.into_iter().find(|iface| {
            iface.addr.iter().any(|a| match a {
                Addr::V4(v4) => v4.ip.is_loopback(),
                _ => false,
            })
        })?;
        Some(OutboundInterface::Explicit(
            crate::app::net::InterfaceInfo {
                name: lo.name,
                addr_v4: Some(Ipv4Addr::LOCALHOST),
                addr_v6: Some(Ipv6Addr::LOCALHOST),
                index: lo.index,
                netmask_v4: None,
                broadcast_v4: None,
                netmask_v6: None,
                broadcast_v6: None,
                mac_addr: None,
            },
        ))
    }

    // Regression test for https://github.com/oxi-proxy/clash-rs/issues/1399.
    //
    // new_dual_stack_udp_socket must call bind() even when `iface` is provided.
    // Before the fix, the iface branch skipped bind() so the socket was
    // "unbound"; sendto with an IPv4-mapped destination then returned
    // WSAEINVAL (os error 10022) on Windows.

    /// Without an iface: socket is bound and IPv4-mapped round-trip works.
    #[tokio::test]
    async fn test_dual_stack_no_iface_is_bound_and_sends_ipv4_mapped() {
        let sock = new_dual_stack_udp_socket(None, None)
            .expect("failed to create dual-stack socket");

        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(local.port(), 0, "socket must have a non-zero local port");

        // Only exercise IPv4-mapped sendto when we actually got a dual-stack
        // (IPv6) socket; on hosts without IPv6 the fallback is an IPv4 socket.
        if !local.is_ipv6() {
            return;
        }

        let echo = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64];
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let dst = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            echo_port,
            0,
            0,
        ));
        sock.send_to(b"ping", dst).await.expect("send_to failed");

        let mut buf = vec![0u8; 64];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("timed out")
                .expect("recv_from failed");
        assert_eq!(&buf[..n], b"ping");
    }

    /// With an iface (loopback): socket must still be bound after
    /// must_bind_socket_on_interface so that sendto does not return WSAEINVAL.
    ///
    /// Skipped on Linux when SO_BINDTODEVICE requires elevated privileges.
    #[tokio::test]
    async fn test_dual_stack_with_iface_is_bound() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping: loopback interface not found");
            return;
        };

        let result = new_dual_stack_udp_socket(Some(&iface), None);

        // On Linux, SO_BINDTODEVICE requires CAP_NET_RAW; skip gracefully.
        #[cfg(target_os = "linux")]
        if result.is_err() {
            eprintln!("skipping: SO_BINDTODEVICE requires elevated privileges");
            return;
        }

        let sock = result.expect("failed to create dual-stack socket with iface");
        let local = sock.local_addr().expect("local_addr failed");
        assert_ne!(
            local.port(),
            0,
            "socket must have a non-zero local port even when iface is set"
        );
    }

    /// Without a family hint, a socket for an interface with IPv6 still
    /// reaches IPv4 destinations.
    #[tokio::test]
    async fn unhinted_udp_socket_on_dual_stack_interface_reaches_ipv4() {
        let Some(iface) = find_loopback_iface() else {
            eprintln!("skipping: loopback interface not found");
            return;
        };
        let result = new_udp_socket(None, Some(&iface), None, None).await;
        #[cfg(target_os = "linux")]
        if result.is_err() {
            eprintln!("skipping: SO_BINDTODEVICE requires elevated privileges");
            return;
        }
        let socket = result.expect("failed to create the socket");
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            peer.local_addr().unwrap().port(),
            0,
            0,
        ));
        socket
            .send_to(b"ping", mapped)
            .await
            .expect("send_to failed");
        let mut buf = [0; 4];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("timed out")
                .unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn explicit_ipv4_udp_source_on_dual_stack_interface() -> io::Result<()> {
        let iface = find_loopback_iface().expect("missing loopback interface");
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let socket = new_udp_socket(Some(src), Some(&iface), None, None).await?;
        let local = socket.local_addr()?;
        assert_eq!(local.ip(), src.ip());
        assert_ne!(local.port(), 0);

        let peer = UdpSocket::bind(src).await?;
        socket.send_to(b"ping", peer.local_addr()?).await?;
        let mut buf = [0; 4];
        let (n, from) =
            timeout(Duration::from_secs(2), peer.recv_from(&mut buf)).await??;
        assert_eq!(from, local);
        assert_eq!(&buf[..n], b"ping");
        Ok(())
    }

    #[tokio::test]
    async fn ordered_tcp_prefers_v6_even_when_v4_is_listed_first() {
        let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v6 = TcpListener::bind("[::1]:0").await.unwrap();
        let stream = super::new_tcp_stream_ordered(
            &[v4.local_addr().unwrap(), v6.local_addr().unwrap()], None, None,
        ).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), v6.local_addr().unwrap());
    }

    #[tokio::test]
    async fn test_ordered_tcp_connects_to_working_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let working_addr = listener.local_addr().unwrap();

        // First address is a port on localhost that is not listening
        let non_listening_port = working_addr.port().wrapping_add(100);
        let dummy_addr: SocketAddr =
            format!("127.0.0.1:{non_listening_port}").parse().unwrap();

        let stream = super::new_tcp_stream_ordered(
            &[dummy_addr, working_addr],
            None,
            None,
        )
        .await;

        assert!(
            stream.is_ok(),
            "sequential TCP should connect to the working address"
        );
    }

    #[tokio::test]
    async fn tcp_keepalive_on_inbound_and_outbound_sockets() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept = tokio::spawn(async move { listener.accept().await });
        let stream = super::new_tcp_stream(addr, None, None).await.unwrap();
        let (peer, _) = accept.await.unwrap().unwrap();
        apply_tcp_options(&peer).unwrap();

        for (stream, side) in
            [(&stream, TcpSide::Outbound), (&peer, TcpSide::Inbound)]
        {
            let socket = socket2::SockRef::from(stream);
            assert!(stream.nodelay().unwrap());
            assert_eq!(
                socket.keepalive().unwrap(),
                !crate::config::def::DEFAULT_DISABLE_KEEP_ALIVE
            );

            // Exercise both overrides without mutating process-wide settings.
            side.apply_keepalive(&socket, false).unwrap();
            assert!(socket.keepalive().unwrap());
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                target_os = "android",
                target_os = "ios"
            ))]
            {
                let idle = match side {
                    TcpSide::Inbound => 10,
                    TcpSide::Outbound => 30,
                };
                assert_eq!(
                    socket.tcp_keepalive_time().unwrap(),
                    Duration::from_secs(idle)
                );
            }
            side.apply_keepalive(&socket, true).unwrap();
            assert!(!socket.keepalive().unwrap());
        }
    }
}
