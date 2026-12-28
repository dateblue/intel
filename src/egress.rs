//! Shared Linux direct egress. A literal target always stays literal.
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpStream, UdpSocket, lookup_host},
    time::timeout,
};
use wind_core::{FlowContext, Outbound, SystemResolver, resolve::Resolver, types::TargetAddr};

pub(super) async fn tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let ips = lookup_host((host, port)).await?.collect::<Vec<_>>();
    clash_lib::sb_connect_ordered(&ips, None, None).await
}
pub(super) async fn udp(host: &str, port: u16) -> io::Result<UdpSocket> {
    let mut ips = lookup_host((host, port))
        .await?
        .collect::<Vec<SocketAddr>>();
    ips.sort_by_key(SocketAddr::is_ipv4);
    let mut last = io::Error::other("no addresses for UDP target");
    for dst in ips {
        let socket = async {
            let s = UdpSocket::bind(if dst.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await?;
            s.connect(dst).await?;
            Ok::<_, io::Error>(s)
        }
        .await;
        match socket {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

// Wind's default TCP direct outbound picks a single IP before connecting.
// Keep Wind's relay semantics and use the same IPv6-first attempts as HY2.
pub(super) struct TuicDirect(pub(super) wind_base::direct::DirectOutbound);
#[async_trait::async_trait]
impl Outbound for TuicDirect {
    async fn handle_tcp(
        &self,
        ctx: FlowContext,
        mut stream: Box<dyn wind_core::tcp::AbstractTcpStream + 'static>,
    ) -> eyre::Result<()> {
        let (host, port) = match ctx.target {
            TargetAddr::Domain(h, p) => (h, p),
            TargetAddr::IPv4(a, p) => (a.to_string(), p),
            TargetAddr::IPv6(a, p) => (a.to_string(), p),
        };
        let mut remote = timeout(sb_h2::DIAL, tcp(&host, port)).await??;
        let (_, _, error) =
            wind_core::io::copy_bidirectional(&mut stream, &mut remote, sb_h2::DIAL).await;
        let _ = remote.shutdown().await;
        if let Some(err) = error {
            return Err(eyre::eyre!("TUIC target relay: {err}"));
        }
        Ok(())
    }
    async fn handle_udp(
        &self,
        ctx: FlowContext,
        udp: wind_core::udp::UdpStream,
    ) -> eyre::Result<()> {
        self.0.handle_udp(ctx, udp).await
    }
}
pub(super) struct UdpResolver(pub(super) SystemResolver);
impl Resolver for UdpResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = eyre::Result<IpAddr>> + Send + 'a>> {
        Box::pin(async move {
            let ips = self.0.resolve_all(host).await?;
            let v4 = ips.iter().copied().find(IpAddr::is_ipv4);
            ips.into_iter()
                .find(|ip| ip.is_ipv6() && (v4.is_none() || clash_lib::sb_udp_route(*ip)))
                .or(v4)
                .ok_or_else(|| eyre::eyre!("no address for UDP target"))
        })
    }
    fn resolve_all<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = eyre::Result<Vec<IpAddr>>> + Send + 'a>> {
        self.0.resolve_all(host)
    }
}
