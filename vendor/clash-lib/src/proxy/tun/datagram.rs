use crate::{
    app::{
        dispatcher::Dispatcher, dns::ThreadSafeDNSResolver, net::OutboundInterface,
    },
    common::socket_mark::SocketMark,
    config::config::TunDnsHijack,
    proxy::{
        datagram::{ChannelDatagram, UdpPacket},
        dns_hijack::DnsHijacker,
    },
    session::{Network, Session, Type},
};
use std::{
    io::ErrorKind,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

// Per handler, with no timer or work on successful writes. DNS writers run
// concurrently; only the first drop in a reporting interval emits a warning.
struct QueueDrops {
    queue: &'static str,
    start: Instant,
    total: AtomicU64,
    report_at: AtomicU64,
}

impl QueueDrops {
    fn new(queue: &'static str) -> Self {
        Self {
            queue,
            start: Instant::now(),
            total: AtomicU64::new(0),
            report_at: AtomicU64::new(0),
        }
    }

    fn record(&self) {
        let total = self.total.fetch_add(1, Ordering::Relaxed) + 1;
        let now = self.start.elapsed().as_secs();
        let next = self.report_at.load(Ordering::Relaxed);
        if now >= next
            && self.report_at.compare_exchange(
                next, now + 30, Ordering::Relaxed, Ordering::Relaxed,
            ).is_ok()
        {
            warn!(queue = self.queue, total, "TUN datagram queue full, dropping packets");
        }
    }
}

impl Drop for QueueDrops {
    fn drop(&mut self) {
        let total = *self.total.get_mut();
        if total > 0 {
            debug!(queue = self.queue, total, "TUN datagrams dropped during session");
        }
    }
}

pub(crate) async fn handle_inbound_datagram(
    socket: watfaq_netstack::UdpSocket,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    interface: Option<OutboundInterface>,
    so_mark: Option<SocketMark>,
    dns_hijack: TunDnsHijack,
) {
    // In interception mode leave headroom for short ordinary UDP bursts
    // before the dispatcher gets its next turn. Keep the reply bound intact.
    let request_capacity = if dns_hijack.is_enabled() { 256 } else { 32 };
    let (requests, incoming) = mpsc::channel(request_capacity);
    let (outgoing, replies) = mpsc::channel(32);
    let udp_stream = ChannelDatagram::new(outgoing, incoming);

    let sess = Session {
        network: Network::Udp,
        typ: Type::Tun,
        iface: interface.inspect(|x| {
            debug!("selecting outbound interface: {:?} for tun UDP traffic", x);
        }),
        so_mark,
        ..Default::default()
    };

    let session = dispatcher.datagram_session(sess, Box::new(udp_stream), None);
    let forward = forward_datagrams(socket, resolver, dns_hijack, requests, replies);

    debug!("tun UDP ready");

    tokio::select! {
        () = session => {}
        () = forward => {}
    }
}

async fn forward_datagrams(
    socket: watfaq_netstack::UdpSocket,
    resolver: ThreadSafeDNSResolver,
    dns_hijack: TunDnsHijack,
    requests: mpsc::Sender<UdpPacket>,
    mut replies: mpsc::Receiver<UdpPacket>,
) {
    let dns_writer = socket.dns_reply_writer();
    let (mut reader, mut writer) = socket.split();

    // dispatcher -> tun
    let to_tun = async move {
        let drops = QueueDrops::new("udp-replies");
        while let Some(pkt) = replies.recv().await {
            trace!("tun <- dispatcher: {:?}", pkt);
            if let Err(e) = writer
                .send(
                    (
                        pkt.data,
                        pkt.src_addr.must_into_socket_addr(),
                        pkt.dst_addr.must_into_socket_addr(),
                    )
                        .into(),
                )
                .await
            {
                match e.kind() {
                    ErrorKind::WouldBlock => drops.record(),
                    ErrorKind::BrokenPipe => break,
                    _ => warn!("failed to send udp packet to netstack: {}", e),
                }
            }
        }
    };

    // tun -> dispatcher
    let from_tun = async move {
        let mut dns = DnsHijacker::new(resolver);
        let dns_drops = Arc::new(QueueDrops::new("dns-replies"));
        let drops = QueueDrops::new("udp-requests");
        while let Some(watfaq_netstack::UdpPacket {
            data,
            local_addr,
            remote_addr,
        }) = reader.recv().await
        {
            if remote_addr.ip().is_multicast() {
                continue;
            }

            if dns_hijack.matches(remote_addr, Network::Udp) {
                trace!("tun dns hijack: {local_addr} -> {remote_addr}");
                let mut dns_writer = dns_writer.clone();
                let dns_drops = dns_drops.clone();
                dns.spawn(data.into_bytes(), move |reply| async move {
                    if let Err(e) = dns_writer
                        .send((reply, remote_addr, local_addr).into())
                        .await
                    {
                        match e.kind() {
                            ErrorKind::WouldBlock => dns_drops.record(),
                            ErrorKind::BrokenPipe => {}
                            _ => warn!("failed to return TUN DNS response: {e}"),
                        }
                    }
                });
                continue;
            }

            // Waiting for the dispatcher here would also hold up DNS queries
            // behind this datagram. Reserve before copying the payload.
            let permit = if dns_hijack.is_enabled() {
                match requests.try_reserve() {
                    Ok(permit) => permit,
                    Err(mpsc::error::TrySendError::Full(())) => {
                        drops.record();
                        continue;
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => break,
                }
            } else {
                let Ok(permit) = requests.reserve().await else { break };
                permit
            };
            let pkt = UdpPacket {
                data: data.data().into(),
                src_addr: local_addr.into(),
                dst_addr: remote_addr.into(),
                inbound_user: None,
            };

            trace!("tun -> dispatcher: {:?}", pkt);

            permit.send(pkt);
        }
    };

    tokio::select! {
        () = to_tun => {}
        () = from_tun => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, proxy::utils::test_utils::noop::NoopResolver};
    use futures::{SinkExt, StreamExt};
    use std::{net::SocketAddr, time::Duration};

    #[tokio::test]
    async fn full_dispatcher_does_not_block_a_later_intercepted_query() {
        // A non-standard, explicitly configured target exercises the actual
        // interception decision rather than a hard-coded port check.
        let (stack, _tcp, socket) = watfaq_netstack::NetStack::new();
        let (mut sink, mut output) = stack.split();
        let (requests, mut pending) = mpsc::channel(1);
        requests.try_send(UdpPacket::default()).unwrap();
        let (_producer, replies) = mpsc::channel(1);
        let client: SocketAddr = "192.0.2.1:55000".parse().unwrap();
        let server: SocketAddr = "192.0.2.2:5354".parse().unwrap();
        let target = TunDnsHijack::Destinations(vec![server].into());
        let forward = forward_datagrams(
            socket, Arc::new(NoopResolver), target, requests, replies,
        );

        // Generate real IP/UDP frames with the same codec the stack uses.
        let (tx, mut frames) = mpsc::channel(1);
        let input = watfaq_netstack::UdpSocket::new(mpsc::unbounded_channel().1, tx);
        let (_read, mut send) = input.split();
        let query = b"\x13\x57\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x1c\x00\x01";
        for dst in ["192.0.2.2:53".parse().unwrap(), server] {
            send.send((query.to_vec(), client, dst).into()).await.unwrap();
            sink.send(frames.recv().await.unwrap()).await.unwrap();
        }

        tokio::select! {
            () = forward => panic!("forwarder exited before DNS response"),
            response = tokio::time::timeout(Duration::from_secs(2), output.next()) => {
                let frame = response.unwrap().unwrap().unwrap();
                let data = frame.data();
                assert_eq!(&data[20..22], &server.port().to_be_bytes());
                assert_eq!(&data[22..24], &client.port().to_be_bytes());
                assert_eq!(&data[28..30], &query[..2]);
                assert_ne!(data[30] & 0x80, 0);
                assert!(pending.try_recv().unwrap().data.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn dropping_udp_handler_releases_dns_worker_with_netstack_still_open() {
        crate::setup_default_crypto_provider();
        let cwd = tempfile::tempdir().unwrap();
        let config = Config::Str("{}".into()).try_parse().unwrap();
        let components =
            crate::create_components(cwd.path().into(), "cache.db", config, None)
                .await
                .unwrap();
        let (_stack, _tcp, udp) = watfaq_netstack::NetStack::new();
        let resolver: ThreadSafeDNSResolver = Arc::new(NoopResolver);
        let worker = Arc::downgrade(&resolver);
        let mut handler = Box::pin(handle_inbound_datagram(
            udp,
            components.dispatcher,
            resolver,
            None,
            None,
            TunDnsHijack::Udp53,
        ));
        assert!(futures::poll!(&mut handler).is_pending());
        drop(handler);
        assert!(worker.upgrade().is_none());
    }
}
