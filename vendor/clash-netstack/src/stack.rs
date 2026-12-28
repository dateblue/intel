use bytes::Bytes;
use futures::Stream;
use log::debug;
use smoltcp::wire::IpProtocol;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::sync::mpsc;

use crate::{
    UdpSocket, debug::trace_ip_packet, packet::IpPacket, tcp_listener::TcpListener,
};

// Room for one full set of outstanding locally resolved DNS requests. Only
// the hijack handler gets this sender, never a port-based classification.
const DNS_REPLY_CAPACITY: usize = 256;

/// Thin `Stream` wrapper around a bounded `mpsc::Receiver`.
struct ReceiverStream(mpsc::Receiver<Packet>);

impl Stream for ReceiverStream {
    type Item = Packet;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// IO of the stack:
/// Sink to the stack with any IP packets
/// it will be demultiplexed to the correct protocol handler and each handler
/// will process the packets accordingly and write back to the stack Stream
/// Application can Stream the packets from the stack
pub struct NetStack {
    // where the packets get into UDP Stack
    udp_inbound: mpsc::UnboundedSender<Packet>,
    // inject TCP packets into the stack
    // where the packets get into TCP Stack
    tcp_inbound: mpsc::UnboundedSender<Packet>,

    // outside poll this to receive packets from the stack
    tcp_outbound: mpsc::Receiver<Packet>,
    udp_outbound: mpsc::Receiver<Packet>,
    dns_outbound: mpsc::Receiver<Packet>,
}

pub struct Packet {
    data: Bytes,
}

impl Packet {
    pub fn new(data: impl Into<Bytes>) -> Self {
        Packet { data: data.into() }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn into_bytes(self) -> Bytes {
        self.data
    }
}

impl<T> From<T> for Packet
where
    T: Into<Bytes>,
{
    fn from(data: T) -> Self {
        Packet::new(data)
    }
}

impl NetStack {
    /// Returns the NetStack instance, a TcpListener and a UdpSocket
    pub fn new() -> (
        Self,
        crate::tcp_listener::TcpListener,
        crate::udp_socket::UdpSocket,
    ) {
        Self::with_tcp_tx_capacity(4096)
    }

    /// Like [`NetStack::new`] with a custom bound on queued outbound TCP
    /// packets. Exposed for tests that exercise TUN-side backpressure.
    #[doc(hidden)]
    pub fn with_tcp_tx_capacity(
        tcp_tx_capacity: usize,
    ) -> (
        Self,
        crate::tcp_listener::TcpListener,
        crate::udp_socket::UdpSocket,
    ) {
        Self::configured(tcp_tx_capacity, 1500)
    }

    /// Use the virtual interface MTU, independent of the outer transport.
    pub fn with_mtu(mtu: u16) -> (Self, TcpListener, UdpSocket) {
        Self::configured(4096, mtu.clamp(1280, 9000))
    }

    fn configured(tcp_tx_capacity: usize, mtu: u16) -> (Self, TcpListener, UdpSocket) {
        let (tcp_packet_sender, tcp_packet_receiver) =
            mpsc::channel::<Packet>(tcp_tx_capacity);
        // UDP uses a separate bounded channel.  UDP is inherently lossy so
        // drop-on-full (via try_send) is correct; the bound prevents unbounded
        // memory growth if a remote floods responses faster than the consumer
        // can drain them.
        let (udp_packet_sender, udp_packet_receiver) = mpsc::channel::<Packet>(4096);
        let (dns_sender, dns_outbound) = mpsc::channel(DNS_REPLY_CAPACITY);

        let (udp_inbound_app, udp_outbound_stack) =
            mpsc::unbounded_channel::<Packet>();

        // this UdpSocket is essentially an Iface for UDP but much simpler as it
        // only does packets forwarding
        let udp_socket =
            UdpSocket::with_dns(udp_outbound_stack, udp_packet_sender, dns_sender);
        let (tcp_inbound_app, tcp_outbound_stack) =
            mpsc::unbounded_channel::<Packet>();
        let tcp_listener = TcpListener::with_mtu(tcp_outbound_stack, tcp_packet_sender, mtu);

        let stack = NetStack {
            udp_inbound: udp_inbound_app,
            tcp_inbound: tcp_inbound_app,
            tcp_outbound: tcp_packet_receiver,
            udp_outbound: udp_packet_receiver,
            dns_outbound,
        };

        (stack, tcp_listener, udp_socket)
    }

    pub fn split(self) -> (StackSplitSink, StackSplitStream) {
        (
            StackSplitSink::new(self.udp_inbound, self.tcp_inbound),
            StackSplitStream::with_dns(
                self.tcp_outbound,
                self.udp_outbound,
                self.dns_outbound,
            ),
        )
    }
}

pub struct StackSplitSink {
    udp_inbound: mpsc::UnboundedSender<Packet>,
    tcp_inbound: mpsc::UnboundedSender<Packet>,

    packet_container: Option<(Packet, IpProtocol)>,
}
impl StackSplitSink {
    pub fn new(
        udp_inbound: mpsc::UnboundedSender<Packet>,
        tcp_inbound: mpsc::UnboundedSender<Packet>,
    ) -> Self {
        Self {
            udp_inbound,
            tcp_inbound,
            packet_container: None,
        }
    }
}
impl futures::Sink<Packet> for StackSplitSink {
    type Error = std::io::Error;

    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        // Both inbound channels are unbounded, so flushing never waits.
        self.poll_flush(cx)
    }

    fn start_send(
        mut self: std::pin::Pin<&mut Self>,
        item: Packet,
    ) -> Result<(), Self::Error> {
        if item.data().is_empty() {
            return Ok(());
        }

        // One bad packet must not end the stream of good ones.
        let Ok(packet) = IpPacket::new_checked(item.data()) else {
            debug!("dropping invalid IP packet");
            return Ok(());
        };

        let protocol = packet.protocol();
        // Reject discovery traffic before queueing or allocating a transport
        // session. Keep ICMPv6, including neighbor discovery, on its own path.
        if matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
            let dst = packet.dst_addr();
            if dst.is_multicast() || dst == std::net::IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
                return Ok(());
            }
        }
        trace_ip_packet("tun inbound packet", item.data());
        if matches!(
            protocol,
            IpProtocol::Tcp
                | IpProtocol::Udp
                | IpProtocol::Icmp
                | IpProtocol::Icmpv6
        ) {
            self.packet_container.replace((item, protocol));
        } else {
            debug!("tun IP packet ignored (protocol: {protocol:?})");
        }

        Ok(())
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        let (item, proto) = match self.packet_container.take() {
            Some(val) => val,
            None => return std::task::Poll::Ready(Ok(())),
        };

        match proto {
            IpProtocol::Udp => {
                // The UDP socket is gone for good; drop the packet.
                if let Err(e) = self.udp_inbound.send(item) {
                    debug!("Failed to send UDP packet: {e}");
                }
            }
            IpProtocol::Tcp | IpProtocol::Icmp | IpProtocol::Icmpv6 => {
                self.tcp_inbound.send(item).map_err(|e| {
                    debug!("Failed to send TCP packet: {e}");
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)
                })?;
            }
            _ => {
                debug!("Unsupported protocol for packet: {proto:?}");
            }
        }
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }
}

pub struct StackSplitStream {
    inner: futures::stream::Select<
        ReceiverStream,
        futures::stream::Select<ReceiverStream, ReceiverStream>,
    >,
}
impl StackSplitStream {
    pub fn new(
        tcp_outbound: mpsc::Receiver<Packet>,
        udp_outbound: mpsc::Receiver<Packet>,
    ) -> Self {
        // Standalone two-channel callers have no reserved DNS producer.
        Self::with_dns(tcp_outbound, udp_outbound, mpsc::channel(1).1)
    }

    fn with_dns(
        tcp_outbound: mpsc::Receiver<Packet>,
        udp_outbound: mpsc::Receiver<Packet>,
        dns_outbound: mpsc::Receiver<Packet>,
    ) -> Self {
        // Both selects are work-conserving round robins. Under continuous
        // contention TCP keeps half the turns; DNS and other UDP split the
        // datagram half. An idle or closed class never holds up the others.
        Self {
            inner: futures::stream::select(
                ReceiverStream(tcp_outbound),
                futures::stream::select(
                    ReceiverStream(dns_outbound),
                    ReceiverStream(udp_outbound),
                ),
            ),
        }
    }
}
impl futures::Stream for StackSplitStream {
    type Item = std::io::Result<Packet>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use futures::StreamExt;
        self.inner.poll_next_unpin(cx).map(|opt| {
            opt.map(|packet| {
                trace_ip_packet("tun reply packet", packet.data());
                Ok(packet)
            })
        })
    }
}

#[cfg(test)]
mod reply_tests {
    use super::*;
    use futures::StreamExt;
    use std::{io::ErrorKind, net::SocketAddr};

    #[tokio::test]
    async fn reserved_dns_replies_survive_full_udp_and_report_own_overflow() {
        for v6 in [false, true] {
            let (stack, _tcp, socket) = NetStack::new();
            let udp_capacity = stack.udp_outbound.max_capacity();
            let mut dns = socket.dns_reply_writer();
            let (_reader, mut udp) = socket.split();
            let local: SocketAddr = if v6 {
                "[2001:db8::1]:50000"
            } else {
                "192.0.2.1:50000"
            }.parse().unwrap();
            let remote: SocketAddr = if v6 {
                "[2001:db8::2]:53"
            } else {
                "192.0.2.2:53"
            }.parse().unwrap();
            // Even source port 53 has no priority on the forwarding path.
            let data = || (vec![1], remote, local).into();
            let answer = || (vec![2], remote, local).into();
            for _ in 0..udp_capacity {
                udp.send(data()).await.unwrap();
            }
            assert_eq!(udp.send(data()).await.unwrap_err().kind(), ErrorKind::WouldBlock);
            for _ in 0..DNS_REPLY_CAPACITY {
                dns.send(answer()).await.unwrap();
            }
            assert_eq!(dns.send(answer()).await.unwrap_err().kind(), ErrorKind::WouldBlock);
            let (_sink, mut stream) = stack.split();
            for expected in [2, 1, 2, 1] {
                let reply = stream.next().await.unwrap().unwrap();
                assert_eq!(reply.data().last(), Some(&expected));
            }
            // Both classes can resume immediately when the consumer drains.
            dns.send(answer()).await.unwrap();
            udp.send(data()).await.unwrap();
            drop(stream);
            assert_eq!(dns.send(answer()).await.unwrap_err().kind(), ErrorKind::BrokenPipe);
            assert_eq!(udp.send(data()).await.unwrap_err().kind(), ErrorKind::BrokenPipe);
        }
    }

    #[tokio::test]
    async fn all_busy_replies_keep_tcp_share_and_drain_after_close() {
        let (tcp, tcp_rx) = mpsc::channel(4);
        let (udp, udp_rx) = mpsc::channel(2);
        let (dns, dns_rx) = mpsc::channel(3);
        for (tx, byte, count) in [(&tcp, 6u8, 4), (&udp, 17, 2), (&dns, 53, 3)] {
            for _ in 0..count {
                tx.try_send(Packet::new(vec![byte])).unwrap();
            }
        }
        drop((tcp, udp, dns));
        let mut stream = StackSplitStream::with_dns(tcp_rx, udp_rx, dns_rx);
        let mut order = Vec::new();
        while let Some(next) = stream.next().await {
            order.push(next.unwrap().data()[0]);
        }
        assert_eq!(order, [6, 53, 6, 17, 6, 53, 6, 17, 53]);
    }
}

#[cfg(test)]
mod ingress_tests {
    use super::*;
    use futures::SinkExt;
    use std::net::IpAddr;

    fn packet(dst: &str, protocol: u8) -> Packet {
        let mut ip = match dst.parse::<IpAddr>().unwrap() {
            IpAddr::V4(addr) => {
                let mut bytes = vec![0u8; 28];
                bytes[0] = 0x45;
                bytes[3] = 28;
                bytes[9] = protocol;
                bytes[16..20].copy_from_slice(&addr.octets());
                bytes
            }
            IpAddr::V6(addr) => {
                let mut bytes = vec![0u8; 48];
                bytes[0] = 0x60;
                bytes[5] = 8;
                bytes[6] = protocol;
                bytes[24..40].copy_from_slice(&addr.octets());
                bytes
            }
        };
        let last = ip.len() - 1;
        ip[last - 2] = 8;
        Packet::new(ip)
    }

    #[tokio::test]
    async fn skip_discovery_before_creating_tcp_or_udp_sessions() {
        let (u, mut udp) = mpsc::unbounded_channel();
        let (t, mut tcp) = mpsc::unbounded_channel();
        let mut input = StackSplitSink::new(u, t);
        for addr in ["224.0.0.251", "239.255.255.250", "255.255.255.255", "ff02::fb", "ff05::c"] {
            for proto in [6, 17] {
                input.send(packet(addr, proto)).await.unwrap();
            }
        }
        assert!(tcp.try_recv().is_err() && udp.try_recv().is_err());
        for addr in ["192.168.10.2", "28.0.0.48", "fd00::1", "2001:db8::2"] {
            input.send(packet(addr, 17)).await.unwrap();
            input.send(packet(addr, 6)).await.unwrap();
            assert!(udp.try_recv().is_ok() && tcp.try_recv().is_ok());
        }
        input.send(packet("ff02::1", 58)).await.unwrap();
        assert!(tcp.try_recv().is_ok());
    }
}

#[cfg(test)]
mod mtu_tests {
    use super::*;
    use etherparse::{PacketBuilder, TcpOptionElement};
    use futures::{SinkExt,StreamExt};
    use smoltcp::wire::TcpPacket;
    use std::net::Ipv6Addr;

    #[tokio::test]
    async fn local_tcp_mss_in_syn_ack() {
        for v6 in [false, true] {
            for mtu in [1280u16, 1400, 1500, 9000] {
                let peer_mtu = 1500u16;
                let (stack, _tcp, _udp) = NetStack::with_mtu(mtu);
                let (mut writer, mut reader) = stack.split();
                let overhead = if v6 {60} else {40};
                let ip = if v6 {
                    PacketBuilder::ipv6(
                        "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
                        "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets(), 64)
                } else {
                    PacketBuilder::ipv4([192,0,2,1], [192,0,2,2], 64)
                };
                let syn = ip.tcp(50000, 443, 1234, 65535).syn()
                    .options(&[TcpOptionElement::MaximumSegmentSize(peer_mtu-overhead)]).unwrap();
                let mut buf = Vec::new();
                syn.write(&mut buf,&[]).unwrap();
                writer.send(Packet::new(buf)).await.unwrap();
                let pkt = tokio::time::timeout(std::time::Duration::from_secs(2),
                    reader.next()).await.unwrap().unwrap().unwrap();
                let tcp = TcpPacket::new_checked(&pkt.data()[if v6 {40} else {20}..]).unwrap();
                assert!(tcp.syn() && tcp.ack());
                let got = tcp.options_summary().unwrap().max_segment_size.unwrap();
                eprintln!("v6={v6} peer_SYN_MSS={} local_SYN_ACK_MSS={got}",peer_mtu-overhead);
                assert_eq!(got,mtu-overhead);
            }
        }
    }
}


#[cfg(test)]
#[test]
fn reassemble_sixteen_disjoint_ranges() {
    let mut a = smoltcp::storage::Assembler::new();
    for i in 0..16 {
        assert_eq!(a.add_then_remove_front(1200 * (2*i+1), 1200), Ok(0));
    }
    for _ in 0..16 {
        assert_eq!(a.add_then_remove_front(0, 1200), Ok(2400));
    }
    assert!(a.is_empty());
}
