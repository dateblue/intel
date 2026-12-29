use crate::{
    Packet, device::NetstackDevice, kick::StackKick, packet::IpPacket,
    ring_buffer::LockFreeRingBuffer, tcp_close_state::TcpCloseState, tcp_stream::TcpStream,
};
use bytes::{Buf, BytesMut};
use futures::task::AtomicWaker;
use log::{error, trace, warn};
use smoltcp::{
    iface::{Interface, SocketHandle},
    socket::tcp,
    wire::{IpProtocol, TcpPacket},
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::mpsc;

const DEFAULT_TCP_SEND_BUFFER_SIZE: u32 = 256 * 1024; // 256 KiB
const DEFAULT_TCP_RECV_BUFFER_SIZE: u32 = 256 * 1024; // 256 KiB
/// How long a new socket may wait in Listen for its SYN to be processed.
const LISTEN_GRACE: Duration = Duration::from_secs(10);
/// How often the stack still polls while waiting for room in a full
/// outbound channel, so smoltcp timers keep running.
const TX_FULL_MAINTENANCE: Duration = Duration::from_millis(250);

/// Time-to-live for SYN tracker entries. Duplicates within this window are
/// suppressed to prevent the same SYN from creating multiple smoltcp sockets.
const SYN_TRACK_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Maximum tracked half-open SYN entries. Bounds memory under a SYN flood
/// (~100 bytes/entry → ~1 MiB at 10 000).
const SYN_TRACK_MAX: usize = 10_000;

/// A smoltcp TCP socket configured for a netstack connection (not yet
/// listening).
fn new_tcp_socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; DEFAULT_TCP_RECV_BUFFER_SIZE as usize]),
        tcp::SocketBuffer::new(vec![0u8; DEFAULT_TCP_SEND_BUFFER_SIZE as usize]),
    );
    socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(28)));
    socket.set_timeout(Some(smoltcp::time::Duration::from_secs(
        if cfg!(target_os = "linux") { 7200 } else { 60 },
    )));
    socket.set_ack_delay(Some(Duration::from_millis(10).into()));
    socket.set_nagle_enabled(false);
    // The vendored socket constructor already owns its BBRv3 state.
    // Both the initial SYN and the re-listen path use this factory.
    debug_assert_eq!(socket.congestion_control(), tcp::CongestionControl::Bbr3);
    socket
}

/// How long an aborted socket may wait for its RST to be sent (the TUN
/// side may be backpressured) before it is dropped anyway.
const RST_FLUSH_LIMIT: Duration = Duration::from_secs(1);

/// A socket created for a SYN, handed to the stack task to register.
type NewSocket = (tcp::Socket<'static>, Arc<TcpStreamHandle>);

// Schedule only the copies between the proxy's rings and the local TCP
// sockets. The interface still processes ACKs, timers and control packets.
// A quiet or new flow gets an early turn, but every runnable flow gets a
// turn on every pass. Limits are independent in the two directions.
const COPY_QUANTUM: usize = 64 * 1024;
const DECAY_MS: u64 = 64;

struct Registered {
    stream: Arc<TcpStreamHandle>,
    recent: usize,
    tick: u64,
}

impl Registered {
    fn new(stream: Arc<TcpStreamHandle>) -> Self {
        Self {
            stream,
            recent: 0,
            tick: 0,
        }
    }

    fn light(&mut self, tick: u64) -> bool {
        // Lazy decay on a monotonic clock. A bulk transfer can regain
        // priority after an idle gap without a timer or per-packet work.
        let periods = tick.saturating_sub(self.tick);
        self.recent >>= periods.min(usize::BITS as u64 - 1);
        self.tick = tick;
        self.recent < COPY_QUANTUM / 2
    }

    fn account(&mut self, bytes: usize) {
        self.recent = (self.recent + bytes).min(4 * COPY_QUANTUM);
    }

    fn runnable(&self, socket: &tcp::Socket<'_>, tail: bool) -> bool {
        ((tail || socket.can_recv()) && !self.stream.recv_buffer.is_full())
            || (socket.can_send() && !self.stream.send_buffer.is_empty())
    }

    /// True only if this turn stopped for its byte limit with local work
    /// still runnable. A full ring or socket needs an app kick or an ACK.
    fn copy_turn(
        &mut self,
        socket: &mut tcp::Socket<'_>,
        handle: SocketHandle,
        tails: &mut HashMap<SocketHandle, BytesMut>,
        limit: usize,
    ) -> bool {
        let rx = &self.stream.recv_buffer;
        let mut read = 0;
        // Stashed bytes predate any bytes still in the socket.
        if let Some(tail) = tails.get_mut(&handle) {
            read = rx.enqueue_slice(&tail[..tail.len().min(limit)]);
            if read == tail.len() {
                tails.remove(&handle);
            } else if read > 0 {
                // Advancing is O(1) even if the reader only frees one byte.
                tail.advance(read);
            }
        }
        while read < limit && socket.can_recv() && !rx.is_full() && !tails.contains_key(&handle) {
            match socket.recv(|b| {
                let n = rx.enqueue_slice(&b[..b.len().min(limit - read)]);
                (n, n)
            }) {
                Ok(0) | Err(_) => break,
                Ok(n) => read += n,
            }
        }
        if read > 0 {
            self.stream.recv_waker.wake();
        }

        let tx = &self.stream.send_buffer;
        let mut written = 0;
        while written < limit && socket.can_send() && !tx.is_empty() {
            match socket.send(|b| {
                let len = b.len().min(limit - written);
                let n = tx.dequeue_slice(&mut b[..len]);
                (n, n)
            }) {
                Ok(0) | Err(_) => break,
                Ok(n) => written += n,
            }
        }
        if written > 0 {
            self.stream.send_waker.wake();
        }
        let more =
            (read == limit && !rx.is_full() && (socket.can_recv() || tails.contains_key(&handle)))
                || (written == limit && socket.can_send() && !tx.is_empty());
        self.account(read + written);
        more
    }
}

#[derive(Default)]
struct Ready {
    light: Vec<SocketHandle>,
    bulk: Vec<SocketHandle>,
    turn: usize,
}

impl Ready {
    fn push(&mut self, handle: SocketHandle, light: bool) {
        if light {
            self.light.push(handle);
        } else {
            self.bulk.push(handle);
        }
    }

    fn round(&mut self) -> impl Iterator<Item = (SocketHandle, usize)> + '_ {
        // Count runnable flows, not open connections. A lone active flow
        // keeps the original full-rate drain even with many idle peers.
        let limit = if self.light.len() + self.bulk.len() > 1 {
            for group in [&mut self.light, &mut self.bulk] {
                if group.len() > 1 {
                    let offset = self.turn % group.len();
                    group.rotate_left(offset);
                }
            }
            self.turn = self.turn.wrapping_add(1);
            COPY_QUANTUM
        } else {
            usize::MAX
        };
        self.light
            .drain(..)
            .chain(self.bulk.drain(..))
            .map(move |h| (h, limit))
    }
}

pub(crate) struct TcpStreamHandle {
    pub(crate) recv_buffer: LockFreeRingBuffer,
    pub(crate) recv_waker: AtomicWaker,
    pub(crate) send_buffer: LockFreeRingBuffer,
    pub(crate) send_waker: AtomicWaker,

    /// Read/write half-close and teardown flags shared with `TcpStream`.
    pub(crate) close: TcpCloseState,

    /// The client whose SYN created this stream.
    pub(crate) peer: SocketAddr,
    /// The destination that SYN was addressed to.
    pub(crate) dst: SocketAddr,
}

impl TcpStreamHandle {
    pub fn new(peer: SocketAddr, dst: SocketAddr) -> Self {
        Self {
            peer,
            dst,
            recv_buffer: LockFreeRingBuffer::new(DEFAULT_TCP_RECV_BUFFER_SIZE as usize),
            recv_waker: AtomicWaker::new(),
            send_buffer: LockFreeRingBuffer::new(DEFAULT_TCP_SEND_BUFFER_SIZE as usize),
            send_waker: AtomicWaker::new(),
            close: TcpCloseState::new(),
        }
    }
}

impl Drop for TcpStreamHandle {
    fn drop(&mut self) {
        trace!("TcpStreamHandle dropped");
    }
}

pub struct TcpListener {
    socket_stream: mpsc::UnboundedReceiver<TcpStream>,

    task_handle: tokio::task::JoinHandle<()>,
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        trace!("TcpListener dropped");
        self.task_handle.abort();
    }
}

impl TcpListener {
    pub fn new(inbound: mpsc::UnboundedReceiver<Packet>, outbound: mpsc::Sender<Packet>) -> Self {
        Self::with_mtu(inbound, outbound, 1500)
    }

    pub(crate) fn with_mtu(
        inbound: mpsc::UnboundedReceiver<Packet>,
        outbound: mpsc::Sender<Packet>,
        mtu: u16,
    ) -> Self {
        let (new_socket_tx, new_socket_rx) = mpsc::unbounded_channel();
        let kick = Arc::new(StackKick::default());

        let mut config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut device = NetstackDevice::with_mtu(outbound, mtu);
        let mut iface = smoltcp::iface::Interface::new(
            config,
            &mut device,
            smoltcp::time::Instant::from_micros(0),
        );
        iface.set_any_ip(true);
        iface.update_ip_addrs(|ip_addrs| {
            let _ = ip_addrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::Ipv4Address::new(10, 0, 0, 1).into(),
                24,
            ));
            let _ = ip_addrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::Ipv6Address::new(0x0, 0xfac, 0, 0, 0, 0, 0, 1).into(),
                64,
            ));
        });

        iface
            .routes_mut()
            .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1))
            .expect("Failed to add default IPv4 route");
        iface
            .routes_mut()
            .add_default_ipv6_route(smoltcp::wire::Ipv6Address::new(
                0x0, 0xfac, 0, 0, 0, 0, 0, 1,
            ))
            .expect("Failed to add default IPv6 route");

        let (socket_stream_emitter, socket_stream) = mpsc::unbounded_channel::<TcpStream>();

        let task_handle = tokio::spawn(async move {
            let rv = tokio::select! {
                biased;
                rv = Self::poll_packets(inbound, device.create_injector(), new_socket_tx, kick.clone(), socket_stream_emitter) => rv,
                rv = Self::poll_sockets(&mut iface, &mut device, new_socket_rx, &kick) => rv,
            };
            if let Err(e) = rv {
                error!("Error in TCP listener: {e}");
            }
        });

        TcpListener {
            socket_stream,
            task_handle,
        }
    }

    async fn poll_packets(
        mut inbound: mpsc::UnboundedReceiver<Packet>,
        device_injector: mpsc::UnboundedSender<Packet>,
        new_socket_tx: mpsc::UnboundedSender<NewSocket>,
        kick: Arc<StackKick>,
        tcp_stream_emitter: mpsc::UnboundedSender<TcpStream>,
    ) -> std::io::Result<()> {
        let mut packet_buf = Vec::with_capacity(32);
        let mut syn_tracker: HashMap<(SocketAddr, SocketAddr), std::time::Instant> = HashMap::new();
        let mut last_prune_time = std::time::Instant::now();

        while let n = inbound.recv_many(&mut packet_buf, 32).await
            && n > 0
        {
            let now = std::time::Instant::now();
            if now.duration_since(last_prune_time) > SYN_TRACK_TTL {
                syn_tracker.retain(|_, time| now.duration_since(*time) < SYN_TRACK_TTL);
                last_prune_time = now;
            }

            trace!("Received {n} packets from inbound channel");
            let mut injected = false;
            for frame in packet_buf.drain(..) {
                let packet = match IpPacket::new_checked(frame.data()) {
                    Ok(packet) => packet,
                    Err(err) => {
                        warn!("Invalid packet: {err}");
                        continue;
                    }
                };

                // Specially handle icmp packet by TCP interface.
                if matches!(packet.protocol(), IpProtocol::Icmp | IpProtocol::Icmpv6) {
                    match device_injector.send(frame) {
                        Ok(_) => injected = true,
                        Err(err) => warn!("Failed to send packet to device: {err}"),
                    }
                    continue;
                }

                let src_ip = packet.src_addr();
                let dst_ip = packet.dst_addr();
                let payload = packet.payload();

                let packet = match TcpPacket::new_checked(payload) {
                    Ok(p) => p,
                    Err(err) => {
                        error!(
                            "invalid TCP err: {err}, src_ip: {src_ip}, dst_ip: \
                             {dst_ip}, payload: {payload:?}"
                        );
                        continue;
                    }
                };
                let src_port = packet.src_port();
                let dst_port = packet.dst_port();

                let src_addr = SocketAddr::new(src_ip, src_port);
                let dst_addr = SocketAddr::new(dst_ip, dst_port);

                if packet.syn() && !packet.ack() {
                    let conn_tuple = (src_addr, dst_addr);

                    if let Some(time) = syn_tracker.get_mut(&conn_tuple)
                        && now.duration_since(*time) < SYN_TRACK_TTL
                    {
                        // Refresh timestamp so the entry doesn't expire
                        // while the connection is still retransmitting SYNs.
                        *time = now;
                        device_injector.send(frame).map_err(|e| {
                            error!("Failed to inject retransmitted SYN packet: {e}");
                            std::io::Error::other("Failed to inject retransmitted SYN packet")
                        })?;
                        injected = true;
                        continue;
                    }

                    if syn_tracker.len() >= SYN_TRACK_MAX {
                        continue;
                    }

                    let mut socket = new_tcp_socket();
                    if let Err(err) = socket.listen(dst_addr) {
                        error!("listen error: {err:?}");
                        continue;
                    }

                    // Track after listen() succeeds so a failed listen
                    // doesn't block future SYNs for the same tuple.
                    syn_tracker.insert(conn_tuple, now);

                    trace!("created TCP connection for {src_addr} <-> {dst_addr}");

                    let handle = Arc::new(TcpStreamHandle::new(src_addr, dst_addr));

                    tcp_stream_emitter
                        .send(TcpStream {
                            local_addr: src_addr,
                            remote_addr: dst_addr,

                            handle: handle.clone(),
                            stack_kick: kick.clone(),
                        })
                        .map_err(|e| {
                            error!("Failed to send TCP stream: {e}");
                            std::io::Error::other("Failed to send TCP stream")
                        })?;
                    new_socket_tx.send((socket, handle)).map_err(|e| {
                        error!("Failed to register TCP socket: {e}");
                        std::io::Error::other("Failed to register TCP socket")
                    })?;
                } else {
                    // Non-SYN packet: the connection has progressed past the
                    // handshake, so remove the tracker entry to free the slot.
                    syn_tracker.remove(&(src_addr, dst_addr));
                }

                device_injector.send(frame).map_err(|e| {
                    error!("Failed to send packet to device: {e}");
                    std::io::Error::other("Failed to inject packet to device")
                })?;
                injected = true;
            }

            // The kick also covers ICMP: the stack polls while rx is pending.
            if injected {
                kick.kick();
            }
        }

        Ok(())
    }

    async fn poll_sockets(
        iface: &mut Interface,
        device: &mut NetstackDevice,
        mut new_socket_rx: mpsc::UnboundedReceiver<NewSocket>,
        kick: &StackKick,
    ) -> std::io::Result<()> {
        // Create a socket set for TCP sockets
        let mut sockets = smoltcp::iface::SocketSet::new(vec![]);
        let mut socket_maps: HashMap<SocketHandle, Registered> = HashMap::new();
        let mut ready = Ready::default();
        let started = std::time::Instant::now();
        // Received bytes moved out of smoltcp after the peer's FIN because
        // the app-side ring was full. smoltcp drops its RX buffer when the
        // TimeWait timer expires (or on reset), so a slow reader would
        // otherwise lose the tail of the stream.
        let mut rx_tails: HashMap<SocketHandle, BytesMut> = HashMap::new();
        // When each socket was added. A new socket sits in Listen until its
        // SYN is processed, which can be delayed by TX backpressure; smoltcp
        // reports Listen as inactive, so without this it would be reaped
        // (and the app's TcpStream closed) before the handshake starts.
        let mut added_at: HashMap<smoltcp::iface::SocketHandle, std::time::Instant> =
            HashMap::new();
        // Sockets reset because they accepted a SYN no stream expects. They
        // are no longer in `socket_maps`; each is removed once smoltcp has
        // sent its RST (which clears the remote endpoint) or after
        // `RST_FLUSH_LIMIT`.
        let mut aborted: HashMap<smoltcp::iface::SocketHandle, std::time::Instant> = HashMap::new();
        let tx_waiter = device.tx_waiter();
        let mut next_poll = None;
        // Poll on the next iteration even with no sockets (queued rx, or the TX
        // channel regaining room). Going through the normal path drains
        // pending TcpStream events first, so a SYN injected right after its
        // socket was queued is never seen by smoltcp without a listener.
        let mut force_poll = false;

        loop {
            trace!(
                "Polling TCP sockets, next_poll: {:?}, num of sockets: {}",
                next_poll,
                socket_maps.len()
            );

            let should_poll_now = match (next_poll, socket_maps.len()) {
                _ if std::mem::take(&mut force_poll) => true,
                (None, 0) => {
                    trace!("No sockets to poll, waiting indefinitely");
                    false
                }
                (None, _) => {
                    trace!("Polling sockets with no delay");
                    true
                }
                (Some(dur), _) => {
                    trace!("Polling sockets with delay: {dur:?}");
                    false
                }
            };
            let now = smoltcp::time::Instant::from_micros(started.elapsed().as_micros() as i64);

            if should_poll_now {
                trace!("Woke up to poll sockets");

                // Register any new sockets before calling
                // iface.poll().
                //
                // The critical case is a new socket: poll_packets
                // creates a smoltcp socket and queues it here
                // *before* injecting the raw SYN packet into
                // the device buffer.  If iface.poll() runs before the
                // socket is added to the SocketSet, smoltcp sees the SYN with
                // no matching listener and sends RST —
                // immediately failing the connection.
                //
                // During active downloads poll_delay often returns 0/None,
                // keeping should_poll_now=true and never
                // entering the else branch below. Draining here
                // ensures sockets are always registered in time.
                while let Ok((socket, handle)) = new_socket_rx.try_recv() {
                    let socket_handle = sockets.add(socket);
                    socket_maps.insert(socket_handle, Registered::new(handle));
                    added_at.insert(socket_handle, std::time::Instant::now());
                }
                // Readiness kicked before this point is served by this poll.
                kick.take();

                // `tx_full` describes this poll only: a stale flag from an
                // earlier one would keep the `tx_waiter` branch firing on a
                // channel that has room, spinning just the same.
                device.reset_tx_full();
                iface.poll(now, device, &mut sockets);

                // smoltcp binds a listener to the local endpoint only and
                // gives a SYN to the first Listen socket (lowest slot) for
                // that destination. If SYNs stayed queued across polls (TX
                // backpressure) while a lower slot was reused by a newer
                // connection to the same destination, that socket took an
                // older client's SYN. Re-pair every socket that just left
                // Listen with the stream that expects its actual peer.
                let fresh: Vec<_> = added_at.keys().copied().collect();
                // Two passes: first resolve every swap, then treat what is
                // still unmatched as orphaned. Deciding orphans in the same
                // pass would depend on HashMap order: a socket judged
                // orphaned early could move a stream that a later socket's
                // swap needed, spreading the reset.
                for orphans_pass in [false, true] {
                    for h in &fresh {
                        if aborted.contains_key(h) {
                            continue;
                        }
                        let socket = sockets.get::<tcp::Socket>(*h);
                        if socket.state() == tcp::State::Listen {
                            continue;
                        }
                        let Some(ep) = socket.remote_endpoint() else {
                            continue;
                        };
                        let actual = SocketAddr::new(ep.addr.into(), ep.port);
                        let Some(dst) = socket_maps
                            .get(h)
                            .filter(|c| c.stream.peer != actual)
                            .map(|c| c.stream.dst)
                        else {
                            continue;
                        };
                        // The same client port may be connecting to several
                        // destinations at once: match the full tuple.
                        let owner = fresh.iter().copied().find(|o| {
                            o != h
                                && socket_maps
                                    .get(o)
                                    .is_some_and(|c| c.stream.peer == actual && c.stream.dst == dst)
                        });
                        if let Some(owner) = owner {
                            trace!(
                                "Re-pairing TCP socket {h:?} with stream for \
                                 {actual}"
                            );
                            let mine = socket_maps.remove(h).expect("present");
                            let theirs = socket_maps.insert(owner, mine).expect("present");
                            socket_maps.insert(*h, theirs);
                        } else if orphans_pass {
                            // No stream expects this client any more (its app
                            // stream was dropped while the SYN was queued).
                            // Reset it rather than
                            // deliver its data to another client,
                            // and give this socket's own stream a new listener
                            // so its SYN, still
                            // queued, is served. Otherwise that
                            // SYN would land on the next Listen socket for the
                            // destination and orphan it in turn.
                            trace!("Aborting TCP socket {h:?}: no stream for {actual}");
                            sockets.get_mut::<tcp::Socket>(*h).abort();
                            aborted.insert(*h, std::time::Instant::now());
                            added_at.remove(h);
                            let entry = socket_maps.remove(h).expect("present");
                            let mut relisten = new_tcp_socket();
                            match relisten.listen(entry.stream.dst) {
                                Ok(()) => {
                                    let nh = sockets.add(relisten);
                                    socket_maps.insert(nh, entry);
                                    added_at.insert(nh, std::time::Instant::now());
                                }
                                Err(err) => {
                                    error!("re-listen error: {err:?}");
                                    entry.stream.close.socket_gone();
                                    entry.stream.recv_waker.wake();
                                    entry.stream.send_waker.wake();
                                }
                            }
                            force_poll = true;
                        }
                    }
                }

                // Readiness comes from this poll or an app kick. Never
                // charge idle or blocked peers against another flow's turn.
                let tick = started.elapsed().as_millis() as u64 / DECAY_MS;
                let single = socket_maps.len() == 1;
                for (&handle, entry) in &mut socket_maps {
                    let socket = sockets.get_mut::<tcp::Socket>(handle);
                    if entry.runnable(socket, rx_tails.contains_key(&handle)) {
                        let light = entry.light(tick);
                        if single {
                            // No ready queue or extra lookup in the common case.
                            entry.copy_turn(socket, handle, &mut rx_tails, usize::MAX);
                        } else {
                            ready.push(handle, light);
                        }
                    }
                }
                for (handle, limit) in ready.round() {
                    let entry = socket_maps.get_mut(&handle).expect("ready socket");
                    let socket = sockets.get_mut::<tcp::Socket>(handle);
                    // A quantum boundary is not a wakeup. If the next
                    // copy could progress, repoll after the normal yield.
                    force_poll |= entry.copy_turn(socket, handle, &mut rx_tails, limit);
                }

                // Inbound packets still queued in the device (held back by
                // TX backpressure) may include the SYN a Listen socket waits
                // for. If nothing is queued, a socket still in Listen had its
                // SYN rejected by smoltcp and must not linger: smoltcp only
                // binds the local endpoint, so a stale listener could accept
                // another client's SYN to the same destination and cross-wire
                // the two streams.
                let rx_pending = device.rx_pending();
                socket_maps.retain(|handle, entry| {
                    let socket_control = &entry.stream;
                    let socket = sockets.get_mut::<tcp::Socket>(*handle);

                    // Handle FIN and shutdown even for sockets with no
                    // runnable data, and stash all FIN tails before polling
                    // the interface again, including a quantum-limited tail.
                    // Only signal EOF/close after the socket has moved past
                    // the handshake states (Listen, SynSent, SynReceived).
                    // During the handshake may_recv()/may_send() return false
                    // but that does NOT mean the connection is closing — the
                    // flags are one-way and would permanently break the stream.
                    let past_handshake = !matches!(
                        socket.state(),
                        tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
                    );

                    // The peer has sent FIN, so nothing more will arrive, but
                    // the ring is full and smoltcp still holds data. Move it
                    // out before a later iface.poll() can expire TimeWait and
                    // clear it.
                    // (`may_recv()` stays true while smoltcp's RX buffer is
                    // non-empty, so check the state for the received FIN.)
                    let peer_fin_received = matches!(
                        socket.state(),
                        tcp::State::CloseWait
                            | tcp::State::LastAck
                            | tcp::State::Closing
                            | tcp::State::TimeWait
                    );
                    if peer_fin_received
                        && socket.can_recv()
                        && !socket_control.close.is_app_dropped()
                    {
                        let tail = rx_tails.entry(*handle).or_default();
                        while let Ok(n) = socket.recv(|b| {
                            tail.extend_from_slice(b);
                            (b.len(), b.len())
                        }) {
                            if n == 0 {
                                break;
                            }
                        }
                        trace!("Stashed {} unread bytes after peer FIN", tail.len());
                    }

                    if past_handshake
                        && !socket.may_recv()
                        && !socket.can_recv()
                        && !rx_tails.contains_key(handle)
                        && socket_control.close.peer_fin()
                    {
                        socket_control.recv_waker.wake();
                    }

                    if socket_control.close.is_shutdown_requested()
                        && socket_control.send_buffer.is_empty()
                        && socket.may_send()
                    {
                        trace!("Closing TCP socket send half after buffer drained");
                        socket.close();
                    }

                    if past_handshake && !socket.may_send() && socket_control.close.send_closed() {
                        socket_control.send_waker.wake();
                    }

                    // A Listen socket whose SYN may still be queued is kept,
                    // even if the app already dropped its stream: reaping it
                    // would let that SYN land on another stream's listener
                    // for the same destination (smoltcp matches the local
                    // endpoint only), stealing that connection.
                    let awaiting_syn = socket.state() == tcp::State::Listen
                        && rx_pending
                        && added_at
                            .get(handle)
                            .is_some_and(|t| t.elapsed() < LISTEN_GRACE);

                    if socket_control.close.is_app_dropped() {
                        // The normal copy turn also serves dropped streams.
                        // Wait for any remaining ring bytes instead of
                        // bypassing the quantum with a second full drain.
                        let buf = &socket_control.send_buffer;
                        // Once all app data is enqueued, issue the FIN.
                        // Calling close() on an already-closing socket is a
                        // no-op in smoltcp, so this is safe to repeat each
                        // cycle until send_buffer is fully drained.
                        // (Not while still waiting in Listen for a queued SYN:
                        // close() there drops the listener at once.)
                        if buf.is_empty() && !awaiting_syn {
                            socket.close();
                        }
                        // Fall through to is_active() check: keep the socket
                        // in socket_maps until smoltcp finishes the close
                        // handshake and reports is_active() == false.
                    }

                    // TimeWait also counts as inactive, but the peer's last
                    // bytes may still be waiting in `rx_tails` for room in
                    // the app-side ring. Keep the entry until they have been
                    // delivered (and the read EOF set), unless the app is
                    // gone and nobody will read them.
                    let unread =
                        rx_tails.contains_key(handle) && !socket_control.close.is_app_dropped();
                    if socket.state() != tcp::State::Listen {
                        added_at.remove(handle);
                    }
                    if socket.is_active() || unread || awaiting_syn {
                        true
                    } else {
                        rx_tails.remove(handle);
                        added_at.remove(handle);
                        trace!("Removing inactive TCP socket");
                        sockets.remove(*handle);
                        // Unblock any in-flight poll_read / poll_write on this
                        // stream: covers RST/timeout where the data path never
                        // saw FIN, and prevents phantom writes to a dead
                        // socket.
                        socket_control.close.socket_gone();
                        socket_control.recv_waker.wake();
                        socket_control.send_waker.wake();
                        false
                    }
                });
                aborted.retain(|h, since| {
                    let rst_sent = sockets.get::<tcp::Socket>(*h).remote_endpoint().is_none();
                    if rst_sent || since.elapsed() >= RST_FLUSH_LIMIT {
                        sockets.remove(*h);
                        false
                    } else {
                        true
                    }
                });

                next_poll = match iface.poll_delay(now, &sockets) {
                    // A socket has data to send but the outbound channel is
                    // full: polling again before the TUN writer makes room
                    // would only spin. Wait for room (the `tx_waiter`
                    // branch) or the next packet / app event instead, but
                    // still poll now and then so smoltcp timers (timeouts,
                    // keep-alive) can close dead sockets if the writer
                    // stays stalled.
                    Some(smoltcp::time::Duration::ZERO) if device.tx_full() => {
                        trace!("Outbound channel full, waiting for room");
                        Some(TX_FULL_MAINTENANCE)
                    }
                    Some(smoltcp::time::Duration::ZERO) => None,
                    Some(delay) => {
                        trace!("device poll delay: {delay:?}");
                        Some(delay.into())
                    }
                    // No socket has a deadline: nothing to do until a packet
                    // arrives or the app reads/writes, both of which kick the
                    // stack. Polling again right away would spin,
                    // e.g. on a TimeWait-expired socket kept only to deliver
                    // a stashed RX tail into a ring the app is not draining.
                    None => Some(Duration::MAX),
                };
                // A socket still waiting in Listen has no smoltcp timer, so
                // wake up when its grace period ends to reap it.
                if let Some(oldest) = added_at.values().min() {
                    let left =
                        LISTEN_GRACE.saturating_sub(oldest.elapsed()) + Duration::from_millis(1);
                    next_poll = next_poll.map(|d| d.min(left));
                }

                // Yield to the tokio scheduler so that other tasks (e.g.
                // StackSplitStream draining the tx packet channel) get a chance
                // to run between iface.poll() calls.  Without this yield, a
                // sustained smoltcp poll_delay == ZERO response (which occurs
                // whenever packets are waiting to be transmitted) creates a
                // tight synchronous loop that starves
                // StackSplitStream, preventing the
                // consumer from receiving data and sending ACKs back.  That
                // starvation fills smoltcp's send window and triggers RTO.
                tokio::task::yield_now().await;
            } else {
                tokio::select! {
                    Some((socket, handle)) = new_socket_rx.recv() => {
                        next_poll = None; // reset the next poll time
                        let socket_handle = sockets.add(socket);
                        socket_maps.insert(socket_handle, Registered::new(handle));
                        added_at.insert(socket_handle, std::time::Instant::now());
                        trace!("Added new TCP socket: {socket_handle:?}");
                    }
                    _ = kick.kicked() => {
                        trace!("Stack kicked, will poll sockets");
                        next_poll = None;
                        // With no sockets, still let smoltcp answer queued
                        // packets (e.g. RST for a stray segment).
                        force_poll |= device.rx_pending();
                    }
                    // The TUN writer drained the outbound channel that made
                    // the last poll stall (inbound packets are left queued
                    // while it is full). Nothing else would signal this.
                    Ok(permit) = tx_waiter.reserve(),
                        if device.tx_blocked() || device.tx_full() => {
                        trace!("Outbound channel has room again, will poll sockets");
                        // Release the slot for the device before polling.
                        drop(permit);
                        next_poll = None;
                        // With no sockets the loop would not poll on its own
                        // (and `tx_blocked` would stay set, so this branch
                        // would fire again at once).
                        force_poll = true;
                    }
                    _ = tokio::time::sleep(next_poll.unwrap_or(Duration::MAX)) => {
                        trace!("Woke up to poll sockets after delay");
                        next_poll = None; // reset the next poll time
                    }
                }
            }
        }
    }
}

impl futures::Stream for TcpListener {
    type Item = TcpStream;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        // Ends once the stack task exits and drops the emitter.
        self.socket_stream.poll_recv(cx)
    }
}

#[cfg(test)]
mod scheduling_tests {
    use super::*;
    use etherparse::PacketBuilder;
    use futures::{SinkExt, StreamExt};
    use tokio::io::AsyncWriteExt;

    fn registered() -> Registered {
        Registered::new(Arc::new(TcpStreamHandle::new(
            "192.0.2.1:40000".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        )))
    }

    #[test]
    fn small_flows_go_first_and_bulk_flows_rotate_without_starving() {
        let mut sockets = smoltcp::iface::SocketSet::new(vec![]);
        let mut add = || sockets.add(new_tcp_socket());
        let (a, b, c) = (add(), add(), add());
        let mut ready = Ready::default();
        let mut busy = registered();
        busy.account(4 * COPY_QUANTUM);
        let mut small = registered();
        for expected in [[c, a, b], [c, b, a], [c, a, b]] {
            ready.push(a, busy.light(0));
            ready.push(b, busy.light(0));
            ready.push(c, small.light(0));
            let turns: Vec<_> = ready.round().collect();
            assert_eq!(turns, expected.map(|h| (h, COPY_QUANTUM)));
            small.account(1024);
        }
        assert!(!busy.light(3));
        assert!(busy.light(4)); // idle flows get early service again
        assert!(busy.light(u64::MAX));
        ready.push(a, false);
        assert_eq!(ready.round().collect::<Vec<_>>(), [(a, usize::MAX)]);
        assert_eq!(ready.round().count(), 0);
    }

    #[test]
    fn limited_tail_repolls_only_while_a_copy_can_progress() {
        let mut owner = registered();
        let mut socket = new_tcp_socket();
        let h = SocketHandle::default();
        let data: Vec<_> = (0..2 * COPY_QUANTUM + 3).map(|i| i as u8).collect();
        let mut tails = HashMap::from([(h, BytesMut::from(data.as_slice()))]);
        assert!(owner.copy_turn(&mut socket, h, &mut tails, COPY_QUANTUM));
        assert_eq!(tails[&h].len(), COPY_QUANTUM + 3);
        assert!(!owner.copy_turn(&mut socket, h, &mut tails, usize::MAX));
        assert!(tails.is_empty());
        let rx = &owner.stream.recv_buffer;
        let mut out = vec![0; data.len()];
        assert_eq!(rx.dequeue_slice(&mut out), out.len());
        assert_eq!(out, data);
        assert!(!owner.runnable(&socket, false));

        // Exactly one quantum fits. With no more ring space the next
        // wake must come from an actual read, not an endless forced poll.
        let used = DEFAULT_TCP_RECV_BUFFER_SIZE as usize - COPY_QUANTUM - 1;
        assert_eq!(rx.enqueue_slice(&vec![0; used]), used);
        tails.insert(h, BytesMut::from(vec![7; COPY_QUANTUM + 1].as_slice()));
        assert!(!owner.copy_turn(&mut socket, h, &mut tails, COPY_QUANTUM));
        assert_eq!(&tails[&h][..], &[7]);
        assert!(!owner.runnable(&socket, true));
        assert_eq!(owner.stream.recv_buffer.dequeue_slice(&mut [0]), 1);
        assert!(owner.runnable(&socket, true));
        assert!(!owner.copy_turn(&mut socket, h, &mut tails, COPY_QUANTUM));
        assert!(tails.is_empty());
    }

    #[test]
    fn bbr3_is_the_default_across_listen_abort_and_relisten() {
        for _ in 0..2 {
            let mut socket = new_tcp_socket();
            assert_eq!(socket.congestion_control(), tcp::CongestionControl::Bbr3);
            for _ in 0..2 {
                socket.listen(443).unwrap();
                assert_eq!(socket.congestion_control(), tcp::CongestionControl::Bbr3);
                socket.abort();
            }
        }
    }

    #[tokio::test]
    async fn bbr3_ack_clock_dual_stack_loss_and_rto() {
        for (v6, rto) in [(false, false), (true, true), (true, false), (false, true)] {
            tokio::time::timeout(Duration::from_secs(12), async {
                let (stack, mut listener, _udp) = crate::NetStack::with_mtu(1500);
                let (mut input, mut output) = stack.split();
                let packet = |ack: Option<u32>| {
                    let ip = if v6 {
                        PacketBuilder::ipv6(
                            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                            64,
                        )
                    } else {
                        PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
                    };
                    let tcp = ip.tcp(41101, 443, if ack.is_some() { 101 } else { 100 }, 65535);
                    let tcp = if let Some(n) = ack {
                        tcp.ack(n)
                    } else {
                        tcp.syn()
                    };
                    let mut b = vec![];
                    tcp.write(&mut b, &[]).unwrap();
                    Packet::new(b)
                };
                let h = if v6 { 40 } else { 20 };
                input.send(packet(None)).await.unwrap();
                let syn = output.next().await.unwrap().unwrap();
                let syn = TcpPacket::new_checked(&syn.data()[h..]).unwrap();
                assert!(syn.syn() && syn.ack());
                let base = (syn.seq_number().0 as u32).wrapping_add(1);
                let mut sock = listener.next().await.unwrap();
                input.send(packet(Some(base))).await.unwrap();
                const SIZE: usize = 600_013;
                let expected: Vec<u8> = (0..SIZE).map(|n| (n % 251) as u8).collect();
                let send = async {
                    sock.write_all(&expected).await.unwrap();
                    sock.shutdown().await.unwrap();
                };
                let recv = async {
                    let mut bytes = vec![false; SIZE];
                    let mut head = 0usize;
                    let mut hole = None;
                    let mut fixed = false;
                    let mut fin = false;
                    let mut partial = false;
                    let mut unacked = 0;
                    while !fin || head != SIZE {
                        let frame = output.next().await.unwrap().unwrap();
                        let tcp = TcpPacket::new_checked(&frame.data()[h..]).unwrap();
                        assert!(!tcp.rst());
                        let at = (tcp.seq_number().0 as u32).wrapping_sub(base) as usize;
                        let end = at + tcp.payload().len();
                        assert_eq!(tcp.payload(), &expected[at..end]);
                        if !tcp.payload().is_empty() && hole.is_none() && at >= 64 * 1024 {
                            // Drain the delayed ACK before simulating a complete
                            // receive outage. Otherwise an earlier byte, not the
                            // missing segment, remains at the sender's frontier.
                            if unacked != 0 {
                                input
                                    .send(packet(Some(base.wrapping_add(head as u32))))
                                    .await
                                    .unwrap();
                                unacked = 0;
                            }
                            hole = Some(at);
                            continue;
                        }
                        if hole == Some(at) {
                            fixed = true;
                        }
                        if rto && hole.is_some() && !fixed {
                            continue;
                        }
                        bytes[at..end].fill(true);
                        fin |= tcp.fin();
                        while head < SIZE && bytes[head] {
                            head += 1;
                        }
                        if head > 1 && !partial {
                            input
                                .send(packet(Some(base.wrapping_add(head as u32 - 1))))
                                .await
                                .unwrap();
                            partial = true;
                        }
                        unacked += 1;
                        if unacked >= 2 || fin || hole.is_some() || head == SIZE {
                            input
                                .send(packet(Some(base.wrapping_add(
                                    (head + usize::from(fin && head == SIZE)) as u32,
                                ))))
                                .await
                                .unwrap();
                            unacked = 0;
                        }
                    }
                    assert!(fixed && partial && fin);
                };
                tokio::join!(send, recv);
            })
            .await
            .expect("BBRv3 recovery stalled");
        }
    }
    fn packet(port: u16, ack: Option<u32>) -> Packet {
        let tcp = PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64).tcp(
            port,
            443,
            if ack.is_some() { 101 } else { 100 },
            65535,
        );
        let tcp = if let Some(n) = ack {
            tcp.ack(n)
        } else {
            tcp.syn()
        };
        let mut data = Vec::new();
        tcp.write(&mut data, &[]).unwrap();
        Packet::new(data)
    }

    #[tokio::test]
    async fn competing_streams_send_every_byte_before_fin() {
        competing(crate::NetStack::new()).await;
    }
    #[tokio::test]
    async fn bbr3_concurrent_writers_and_both_fin_paths() {
        competing(crate::NetStack::with_mtu(1280)).await;
    }
    async fn competing(stack_parts: (crate::NetStack, TcpListener, crate::UdpSocket)) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (stack, mut listener, _udp) = stack_parts;
            let (mut input, mut output) = stack.split();
            let mut streams = Vec::new();
            let mut ack = [0u32; 2];
            for (i, n) in ack.iter_mut().enumerate() {
                let port = 40000 + i as u16;
                input.send(packet(port, None)).await.unwrap();
                let frame = output.next().await.unwrap().unwrap();
                let tcp = TcpPacket::new_checked(&frame.data()[20..]).unwrap();
                assert!(tcp.syn() && tcp.ack());
                assert_eq!(tcp.dst_port(), port);
                *n = (tcp.seq_number().0 as u32).wrapping_add(1);
                streams.push(listener.next().await.unwrap());
            }
            // Both send rings are populated before their handshake ACKs.
            // One stream half-closes, the other is dropped after writing.
            let size = 2 * COPY_QUANTUM + 31;
            for (i, stream) in streams.iter_mut().enumerate() {
                stream.write_all(&vec![i as u8 + 1; size]).await.unwrap();
            }
            streams[0].shutdown().await.unwrap();
            drop(streams.pop().unwrap());
            for (i, n) in ack.iter().enumerate() {
                input
                    .send(packet(40000 + i as u16, Some(*n)))
                    .await
                    .unwrap();
            }
            let mut bytes = [0; 2];
            let mut done = [false; 2];
            while done != [true, true] {
                let frame = output.next().await.unwrap().unwrap();
                let tcp = TcpPacket::new_checked(&frame.data()[20..]).unwrap();
                let i = (tcp.dst_port() - 40000) as usize;
                assert!(!tcp.rst());
                assert_eq!(tcp.seq_number().0 as u32, ack[i]);
                assert!(tcp.payload().iter().all(|&x| x == i as u8 + 1));
                bytes[i] += tcp.payload().len();
                if tcp.fin() {
                    assert_eq!(bytes[i], size);
                    done[i] = true;
                }
                ack[i] = ack[i].wrapping_add(tcp.payload().len() as u32 + tcp.fin() as u32);
                input
                    .send(packet(tcp.dst_port(), Some(ack[i])))
                    .await
                    .unwrap();
            }
        })
        .await
        .expect("competing streams stalled");
    }
}
