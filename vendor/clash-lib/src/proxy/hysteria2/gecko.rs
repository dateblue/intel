//! HY2 Gecko, with one UDP datagram per salted frame. QUIC stays responsible
//! for TLS, peer authentication, loss recovery and congestion control.
use super::{
    gecko_fragments::{HEADER, MAX_PACKET, Reassembler},
    salamander::SalamanderObfs,
    udp_hop::UdpHop,
};
use crate::config::internal::proxy::GeckoOptions;
use quinn::{AsyncUdpSocket, UdpPoller, udp::{RecvMeta, Transmit}};
use std::{
    collections::VecDeque, fmt, io::{self, IoSliceMut}, net::SocketAddr,
    pin::Pin, sync::{Arc, Mutex, atomic::{AtomicU8, Ordering}},
    task::{Context, Poll, ready}, time::Instant,
};

struct Receive {
    parts: Reassembler,
    completed: VecDeque<(Vec<u8>, RecvMeta)>,
}

impl Receive {
    fn drain(&mut self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let Some((packet, mut m)) = self.completed.pop_front() else { break };
            if packet.len() > bufs[n].len() || packet.is_empty() { continue; }
            bufs[n][..packet.len()].copy_from_slice(&packet);
            m.len = packet.len();
            m.stride = m.len;
            meta[n] = m;
            n += 1;
        }
        n
    }
}

pub(super) struct GeckoSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    hopping: Option<Arc<UdpHop>>,
    salamander: SalamanderObfs,
    low: usize,
    high: usize,
    sequence: AtomicU8,
    rx: Mutex<Receive>,
}

impl fmt::Debug for GeckoSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeckoSocket").finish_non_exhaustive()
    }
}

impl GeckoSocket {
    pub(super) fn new(
        inner: Arc<dyn AsyncUdpSocket>, hopping: Option<Arc<UdpHop>>, cfg: &GeckoOptions,
    ) -> io::Result<Self> {
        let (low, high) = (usize::from(cfg.min_packet_size), usize::from(cfg.max_packet_size));
        if cfg.password.is_empty() || low == 0 || high < low || high > MAX_PACKET {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid HY2 Gecko settings"));
        }
        Ok(Self {
            inner,
            hopping,
            salamander: SalamanderObfs::new(cfg.password.as_bytes().to_vec()),
            low, high,
            sequence: AtomicU8::new(rand::random()),
            rx: Mutex::new(Receive {
                parts: Reassembler::new(),
                completed: VecDeque::new(),
            }),
        })
    }

    fn send_one(&self, tx: &Transmit<'_>, data: &[u8]) -> io::Result<()> {
        let Some(first) = data.first() else { return Ok(()) };
        if *first & 0x80 == 0 {
            let bytes = self.salamander.encrypt(data);
            return self.inner.try_send(&Transmit {
                destination: tx.destination, ecn: tx.ecn, src_ip: tx.src_ip,
                contents: &bytes, segment_size: None,
            });
        }
        if data.len() > MAX_PACKET {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized Gecko datagram"));
        }
        // Snapshot the destination and source socket for the complete flight.
        // Even a timer firing halfway through cannot split the peer's assembly.
        let mut destination = tx.destination;
        let socket = if let Some(hop) = &self.hopping {
            let (socket, port) = hop.check_hop();
            destination.set_port(port);
            socket
        } else {
            self.inner.clone()
        };
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        let count = rand::random_range(2usize..=8);
        let step = data.len() / count;
        let mut frame = [0u8; MAX_PACKET];
        for index in 0..count {
            let start = index * step;
            let end = if index + 1 == count { data.len() } else { start + step };
            let chunk = &data[start..end];
            let base = 8 + HEADER + chunk.len();
            let pad = if base >= self.high {
                0
            } else {
                rand::random_range(base.max(self.low)..=self.high) - base
            };
            frame[0] = 0x80;
            frame[1] = id;
            frame[2] = ((index << 4) | count) as u8;
            frame[3..5].copy_from_slice(&(pad as u16).to_be_bytes());
            rand::fill(&mut frame[HEADER..HEADER + pad]);
            let size = HEADER + pad + chunk.len();
            frame[HEADER + pad..size].copy_from_slice(chunk);
            let bytes = self.salamander.encrypt(&frame[..size]);
            socket.try_send(&Transmit {
                destination, ecn: tx.ecn, src_ip: tx.src_ip, contents: &bytes, segment_size: None,
            })?;
        }
        Ok(())
    }
}

impl AsyncUdpSocket for GeckoSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        // Padding changes datagram sizes. Never mask a GSO aggregate as one packet.
        let segment = tx.segment_size.unwrap_or(tx.contents.len()).max(1);
        for data in tx.contents.chunks(segment) {
            self.send_one(tx, data)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self, cx: &mut Context<'_>, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.rx.lock().unwrap();
        if !state.completed.is_empty() {
            let n = state.drain(bufs, meta);
            if n > 0 { return Poll::Ready(Ok(n)); }
        }
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        let mut out = 0;
        for i in 0..count {
            let m = meta[i];
            if m.len > bufs[i].len() || m.stride <= 8 { continue; }
            // Linux GRO may contain several datagrams, each independently salted.
            // Compact ordinary short-header packets in place. Only completed
            // handshake packets ever enter the side queue, for at most one batch.
            let buf: &mut [u8] = &mut bufs[i];
            let mut len = 0;
            for pos in (0..m.len).step_by(m.stride) {
                let size = (m.len - pos).min(m.stride);
                if size <= 8 || size > MAX_PACKET { continue; }
                let end = pos + size;
                self.salamander.decrypt(&mut buf[pos..end]);
                let frame = &buf[pos + 8..end];
                if frame[0] & 0x80 == 0 {
                    buf.copy_within(pos + 8..end, len);
                    len += size - 8;
                } else if let Some(packet) = state.parts.insert(m.addr, frame, Instant::now()) {
                    state.completed.push_back((packet, m));
                }
            }
            if len > 0 {
                if i != out {
                    let (earlier, later) = bufs.split_at_mut(i);
                    if len > earlier[out].len() { continue; }
                    earlier[out][..len].copy_from_slice(&later[0][..len]);
                }
                meta[out] = m;
                meta[out].len = len;
                meta[out].stride = (m.stride - 8).min(len);
                out += 1;
            }
        }
        let ready = state.drain(&mut bufs[out..], &mut meta[out..]);
        out += ready;
        if out > 0 {
            Poll::Ready(Ok(out))
        } else {
            // A partial flight is not EOF. Yield so invalid traffic cannot
            // monopolize the reactor, then register for more data.
            drop(state);
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> { self.inner.local_addr() }
    fn may_fragment(&self) -> bool { self.inner.may_fragment() }
    fn max_transmit_segments(&self) -> usize { 1 }
    fn max_receive_segments(&self) -> usize { self.inner.max_receive_segments() }
}
