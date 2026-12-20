//! Quinn datagram adapter for one explicitly selected DNS outbound.
//! The peer is fixed. No local relay socket or direct network fallback exists.
use super::runtime::{DnsProxyUdpSocket, DnsRuntimeProvider};
use futures::task::AtomicWaker;
use hickory_net::runtime::{DnsUdpSocket, RuntimeProvider};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::sync::mpsc;

pub async fn connect(
    runtime: DnsRuntimeProvider,
    addr: SocketAddr,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let local = if addr.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let inner = Arc::new(runtime.bind_udp(local, addr).await?);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let ready = Arc::new(AtomicWaker::new());
    let wake = ready.clone();
    let sink = inner.clone();
    let task = tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            wake.wake();
            let result = std::future::poll_fn(|cx| sink.poll_send_to(cx, &data, addr)).await;
            if !matches!(result,Ok(n) if n==data.len()) {
                break;
            }
        }
        rx.close();
        wake.wake();
    });
    Ok(Arc::new(Socket {
        inner,
        tx,
        local,
        addr,
        ready,
        task,
    }))
}
struct Socket {
    inner: Arc<DnsProxyUdpSocket>,
    tx: mpsc::Sender<Vec<u8>>,
    addr: SocketAddr,
    local: SocketAddr,
    ready: Arc<AtomicWaker>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Socket {
    fn drop(&mut self) {
        self.task.abort()
    }
}
impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DoqDetour")
    }
}
#[derive(Debug)]
struct Writable(Arc<Socket>);
impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.ready.register(cx.waker());
        if self.0.tx.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.0.tx.capacity() != 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}
impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        if t.destination != self.addr || t.segment_size.is_some_and(|n| n < t.contents.len()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.tx.try_send(t.contents.to_vec()).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
            _ => io::ErrorKind::BrokenPipe.into(),
        })
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        b: &mut [IoSliceMut<'_>],
        m: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if b.is_empty() || m.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        for _ in 0..16 {
            let (n, peer) = ready!(self.inner.poll_recv_from(cx, &mut b[0]))?;
            if peer == self.addr && n > 0 {
                m[0] = RecvMeta {
                    addr: peer,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
