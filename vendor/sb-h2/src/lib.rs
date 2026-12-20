//! SB-XHTTP R5.2 direct profile. One request per physical connection.
//! A write only copies the bytes for which h2 has already issued credit.
use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Request, Response, Version};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep, sleep, timeout},
};
pub const MIB: usize = 1 << 20;
pub const FRAME: u32 = 65536;
pub const HEADERS: u32 = 32768;
pub const DIAL: Duration = Duration::from_secs(15);
const BINARY: &str = "application/octet-stream";

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}
pub fn valid_path(p: &str) -> bool {
    p.starts_with('/')
        && !p.starts_with("//")
        && !p.contains("..")
        && !p.contains(['?', '#', '%', '\\'])
        && p.parse::<http::uri::PathAndQuery>().is_ok()
}
pub fn binary(h: &HeaderMap) -> bool {
    let mut c = h.get_all("content-type").iter();
    c.next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(BINARY.as_bytes()))
        && c.next().is_none()
        && !h.contains_key("content-encoding")
        && !h.contains_key("content-length")
}
pub fn response() -> Response<()> {
    Response::builder()
        .status(200)
        .header("content-type", BINARY)
        .header("cache-control", "no-store")
        .body(())
        .unwrap()
}
#[derive(Clone, Debug, Default)]
pub struct Hint(Arc<Mutex<Option<(usize, Instant)>>>, Arc<AtomicUsize>);
struct Lease {
    owner: Hint,
    n: usize,
    at: Instant,
    sample: Option<Duration>,
    received: usize,
}
impl Hint {
    fn reserve(&self, fixed: usize) -> Lease {
        let mut n = fixed;
        if n == 0 {
            n = self
                .0
                .lock()
                .unwrap()
                .filter(|(_, at)| at.elapsed() < Duration::from_secs(120))
                .map(|t| t.0)
                .unwrap_or(4 * MIB);
            if n > 4 * MIB
                && self
                    .1
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        let next = cur + n - 4 * MIB;
                        (next <= 24 * MIB).then_some(next)
                    })
                    .is_err()
            {
                n = 4 * MIB;
            }
        }
        Lease {
            owner: if fixed == 0 {
                self.clone()
            } else {
                Hint::default()
            },
            n,
            at: Instant::now(),
            sample: None,
            received: if fixed == 0 { 0 } else { usize::MAX },
        }
    }
}
impl Lease {
    fn start(&mut self) {
        let d = self.at.elapsed();
        self.at = Instant::now();
        if self.received != usize::MAX
            && (Duration::from_millis(1)..=Duration::from_millis(250)).contains(&d)
        {
            self.sample = Some(d);
        }
    }
    fn account(&mut self, len: usize) {
        let Some(rtt) = self.sample else { return };
        self.received += len;
        if self.at.elapsed() > 3 * rtt {
            self.sample = None;
            return;
        }
        if self.received >= 2 * self.n {
            self.sample = None;
            let mut g = self.owner.0.lock().unwrap();
            let prev = g
                .filter(|(_, at)| at.elapsed() < Duration::from_secs(120))
                .map_or(0, |p| p.0);
            *g = Some((prev.max((self.n * 2).min(16 * MIB)), Instant::now()));
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if self.received != usize::MAX && self.n > 4 * MIB {
            self.owner.1.fetch_sub(self.n - 4 * MIB, Ordering::AcqRel);
        }
    }
}
struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub struct Stream {
    rx: RecvStream,
    tx: SendStream<Bytes>,
    pending: Bytes,
    done: bool,
    stall: Duration,
    wait: Option<Pin<Box<Sleep>>>,
    lease: Option<Lease>,
    driver: Option<Driver>,
}
impl Stream {
    pub fn new(rx: RecvStream, tx: SendStream<Bytes>, fast: bool) -> Self {
        Self {
            rx,
            tx,
            pending: Bytes::new(),
            done: false,
            stall: Duration::from_secs(if fast { 60 } else { 75 }),
            wait: None,
            lease: None,
            driver: None,
        }
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while s.pending.is_empty() {
            match ready!(s.rx.poll_data(cx)) {
                None => return Poll::Ready(Ok(())),
                Some(data) => s.pending = data.map_err(io::Error::other)?,
            }
        }
        let n = s.pending.len().min(buf.remaining());
        s.rx.flow_control()
            .release_capacity(n)
            .map_err(io::Error::other)?;
        buf.put_slice(&s.pending[..n]);
        s.pending.advance(n);
        if let Some(lease) = &mut s.lease {
            lease.account(n);
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.done {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = b.len().min(FRAME as usize);
        s.tx.reserve_capacity(want);
        if s.tx.capacity() == 0 {
            match s.tx.poll_capacity(cx) {
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(Some(Ok(0))) => cx.waker().wake_by_ref(),
                _ => {}
            }
        }
        let n = want.min(s.tx.capacity());
        if n == 0 {
            let timer = s.wait.get_or_insert_with(|| Box::pin(sleep(s.stall)));
            ready!(timer.as_mut().poll(cx));
            s.tx.send_reset(h2::Reason::CANCEL);
            s.done = true;
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        s.wait = None;
        s.tx.send_data(Bytes::copy_from_slice(&b[..n]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.done {
            self.tx
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.done = true;
        }
        Poll::Ready(Ok(()))
    }
}
pub async fn dial<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    host: &str,
    path: &str,
    window: usize,
    fast: bool,
    hint: &Hint,
) -> io::Result<Stream> {
    if !valid_path(path) || (window != 0 && !(MIB..=16 * MIB).contains(&window)) {
        return Err(invalid("invalid SB-XHTTP profile"));
    }
    let mut lease = hint.reserve(window);
    let req = Request::post(
        http::Uri::builder()
            .scheme("https")
            .authority(host)
            .path_and_query(path)
            .build()
            .map_err(io::Error::other)?,
    )
    .version(Version::HTTP_2)
    .header("content-type", BINARY)
    .header("cache-control", "no-store")
    .body(())
    .map_err(io::Error::other)?;
    let (mut sender, mut conn) = h2::client::Builder::new()
        .initial_window_size(lease.n as u32)
        .initial_connection_window_size(lease.n as u32)
        .max_frame_size(FRAME)
        .max_header_list_size(HEADERS)
        .enable_push(false)
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    let mut ping = conn.ping_pong().ok_or_else(|| invalid("no ping handle"))?;
    let driver = Driver(tokio::spawn(async move {
        let keepalive = async move {
            loop {
                sleep(Duration::from_secs(if fast { 20 } else { 40 })).await;
                if !matches!(
                    timeout(
                        Duration::from_secs(if fast { 8 } else { 15 }),
                        ping.ping(h2::Ping::opaque())
                    )
                    .await,
                    Ok(Ok(_))
                ) {
                    break;
                }
            }
        };
        tokio::select! {_=conn=>{},_=keepalive=>{}}
    }));
    let (reply, tx) = sender.send_request(req, false).map_err(io::Error::other)?;
    let r = reply.await.map_err(io::Error::other)?;
    if r.status() != 200 || !binary(r.headers()) {
        return Err(invalid("invalid SB-XHTTP response"));
    }
    lease.start();
    let mut s = Stream::new(r.into_body(), tx, fast);
    s.lease = Some(lease);
    s.driver = Some(driver);
    Ok(s)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_hints() {
        let h = Hint::default();
        *h.0.lock().unwrap() = Some((16 * MIB, Instant::now()));
        let a = h.reserve(0);
        let b = h.reserve(0);
        assert_eq!((a.n, b.n, h.reserve(0).n), (16 * MIB, 16 * MIB, 4 * MIB));
        drop(a);
        assert_eq!(h.reserve(0).n, 16 * MIB);
        *h.0.lock().unwrap() = Some((16 * MIB, Instant::now() - Duration::from_secs(121)));
        assert_eq!(h.reserve(0).n, 4 * MIB);
    }
    #[test]
    fn strict_headers() {
        for path in ["x", "/..", "/x?", "/x#fragment", "/%20"] {
            assert!(!valid_path(path));
        }
        let mut r = response();
        assert!(binary(r.headers()));
        r.headers_mut()
            .append("content-type", BINARY.parse().unwrap());
        assert!(!binary(r.headers()));
    }
}
