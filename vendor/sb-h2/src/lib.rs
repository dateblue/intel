//! SB-XHTTP R5.2 direct profile. One request per physical connection.
//! A write only copies the bytes for which h2 has already issued credit.
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Request, Response, Version};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Instant, Sleep, sleep, timeout},
};
pub const MIB: usize = 1 << 20;
pub const FRAME: u32 = 65536;
pub const HEADERS: u32 = 32768;
pub const VISION_HEADER: &str = "x-sbxhttp-vision";
pub const VISION_MODE: &str = "inner-tls13-v1";
pub const VISION_CERT: &str = "x-sbxhttp-vision-cert";

pub fn matches_vision(headers: &HeaderMap, enabled: bool) -> bool {
    let mut values = headers.get_all(VISION_HEADER).iter();
    let mode = values.next();
    values.next().is_none() && if enabled {
        mode.is_some_and(|v| v.as_bytes() == VISION_MODE.as_bytes())
    } else {
        mode.is_none()
    }
}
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
            owner: self.clone(),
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
// A received DATA frame is already proof of progress. Do not spend a PING
// on a busy download. Upload-only streams still get an independent probe.
struct Progress {
    start: Instant,
    last: AtomicUsize,
    expired: AtomicBool,
}
impl Progress {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last: AtomicUsize::new(0),
            expired: AtomicBool::new(false),
        }
    }
    fn received(&self) {
        let tick = self.start.elapsed().as_millis() as usize;
        if tick != self.last.load(Ordering::Relaxed) {
            self.last.store(tick, Ordering::Relaxed);
        }
    }
    fn remaining(&self, interval: Duration) -> Duration {
        let last = self.last.load(Ordering::Relaxed);
        let idle = (self.start.elapsed().as_millis() as usize).wrapping_sub(last);
        interval.saturating_sub(Duration::from_millis(idle as u64))
    }
    fn check(&self) -> io::Result<()> {
        if self.expired.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "SB-XHTTP ping deadline",
            ))
        } else {
            Ok(())
        }
    }
}
struct Driver {
    task: tokio::task::JoinHandle<()>,
    progress: Arc<Progress>,
}
impl Drop for Driver {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub struct Stream {
    rx: RecvStream,
    send: Sender,
    pending: Bytes,
    read_error: Option<io::Error>,
    lease: Option<Lease>,
    driver: Option<Driver>,
}
impl Stream {
    pub fn new(rx: RecvStream, tx: SendStream<Bytes>, fast: bool) -> Self {
        Self {
            rx,
            send: Sender {
                tx,
                done: false,
                stall: Duration::from_secs(if fast { 60 } else { 75 }),
                wait: None,
            },
            pending: Bytes::new(),
            read_error: None,
            lease: None,
            driver: None,
        }
    }
}
struct Sender {
    tx: SendStream<Bytes>,
    done: bool,
    stall: Duration,
    wait: Option<Pin<Box<Sleep>>>,
}
impl Sender {
    // Both the client byte stream and the server relay honor h2 backpressure.
    // A timeout measures a continuous wait for credit, not a quiet connection.
    fn poll_credit(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<io::Result<usize>> {
        if self.done {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.tx.reserve_capacity(want);
        let available = self.tx.capacity();
        if available > 0 {
            self.wait = None;
            return Poll::Ready(Ok(available.min(want)));
        }
        match self.tx.poll_capacity(cx) {
            Poll::Ready(Some(Ok(n))) if n > 0 => {
                self.wait = None;
                return Poll::Ready(Ok(n.min(want)));
            }
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(Some(Ok(_))) => cx.waker().wake_by_ref(),
            Poll::Pending => {}
        }
        let timer = self.wait.get_or_insert_with(|| Box::pin(sleep(self.stall)));
        ready!(timer.as_mut().poll(cx));
        self.tx.send_reset(h2::Reason::CANCEL);
        self.done = true;
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

// One TCP connection per stream. Incoming h2 DATA already owns a Bytes buffer.
// Write that buffer to the destination before returning credit, including the
// tail left by the VLESS header parser. Never consume an unbounded body.
async fn upload<W: AsyncWrite + Unpin>(
    rx: &mut RecvStream,
    pending: &mut Bytes,
    dst: &mut W,
    stall: Duration,
) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        if pending.is_empty() {
            match rx.data().await {
                Some(Ok(b)) if b.is_empty() => {
                    tokio::task::yield_now().await;
                    continue;
                }
                Some(Ok(b)) => *pending = b,
                Some(Err(e)) => return Err(io::Error::other(e)),
                None => {
                    dst.shutdown().await?;
                    return Ok(total);
                }
            }
        }
        // Only an outstanding write consumes this deadline. A slow but
        // progressing destination gets a fresh budget after every write.
        let n = timeout(stall, dst.write(pending)).await
            .map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"SB-XHTTP destination write stalled"))??;
        if n==0 {return Err(io::ErrorKind::WriteZero.into());}
        pending.advance(n);
        rx.flow_control().release_capacity(n).map_err(io::Error::other)?;
        total += n as u64;
        if pending.is_empty() { *pending=Bytes::new(); }
    }
}
impl Stream {
    /// Server TCP path only. Keep both half-closes independent. Moving
    /// reference-counted slices into h2 avoids copying the whole TCP read again.
    pub async fn relay_tcp<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        self,
        mut r: R,
        mut w: W,
    ) -> io::Result<(u64, u64)> {
        if self.driver.is_some() || self.send.done {
            return Err(invalid("expected a live server stream"));
        }
        if let Some(error)=self.read_error { return Err(error); }
        let stall=self.send.stall;
        let mut rx = self.rx;
        let mut pending = self.pending;
        let mut send = self.send;
        let download = async {
            let mut total = 0u64;
            let mut slab = BytesMut::with_capacity(32768);
            loop {
                if slab.capacity() < 4096 {
                    slab.reserve(32768);
                }
                let n = r.read_buf(&mut slab).await?;
                if n == 0 {
                    send.tx
                        .send_data(Bytes::new(), true)
                        .map_err(io::Error::other)?;
                    return Ok::<u64, io::Error>(total);
                }
                while !slab.is_empty() {
                    let want = slab.len().min(FRAME as usize);
                    let take = std::future::poll_fn(|cx| send.poll_credit(cx, want)).await?;
                    send.tx
                        .send_data(slab.split_to(take).freeze(), false)
                        .map_err(io::Error::other)?;
                    total += take as u64;
                }
            }
        };
        tokio::try_join!(upload(&mut rx, &mut pending, &mut w, stall), download)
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
        if let Some(error)=s.read_error.take() { return Poll::Ready(Err(error)); }
        if let Some(d)=&s.driver { d.progress.check()?; }
        // Do not wait for another frame after any data has arrived. Coalesce
        // only already-queued DATA and return one credit update per read.
        let mut n=0;
        let mut polls=0;
        while buf.remaining()>0 && n<FRAME as usize {
            if s.pending.is_empty() {
                if polls>=16 {
                    if n==0 {cx.waker().wake_by_ref();return Poll::Pending;}
                    break;
                }
                polls+=1;
                match s.rx.poll_data(cx) {
                    Poll::Pending if n==0 => return Poll::Pending,
                    Poll::Pending | Poll::Ready(None) => break,
                    Poll::Ready(Some(Err(error))) => {
                        if n==0 { return Poll::Ready(Err(io::Error::other(error))); }
                        s.read_error=Some(io::Error::other(error));
                        break;
                    }
                    Poll::Ready(Some(Ok(data))) => s.pending=data,
                }
                if s.pending.is_empty() {continue;}
            }
            let take=s.pending.len().min(buf.remaining()).min(FRAME as usize-n);
            buf.put_slice(&s.pending[..take]);
            s.pending.advance(take);
            n+=take;
        }
        if n>0 {
            if let Err(error)=s.rx.flow_control().release_capacity(n) {
                // AsyncRead must report already copied bytes before an error.
                s.read_error.get_or_insert_with(||io::Error::other(error));
            }
            if let Some(d)=&s.driver {d.progress.received();}
            if let Some(lease)=&mut s.lease {lease.account(n);}
            if s.pending.is_empty() {s.pending=Bytes::new();}
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if let Some(d) = &stream.driver {
            d.progress.check()?;
        }
        let s = &mut stream.send;
        if s.done {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = b.len().min(FRAME as usize);
        let n = ready!(s.poll_credit(cx, want))?;
        s.tx.send_data(Bytes::copy_from_slice(&b[..n]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send.done {
            self.send
                .tx
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.send.done = true;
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
    let timers = (
        Duration::from_secs(if fast { 20 } else { 40 }),
        Duration::from_secs(if fast { 8 } else { 15 }),
    );
    dial_with_timers(io, host, path, window, fast, hint, timers, false).await.map(|x| x.0)
}

/// Only called after the client's REALITY authentication and h2 ALPN check.
/// Never infer or silently downgrade the mode from an HTTP error.
pub async fn dial_vision<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S, host: &str, path: &str, window: usize, fast: bool, hint: &Hint,
) -> io::Result<(Stream, http::HeaderValue)> {
    let timers = (
        Duration::from_secs(if fast { 20 } else { 40 }),
        Duration::from_secs(if fast { 8 } else { 15 }),
    );
    let (s, certificate) = dial_with_timers(
        io, host, path, window, fast, hint, timers, true,
    ).await?;
    Ok((s, certificate.ok_or_else(|| invalid("missing Vision inner certificate"))?))
}

async fn dial_with_timers<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    host: &str,
    path: &str,
    window: usize,
    fast: bool,
    hint: &Hint,
    (interval, deadline): (Duration, Duration),
    vision: bool,
) -> io::Result<(Stream, Option<http::HeaderValue>)> {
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
    .version(Version::HTTP_2);
    let req = if vision { req.header(VISION_HEADER, VISION_MODE) } else { req };
    let req = req.header("content-type", BINARY)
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
    let progress = Arc::new(Progress::new());
    let monitor = progress.clone();
    let task = tokio::spawn(async move {
        let keepalive = async move {
            loop {
                let remaining = monitor.remaining(interval);
                if !remaining.is_zero() {
                    sleep(remaining).await;
                    continue;
                }
                match timeout(deadline, ping.ping(h2::Ping::opaque())).await {
                    Ok(Ok(_)) => monitor.received(),
                    Ok(Err(_)) => break,
                    Err(_) => {
                        monitor.expired.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        };
        tokio::select! {_=conn=>{},_=keepalive=>{}}
    });
    let driver = Driver { task, progress };
    let (reply, tx) = sender.send_request(req, false).map_err(io::Error::other)?;
    let r = reply.await.map_err(io::Error::other)?;
    if r.status() == 426 || !matches_vision(r.headers(), vision) {
        return Err(invalid("SB-XHTTP Vision mode mismatch"));
    }
    let mut certs = r.headers().get_all(VISION_CERT).iter();
    let cert = certs.next().cloned();
    if certs.next().is_some() || cert.is_some() != vision {
        return Err(invalid("invalid SB-XHTTP Vision certificate header"));
    }
    if r.status() != 200 || !binary(r.headers()) {
        return Err(invalid("invalid SB-XHTTP response"));
    }
    lease.start();
    let mut s = Stream::new(r.into_body(), tx, fast);
    s.lease = Some(lease);
    s.driver = Some(driver);
    Ok((s, cert))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ping_tracks_inbound_activity_and_timeout() {
        let mut p = Progress::new();
        p.start = Instant::now() - Duration::from_secs(50);
        let normal = Duration::from_secs(40);
        assert_eq!(p.remaining(normal), Duration::ZERO);
        p.received();
        assert!(p.remaining(normal) > Duration::from_secs(35));
        p.expired.store(true, Ordering::Release);
        assert_eq!(p.check().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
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

#[cfg(test)]
mod relay_tests {
    use super::*;
    use tokio::io::duplex;

    // Small buffers plus data larger than the client's window force partial
    // writes, WINDOW_UPDATE, a coalesced header+payload and independent EOFs.
    #[tokio::test]
    async fn relay_preserves_tail_and_half_close() {
        exercise_relay(MIB, MIB+53219, 8192, 1731).await;
    }

    // Deliberately no minimum throughput assertion on shared runners.
    #[tokio::test]
    #[ignore = "manual window comparison"]
    async fn compare_receive_windows() {
        for window in [MIB,4*MIB,8*MIB,16*MIB] {
            let start=Instant::now();
            exercise_relay(window,18*MIB+127,256*1024,64*1024).await;
            eprintln!("H2 window {} MiB, 18 MiB each way, loopback {:?}",window/MIB,start.elapsed());
        }
    }

    async fn exercise_relay(window:usize,size:usize,pipe:usize,dest_pipe:usize) {
        let (a, b) = duplex(pipe);
        let (remote, mut destination) = duplex(dest_pipe);
        let server = async move {
            let mut cfg = h2::server::Builder::new();
            cfg.initial_window_size(8192);
            let mut conn = cfg.handshake::<_, Bytes>(a).await.unwrap();
            let (req, mut reply) = conn.accept().await.unwrap().unwrap();
            let tx = reply.send_response(response(), false).unwrap();
            let relay = async {
                let mut stream = Stream::new(req.into_body(), tx, true);
                let mut head = [0; 3];
                stream.read_exact(&mut head).await.unwrap();
                assert_eq!(&head, b"hdr");
                let (r, w) = tokio::io::split(remote);
                stream.relay_tcp(r, w).await.unwrap()
            };
            let counts = tokio::select! {
                c=relay=>c,
                _=conn.accept()=>panic!("connection closed early")
            };
            conn.graceful_shutdown();
            let _ = std::future::poll_fn(|cx| conn.poll_closed(cx)).await;
            counts
        };
        let payload = (0..size)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let dest = async {
            let mut input = vec![];
            destination.read_to_end(&mut input).await.unwrap();
            assert_eq!(input, payload);
            destination.write_all(&payload).await.unwrap();
            destination.shutdown().await.unwrap();
        };
        let client = async {
            let mut s = dial(b, "test.invalid", "/unit", window, true, &Hint::default())
                .await
                .unwrap();
            let mut data = b"hdr".to_vec();
            data.extend_from_slice(&payload);
            s.write_all(&data).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = vec![];
            s.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, payload);
        };
        let (counts, (), ()) = timeout(Duration::from_secs(15), async {
            tokio::join!(server, dest, client)
        })
        .await
        .unwrap();
        assert_eq!(counts, (payload.len() as u64, payload.len() as u64));
    }

    #[tokio::test]
    async fn missing_ping_ack_wakes_pending_read() {
        // After the response headers, hold the live transport without polling
        // h2. This models a silent link, not a TCP FIN or a rejected request.
        let (a, b) = duplex(16384);
        let server = async {
            let mut conn = h2::server::handshake(a).await.unwrap();
            let (req, mut reply) = conn.accept().await.unwrap().unwrap();
            let tx = reply.send_response(response(), false).unwrap();
            let ready = std::future::poll_fn(|cx| {
                assert!(conn.poll_accept(cx).is_pending());
                Poll::Ready(())
            });
            ready.await;
            (conn, req, tx)
        };
        let hint = Hint::default();
        let timers = (Duration::from_millis(750), Duration::from_millis(300));
        let client = dial_with_timers(b, "test.invalid", "/silent", MIB, true, &hint, timers, false);
        timeout(Duration::from_secs(12), async {
            let (held, stream) = tokio::join!(server, client);
            let (mut stream, _) = stream.unwrap();
            let err = stream.read_u8().await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                stream.write_all(b"x").await.unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            drop(held);
        })
        .await
        .expect("the ping deadline must wake the waiting caller");
    }

    #[tokio::test]
    async fn cancelled_dial_releases_window_and_driver() {
        let h = Hint::default();
        *h.0.lock().unwrap() = Some((16 * MIB, Instant::now()));
        let (a, mut b) = duplex(16384);
        assert!(
            timeout(
                Duration::from_millis(50),
                dial(a, "test.invalid", "/unit", 0, false, &h)
            )
            .await
            .is_err()
        );
        assert_eq!(h.1.load(Ordering::Acquire), 0);
        let mut bytes = vec![];
        timeout(Duration::from_secs(3), b.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
    }
}
