//! SB-XHTTP direct profile. Dedicated connections and explicitly negotiated H2 sharing.
//! A write only copies the bytes for which h2 has already issued credit.
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Request, Response, Version};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Instant, Sleep, sleep, timeout},
};
pub mod mux_stats;
pub mod link;
mod pool;
pub use pool::MuxConn;

// Room for a 16 KiB application record plus the VLESS, TLS and link headers.
const MAX_EARLY:usize=32*1024;
pub const MUX_HEADER: &str = "x-sbxhttp-mux";
pub const MUX_MODE: &str = "h2-v1";
pub fn matches_mux(headers: &HeaderMap, enabled: bool) -> bool {
    matches_mode(headers, MUX_HEADER, MUX_MODE, enabled)
}

// Never interpret a retired wire format as a VLESS payload, in either direction.
pub const RETIRED_HEADERS: [&str; 7] = [
    "x-sbxhttp-fec", "x-sbxhttp-repair", "x-sbxhttp-elastic", "x-sbxhttp-gap",
    "x-sbxhttp-budget", "x-sbxhttp-timing", "x-sbxhttp-standby",
];
pub fn has_retired_headers(headers: &HeaderMap) -> bool {
    RETIRED_HEADERS.iter().any(|&name| headers.contains_key(name))
}

fn matches_mode(headers: &HeaderMap, name: &'static str, value: &'static str, enabled: bool) -> bool {
    let mut values = headers.get_all(name).iter();
    let mode = values.next();
    values.next().is_none() && if enabled {
        mode.is_some_and(|v| v.as_bytes() == value.as_bytes())
    } else {
        mode.is_none()
    }
}
pub const MIB: usize = 1 << 20;
pub const FRAME: u32 = 65536;
pub const HEADERS: u32 = 32768;
pub const VISION_HEADER: &str = "x-sbxhttp-vision";
pub const VISION_MODE: &str = "inner-tls13-v1";
pub const VISION_CERT: &str = "x-sbxhttp-vision-cert";

pub fn matches_vision(headers: &HeaderMap, enabled: bool) -> bool {
    matches_mode(headers, VISION_HEADER, VISION_MODE, enabled)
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
mod window;
pub use window::{BASE_WINDOW, EdgeWindow, Hint, WindowUpdates, network_changed};
use window::Lease;

mod relay;
pub use relay::relay_guarded;

// Inbound DATA proves liveness. Measure H2 RTT with the existing single
// PING driver. Multiplexed connections sample once for all active streams.
struct Progress {
    start: Instant,
    last: AtomicUsize,
    expired: AtomicBool,
    fast: bool,
    measure: tokio::sync::Notify,
    sample_ms: AtomicUsize,
    observation: AtomicUsize,
}
impl Progress {
    fn new(fast: bool) -> Self {
        Self {
            start: Instant::now(),
            last: AtomicUsize::new(0),
            expired: AtomicBool::new(false),
            fast,
            measure: tokio::sync::Notify::new(),
            sample_ms: AtomicUsize::new(0),
            observation: AtomicUsize::new(0),
        }
    }
    // Fast rise after an RTT step, damp the return so one quick reply
    // cannot immediately erase a high-delay sample.
    fn sampled(&self, elapsed: Duration) {
        let ms = elapsed.as_millis().clamp(1, 1250) as usize;
        let old = self.sample_ms.load(Ordering::Relaxed);
        let next = if ms >= old { ms } else { (old + ms) / 2 };
        self.sample_ms.store(next, Ordering::Relaxed);
        // One producer (the connection driver). Count equal consecutive samples too.
        let seq = (self.observation.load(Ordering::Relaxed) >> 11).wrapping_add(1);
        self.observation.store((seq << 11) | ms, Ordering::Relaxed);
    }
    // After an active sample, fast mode checks the first quiet gap sooner.
    // An idle ACK always restores the normal keepalive cadence.
    fn quiet_gap(&self, interval: Duration) -> Duration {
        let ms = self.sample_ms.load(Ordering::Relaxed);
        if !self.fast || ms == 0 {
            return interval;
        }
        interval.min(Duration::from_millis((ms * 12).clamp(4000, 12000) as u64))
    }
    fn received(&self) -> Instant {
        let now = Instant::now();
        let tick = now.duration_since(self.start).as_millis() as usize;
        if tick != self.last.load(Ordering::Relaxed) {
            self.last.store(tick, Ordering::Relaxed);
        }
        now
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
    drain: Option<tokio::sync::oneshot::Sender<()>>,
    local_fin: bool,
    peer_fin: bool,
    progress: Arc<Progress>,
}
impl Drop for Driver {
    fn drop(&mut self) {
        // END_STREAM is queued, not flushed, by send_data. When the
        // peer closed first we can drop both stream handles in the very
        // same poll that enqueued the last DATA. Give the sole connection
        // driver a bounded chance to write it. Cancellation stays immediate.
        if self.local_fin && self.peer_fin {
            if let Some(finish) = self.drain.take() {
                let _ = finish.send(());
            }
        } else {
            self.task.abort();
        }
    }
}

/// One upload lease for all POSTs on a server connection. The connection
/// driver retains a handle between requests and applies the SETTINGS updates.
#[derive(Clone)]
pub struct UploadWindow(Arc<std::sync::Mutex<Lease>>);

impl UploadWindow {
    pub fn new(budget: &Hint) -> (Self, WindowUpdates) {
        let mut lease = budget.upload();
        let updates = lease.updates();
        (Self(Arc::new(std::sync::Mutex::new(lease))), updates)
    }

    fn account(&self, n: usize) {
        self.0.lock().unwrap().account(n);
    }
}

pub struct Stream {
    rx: Option<RecvStream>,
    head: Option<pool::Head>,
    adaptive: bool,
    repair: bool,
    queue_guard: bool,
    advance: usize,
    send: Sender,
    pending: Bytes,
    read_error: Option<io::Error>,
    lease: Option<Lease>,
    mux_upload: Option<UploadWindow>,
    driver: Option<Driver>,
    pooled: Option<pool::Permit>,
    header_ms: usize,
}
impl Stream {
    pub fn repair(&self) -> bool { self.repair }
    pub fn queue_guard(&self) -> bool { self.adaptive && self.queue_guard }
    pub fn adaptive(&self) -> bool { self.adaptive }
    pub fn early(&self) -> bool { self.head.is_some() }

    fn poll_headers(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(pending) = self.head.as_mut() {
            let result = ready!(pending.as_mut().poll(cx));
            self.head = None;
            let (rx, elapsed) = result?;
            self.header_ms = elapsed;
            self.rx = Some(rx);
        }
        if self.rx.is_none() { return Poll::Ready(Err(invalid("XMUX response rejected"))); }
        Poll::Ready(Ok(()))
    }
    /// Time from handing the request to H2 until response headers, excluding admission.
    pub fn header_ms(&self) -> usize { self.header_ms }
    pub fn stall_timeout(&self) -> Duration {
        self.send.stall
    }

    // Only the single-stream server uses this. Uploads share a budget per
    // listener, never a speed hint learned from another user or network.
    pub fn track_upload(&mut self, budget: &Hint) -> WindowUpdates {
        let mut lease = budget.upload();
        let updates = lease.updates();
        self.mux_upload = None;
        self.lease = Some(lease);
        updates
    }

    /// Attach before reading the first request bytes on a shared server connection.
    pub fn track_mux_upload(&mut self, window: &UploadWindow) {
        self.lease = None;
        self.mux_upload = Some(window.clone());
    }

    pub fn new(rx: RecvStream, tx: SendStream<Bytes>, fast: bool) -> Self {
        Self::with_receiver(Some(rx), tx, fast)
    }
    fn with_receiver(rx: Option<RecvStream>, tx: SendStream<Bytes>, fast: bool) -> Self {
        Self {
            rx,
            head: None,
            adaptive: false,
            repair: false,
            queue_guard: false,
            advance: 0,
            send: Sender {
                tx,
                done: false,
                stall: if fast { Duration::from_secs(60) } else { Duration::from_secs(75) },
                wait: WriteDeadline::default(),
            },
            pending: Bytes::new(),
            read_error: None,
            lease: None,
            mux_upload: None,
            driver: None,
            pooled: None,
            header_ms: 0,
        }
    }
}
// Allocate once on first backpressure. Drop the armed Sleep immediately
// on progress so neither a stale deadline nor a wakeup survives the write.
#[derive(Default)]
struct WriteDeadline(Option<Pin<Box<Option<Sleep>>>>);
impl WriteDeadline {
    fn clear(&mut self) {
        if let Some(timer) = &mut self.0 && timer.is_some() {
            timer.as_mut().set(None);
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>, limit: Duration) -> Poll<()> {
        let mut slot = self.0.get_or_insert_with(|| Box::pin(None)).as_mut();
        if slot.is_none() {
            slot.set(Some(sleep(limit)));
        }
        slot.as_pin_mut().unwrap().poll(cx)
    }
}

struct Sender {
    tx: SendStream<Bytes>,
    done: bool,
    stall: Duration,
    wait: WriteDeadline,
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
            self.wait.clear();
            return Poll::Ready(Ok(available.min(want)));
        }
        match self.tx.poll_capacity(cx) {
            Poll::Ready(Some(Ok(n))) if n > 0 => {
                self.wait.clear();
                return Poll::Ready(Ok(n.min(want)));
            }
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(Some(Ok(_))) => cx.waker().wake_by_ref(),
            Poll::Pending => {}
        }
        ready!(self.wait.poll(cx, self.stall));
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
    lease: &mut Option<Lease>,
    mux_upload: Option<&UploadWindow>,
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
                    timeout(stall, dst.shutdown()).await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut,
                            "SB-XHTTP destination shutdown stalled"))??;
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
        if let Some(sample) = lease { sample.account(n); }
        if let Some(window) = mux_upload { window.account(n); }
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
        if self.driver.is_some() || self.pooled.is_some() || self.send.done {
            return Err(invalid("expected a live server stream"));
        }
        if let Some(error)=self.read_error { return Err(error); }
        let stall=self.send.stall;
        let mut rx = self.rx.ok_or_else(|| invalid("missing server stream"))?;
        let mut pending = self.pending;
        let mut send = self.send;
        let mut lease = self.lease;
        let download = async {
            let mut total = 0u64;
            let mut read_size = 32768;
            let mut slab = BytesMut::with_capacity(read_size);
            loop {
                if slab.capacity() < 4096 {
                    slab.reserve(read_size);
                }
                // Once the upload half has ended, a later RST_STREAM must
                // still cancel an idle target read on a shared connection.
                let n = tokio::select! {
                    n = r.read_buf(&mut slab) => n?,
                    reset = std::future::poll_fn(|cx| send.tx.poll_reset(cx)) => {
                        let reason = reset.map_err(io::Error::other)?;
                        return Err(io::Error::new(io::ErrorKind::ConnectionReset,
                            format!("SB-XHTTP stream reset: {reason:?}")));
                    }
                };
                if n == 0 {
                    send.tx
                        .send_data(Bytes::new(), true)
                        .map_err(io::Error::other)?;
                    return Ok::<u64, io::Error>(total);
                }
                // Grow only on sustained large reads. No read_exact or
                // coalescing delay, and no change to the peer's H2 credit.
                if total >= 256 * 1024 {
                    read_size = if n >= 16384 { FRAME as usize } else { 32768 };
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
        let upload = upload(&mut rx, &mut pending, &mut w, stall, &mut lease, self.mux_upload.as_ref());
        tokio::try_join!(upload, download)
    }
}

// Scope the downstream signal to one synchronous read poll. Wrappers such as
// VLESS and Vision can forward the read directly, without a global peer map.
tokio::task_local! { static READER_BLOCKED: (); }
pub fn after_blocked_write<R>(poll: impl FnOnce() -> R) -> R {
    READER_BLOCKED.sync_scope((), poll)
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
        ready!(s.poll_headers(cx))?;
        if let Some(error)=s.read_error.take() { return Poll::Ready(Err(error)); }
        if let Some(d)=&s.driver {
            d.progress.check()?;
            if READER_BLOCKED.try_with(|_| ()).is_ok() && let Some(l) = &mut s.lease {
                l.reader_blocked(Instant::now());
            }
        }
        if let Some(p) = &s.pooled {
            p.check()?;
        }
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
                match s.rx.as_mut().unwrap().poll_data(cx) {
                    Poll::Pending if n==0 => return Poll::Pending,
                    Poll::Pending => break,
                    Poll::Ready(None) => {
                        if let Some(driver) = &mut s.driver {
                            driver.peer_fin = true;
                        }
                        break;
                    }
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
            if let Err(error)=s.rx.as_mut().unwrap().flow_control().release_capacity(n) {
                // AsyncRead must report already copied bytes before an error.
                s.read_error.get_or_insert_with(||io::Error::other(error));
            }
            // Share one clock sample between idle detection and auto-growth.
            let now = s.driver.as_ref().map(|d| d.progress.received());
            if let Some(lease) = &mut s.lease {
                if let (Some(driver), Some(at)) = (&s.driver, now) {
                    lease.observe(n, at, &driver.progress);
                }
                lease.account_at(n, now);
            }
            if let Some(window) = &s.mux_upload {
                window.account(n);
            }
            if let Some(p) = &s.pooled {
                p.received(n, READER_BLOCKED.try_with(|_| ()).is_ok());
            }
            if s.pending.is_empty() {s.pending=Bytes::new();}
        }
        Poll::Ready(Ok(()))
    }
}
impl Stream {
    // Never build a DATA frame until the peer grants space for it. Normal
    // writes and segmented writes must obey the same unverified-flight cap.
    fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        size: usize,
        encode: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<usize>> {
        let stream = self;
        if let Some(d) = &stream.driver {
            d.progress.check()?;
        }
        if let Some(p) = &stream.pooled {
            p.check()?;
        }
        if stream.rx.is_none() && (stream.head.is_none() || stream.advance >= MAX_EARLY) {
            ready!(stream.poll_headers(cx))?;
        }
        let s = &mut stream.send;
        if s.done {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if size == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut want = size.min(FRAME as usize);
        if stream.head.is_some() { want = want.min(MAX_EARLY - stream.advance); }
        let n = ready!(s.poll_credit(cx, want))?;
        s.tx.send_data(encode(n), false).map_err(io::Error::other)?;
        if let Some(p) = &stream.pooled {
            if stream.head.is_some() { stream.advance += n; }
            p.sent(n);
        }
        Poll::Ready(Ok(n))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().poll_payload(cx, b.len(), |n| Bytes::copy_from_slice(&b[..n]))
    }
    fn is_write_vectored(&self) -> bool { true }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        parts: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut size = 0;
        for part in parts {
            size += part.len().min(FRAME as usize - size);
            if size == FRAME as usize { break; }
        }
        self.get_mut().poll_payload(cx, size, |n| {
            let mut out = Vec::with_capacity(n);
            for part in parts {
                out.extend_from_slice(&part[..part.len().min(n - out.len())]);
                if out.len() == n { break; }
            }
            Bytes::from(out)
        })
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_headers(cx))?;
        if !self.send.done {
            self.send
                .tx
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.send.done = true;
            if let Some(driver) = &mut self.driver {
                driver.local_fin = true;
            }
        }
        Poll::Ready(Ok(()))
    }
}
fn route(host: &str, path: &str) -> io::Result<http::Uri> {
    http::Uri::builder()
        .scheme("https")
        .authority(host)
        .path_and_query(path)
        .build()
        .map_err(io::Error::other)
}

fn post(uri: http::Uri, vision: bool, mux: bool) -> io::Result<Request<()>> {
    let mut req = Request::post(uri).version(Version::HTTP_2);
    for (enabled, name, mode) in [
        (vision, VISION_HEADER, VISION_MODE),
        (mux, MUX_HEADER, MUX_MODE),
    ] {
        if enabled { req = req.header(name, mode); }
    }
    req.header("content-type", BINARY)
        .header("cache-control", "no-store")
        .body(())
        .map_err(io::Error::other)
}

fn response_profile<T>(
    r: &Response<T>, vision: bool, mux: bool,
) -> io::Result<Option<http::HeaderValue>> {
    if !matches_mux(r.headers(), mux) || has_retired_headers(r.headers()) {
        return Err(invalid("SB-XHTTP response framing mismatch"));
    }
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
    Ok(cert)
}

pub async fn dial<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    host: &str,
    path: &str,
    window: usize,
    fast: bool,
    hint: &Hint,
) -> io::Result<Stream> {
    dial_profile(io, host, path, window, fast, hint, false).await.map(|x| x.0)
}

/// Only called after the client's REALITY authentication and h2 ALPN check.
/// Never infer or silently downgrade the mode from an HTTP error.
pub async fn dial_vision<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S, host: &str, path: &str, window: usize, fast: bool, hint: &Hint,
) -> io::Result<(Stream, http::HeaderValue)> {
    let (s, certificate) = dial_profile(io, host, path, window, fast, hint, true).await?;
    Ok((s, certificate.ok_or_else(|| invalid("missing Vision inner certificate"))?))
}

pub async fn dial_profile<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S, host: &str, path: &str, window: usize, fast: bool, hint: &Hint,
    vision: bool,
) -> io::Result<(Stream, Option<http::HeaderValue>)> {
    let timers = (
        Duration::from_secs(if fast { 20 } else { 40 }),
        Duration::from_secs(if fast { 8 } else { 15 }),
    );
    dial_with_timers(io, host, path, window, fast, hint, timers, vision).await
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
    let mut updates = lease.updates();
    let req = post(route(host, path)?, vision, false)?;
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
    let progress = Arc::new(Progress::new(fast));
    let monitor = progress.clone();
    let (drain, mut finish) = tokio::sync::oneshot::channel();
    // If the target FIN arrives first, the last upload DATA may still be
    // queued behind TLS when both stream handles drop. Keep h2 from deciding
    // it is idle before the server consumes DATA and initiates GOAWAY.
    let keep_sender = sender.clone();
    let task = tokio::spawn(async move {
        let _until_server_drain = keep_sender;
        let keepalive = async move {
            let mut gap = interval;
            loop {
                let remaining = monitor.remaining(gap);
                let measuring = if remaining.is_zero() {
                    false
                } else {
                    tokio::select! {
                        _ = sleep(remaining) => continue,
                        _ = monitor.measure.notified() => true,
                    }
                };
                let sent = Instant::now();
                let pong = ping.ping(h2::Ping::opaque());
                tokio::pin!(pong);
                // A sample is not a second failure detector. Keep the same
                // outstanding PING if the stream is still delivering DATA.
                let silence = gap.saturating_add(deadline);
                let mut wait = monitor.remaining(silence).max(deadline);
                loop {
                    match timeout(wait, &mut pong).await {
                        Ok(Ok(_)) => {
                            // An ACK is fresh evidence even after a delayed sample.
                            monitor.received();
                            if measuring {
                                monitor.sampled(sent.elapsed());
                                gap = monitor.quiet_gap(interval);
                                if std::env::var_os("SB_TEST_TRACE").is_some() {
                                    eprintln!("SB-XHTTP active RTT {} ms, quiet gap {} ms",
                                        monitor.sample_ms.load(Ordering::Relaxed), gap.as_millis());
                                }
                            } else {
                                gap = interval;
                            }
                            break;
                        }
                        Ok(Err(_)) => return,
                        Err(_) => {
                            // Only a full quiet gap AND a missed ACK can expire
                            // the connection. DATA since the last poll buys time.
                            wait = monitor.remaining(silence);
                            if !wait.is_zero() { continue; }
                            monitor.expired.store(true, Ordering::Release);
                            return;
                        }
                    }
                }
            }
        };
        tokio::pin!(keepalive);
        loop {
            tokio::select! {
                _ = &mut conn => break,
                _ = &mut keepalive => break,
                closing = &mut finish => {
                    if closing.is_err() { break; }
                    // Only a clean two-sided FIN uses this bounded drain.
                    let _ = timeout(Duration::from_secs(8), &mut conn).await;
                    break;
                },
                n = updates.next() => {
                    // SETTINGS can already be in flight. A refused resize
                    // never fails the data stream or increases only one limit.
                    updates.apply(n, |size| {
                        if conn.set_initial_window_size(size).is_err() { return false; }
                        conn.set_target_window_size(size);
                        if std::env::var_os("SB_TEST_TRACE").is_some() {
                            eprintln!("SB-XHTTP rx window {size}");
                        }
                        true
                    });
                }
            }
        }
    });
    let driver = Driver {
        task, progress, drain: Some(drain), local_fin: false, peer_fin: false,
    };
    let (reply, tx) = sender.send_request(req, false).map_err(io::Error::other)?;
    let r = reply.await.map_err(io::Error::other)?;
    let cert = response_profile(&r, vision, false)?;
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
        let mut p = Progress::new(false);
        p.start = Instant::now() - Duration::from_secs(50);
        let normal = Duration::from_secs(40);
        assert_eq!(p.remaining(normal), Duration::ZERO);
        p.received();
        assert!(p.remaining(normal) > Duration::from_secs(35));
        p.expired.store(true, Ordering::Release);
        assert_eq!(p.check().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
    #[test]
    fn fast_probe_gap_is_bounded_and_tracks_path_delay() {
        let fast = Progress::new(true);
        let normal = Progress::new(false);
        let base = Duration::from_secs(20);
        assert_eq!(fast.quiet_gap(base), base);
        for (rtt, gap) in [(40, 4000), (800, 9600), (1600, 12000)] {
            fast.sampled(Duration::from_millis(rtt));
            normal.sampled(Duration::from_millis(rtt));
            assert_eq!(fast.quiet_gap(base), Duration::from_millis(gap));
            assert_eq!(normal.quiet_gap(base), base);
        }
    }

    #[test]
    fn recent_data_extends_an_outstanding_ping_grace_period() {
        let mut p = Progress::new(true);
        p.sampled(Duration::from_millis(80));
        let grace = p.quiet_gap(Duration::from_secs(20)) + Duration::from_secs(8);
        assert_eq!(grace, Duration::from_secs(12));
        p.start = Instant::now() - Duration::from_secs(13);
        assert!(p.remaining(grace).is_zero());
        p.received();
        assert!(p.remaining(grace) > Duration::from_secs(11));
    }

    #[test]
    fn bounded_hints() {
        let h = Hint::default();
        h.remember(16 * MIB, Instant::now(), window::generation());
        let a = h.reserve(0);
        let b = h.reserve(0);
        assert_eq!((a.n, b.n, h.reserve(0).n), (16 * MIB, 16 * MIB, 4 * MIB));
        drop(a);
        assert_eq!(h.reserve(0).n, 16 * MIB);
        h.remember(16 * MIB, Instant::now() - Duration::from_secs(121), window::generation());
        assert_eq!(h.reserve(0).n, 4 * MIB);
    }

    #[tokio::test]
    async fn shared_uploads_obey_listener_budget_and_release_per_connection() {
        async fn grow(w: &UploadWindow, updates: &mut WindowUpdates, target: usize) -> bool {
            w.account(target);
            let n = timeout(Duration::from_secs(1), updates.next()).await.unwrap();
            assert_eq!(n as usize, target);
            updates.apply(n, |_| true)
        }
        let budget = Hint::default();
        let (first, mut a) = UploadWindow::new(&budget);
        let (second, mut b) = UploadWindow::new(&budget);
        let (third, mut c) = UploadWindow::new(&budget);
        for (w, updates) in [(&first, &mut a), (&second, &mut b)] {
            assert!(grow(w, updates, 8 * MIB).await);
            assert!(grow(w, updates, 16 * MIB).await);
        }
        assert_eq!(budget.1.load(Ordering::Acquire), 24 * MIB);
        assert!(!grow(&third, &mut c, 8 * MIB).await);
        drop(first);
        assert_eq!(budget.1.load(Ordering::Acquire), 12 * MIB);
        assert!(grow(&third, &mut c, 8 * MIB).await);
        assert_eq!(budget.1.load(Ordering::Acquire), 16 * MIB);
        drop(second);
        assert_eq!(budget.1.load(Ordering::Acquire), 4 * MIB);
        drop(third);
        assert_eq!(budget.1.load(Ordering::Acquire), 0);
    }

    #[test]
    fn strict_headers() {
        let mut headers = HeaderMap::new();
        assert!(!has_retired_headers(&headers));
        for name in RETIRED_HEADERS {
            headers.clear();
            headers.insert(name, http::HeaderValue::from_static("unknown"));
            assert!(has_retired_headers(&headers));
        }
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
        h.remember(16 * MIB, Instant::now(), window::generation());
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
