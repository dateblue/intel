use super::*;
mod carrier;
mod realtime;
use anyhow::bail;
use bytes::Buf;
pub use carrier::{Carrier, snapshot};
use futures::{StreamExt, stream::{BoxStream, FuturesUnordered}};
use tokio_util::io::StreamReader;
use std::{
    io::{self, BufReader},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as Cx, Poll},
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    task::JoinHandle,
    time::{sleep, timeout},
};

#[derive(Default)]
struct Tasks {
    session: Option<carrier::Session>,
    finish: Option<tokio::sync::oneshot::Receiver<()>>,
    jobs: Vec<JoinHandle<()>>,
    error: Arc<Mutex<Option<String>>>,
}
impl Tasks {
    fn driver(&mut self, f: impl Future<Output = ()> + Send + 'static) {
        self.jobs.push(tokio::spawn(f));
    }
    fn spawn(&mut self, f: impl Future<Output = Result<()>> + Send + 'static) {
        let errors = self.error.clone();
        self.driver(async move {
            if let Err(e) = f.await {
                let mut slot = errors.lock().unwrap_or_else(|e| e.into_inner());
                if slot.is_none() {
                    *slot = Some(format!("CDN: {e:#}"))
                }
            }
        })
    }
}
impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.jobs {
            task.abort()
        }
    }
}

/// Per-session tasks are canceled independently. Only the carrier owns the HTTP driver.
pub struct Tunnel {
    io: DuplexStream,
    tasks: Tasks,
}
impl Tunnel {
    fn check(&self) -> io::Result<()> {
        let slot = self.tasks.error.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = slot.as_ref() {
            return Err(io::Error::other(e.clone()));
        }
        Ok(())
    }
}
impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        if result.is_ready() && buf.filled().len() == before {
            self.check()?;
        }
        if let Some(session) = &mut self.tasks.session {
            session.account(1, buf.filled().len() - before);
        }
        result
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && let Some(session) = &mut self.tasks.session
        {
            session.account(0, n);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        self.check()?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.io).poll_shutdown(cx))?;
        if let Some(flushed) = &mut self.tasks.finish {
            let result = std::task::ready!(Pin::new(flushed).poll(cx));
            self.tasks.finish = None;
            result.map_err(|_| io::Error::other("CDN final upload not acknowledged"))?;
        }
        Poll::Ready(Ok(()))
    }
}
pub struct Pending {
    pub repair: bool,
    pub queue_guard: bool,
    pub adaptive: bool,
    io: DuplexStream,
    tasks: Tasks,
}
impl Pending {
    // Switching carriers is only allowed before entering this method.
    pub async fn authenticate(mut self, key: &ClientKey) -> Result<Tunnel> {
        probe::phase("enc");
        let outcome = timeout(Duration::from_secs(12), key.handshake(&mut self.io)).await;
        if !matches!(outcome, Ok(Ok(_))) {
            // A failed numbered POST can close the pipe before ENC reports
            // anything beyond EOF. Preserve the cause for the normal log.
            if let Some(reason) = self.tasks.error.lock().unwrap_or_else(|e|e.into_inner()).clone() {
                bail!("{reason}");
            }
        }
        let keys = outcome.context("CDN ENC handshake timeout")??;
        let (io, inner) = duplex(BUFFER);
        self.tasks.spawn(keys.pump(self.io, inner));
        Ok(Tunnel {
            io,
            tasks: self.tasks,
        })
    }
}

use sb_h2::{BASE_WINDOW, EdgeWindow, Hint};
#[derive(Clone)]
struct EdgeH2 {
    duplex: bool,
    window: EdgeWindow,
    guard_until: Option<tokio::time::Instant>,
}
#[derive(Clone)]
struct EdgeH3 {
    window: EdgeWindow,
    connection: quinn::Connection,
}

#[derive(Clone)]
enum Sender {
    H2(h2::client::SendRequest<Bytes>, EdgeH2),
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, EdgeH3),
}
// The HTTP body is already a stream of Bytes. Feed the frame decoder directly,
// releasing H2 credit only as the decoder consumes each whole chunk. A pending
// poll must not release the same bytes twice. No extra pipe or pump per GET.
type DownBody = StreamReader<BoxStream<'static, io::Result<Bytes>>, Bytes>;

fn down_body(
    window: EdgeWindow,
    mut receive: impl FnMut(&mut Cx<'_>, usize) -> Poll<io::Result<Option<Bytes>>> + Send + 'static,
) -> DownBody {
    let mut previous: Option<(usize, tokio::time::Instant)> = None;
    let stream = futures::stream::poll_fn(move |cx| {
        let consumed = previous.take().map_or(0, |(n, since)| {
            window.delivered(n, since.elapsed() >= Duration::from_millis(2));
            n
        });
        let next = std::task::ready!(receive(cx, consumed));
        if let Ok(Some(chunk)) = &next {
            previous = Some((chunk.len(), tokio::time::Instant::now()));
        }
        Poll::Ready(next.transpose())
    });
    StreamReader::new(stream.boxed())
}

impl Sender {
    fn request(&self, url: &str, post: bool) -> Result<http::Request<()>> {
        let version = match self {
            Self::H2(..) => http::Version::HTTP_2,
            Self::H3(..) => http::Version::HTTP_3,
        };
        let mut b = http::Request::builder()
            .uri(url)
            .version(version)
            .method(if post { "POST" } else { "GET" })
            .header(HEADER, VERSION)
            .header("cache-control", "no-store, no-transform")
            .header("accept-encoding", "identity");
        if post {
            b = b.header("content-type", BINARY)
        } else {
            b = b.header(FIN, VERSION)
        }
        Ok(b.body(())?)
    }
    async fn get(
        &self,
        url: &str,
        link: bool,
    ) -> Result<(DownBody, bool, bool, bool, bool, Option<h2::SendStream<Bytes>>)> {
        probe::phase("get");
        let mut upstream = None;
        let mut guarded = false;
        let supports_fin;
        let mut request = self.request(url, false)?;
        if link {
            request.headers_mut().insert(
                sb_h2::link::HEADER,
                http::HeaderValue::from_static(sb_h2::link::VERSION),
            );
        }
        let want = link && matches!(self, Self::H2(..)) && sb_h2::link::offer_repair(request.headers_mut());
        let mut out = match self.clone() {
            Self::H2(tx, edge) => {
                if link && edge.guard_until.is_some_and(|t| tokio::time::Instant::now() < t) {
                    sb_h2::link::request_queue_guard(request.headers_mut());
                    guarded = true;
                }
                if edge.duplex {
                    // The edge only sees the WS upgrade. This inner stream
                    // is bidirectional, with independent HTTP/2 flow control.
                    *request.method_mut() = http::Method::POST;
                    request.headers_mut().insert(http::header::CONTENT_TYPE, BINARY.parse()?);
                }
                let mut tx = tx.ready().await?;
                let sent = tokio::time::Instant::now();
                let (response, send) = tx.send_request(request, !edge.duplex)?;
                if edge.duplex { upstream = Some(send); }
                let response = response.await?;
                check_response(&response)?;
                edge.window.sample(sent.elapsed());
                supports_fin = field(response.headers(), FIN, VERSION);
                let mut body = response.into_body();
                down_body(edge.window, move |cx, consumed| {
                    if consumed != 0 {
                        body.flow_control().release_capacity(consumed).map_err(io::Error::other)?;
                    }
                    body.poll_data(cx).map(|chunk| chunk.transpose().map_err(io::Error::other))
                })
            }
            Self::H3(mut tx, edge) => {
                let mut stream = tx.send_request(request).await?;
                stream.finish().await?;
                let response = stream.recv_response().await?;
                check_response(&response)?;
                supports_fin = field(response.headers(), FIN, VERSION);
                let mut sample = tokio::time::Instant::now();
                down_body(edge.window.clone(), move |cx, _| {
                    let data = std::task::ready!(stream.poll_recv_data(cx)).map_err(io::Error::other)?;
                    Poll::Ready(Ok(data.map(|mut buf| {
                        let now = tokio::time::Instant::now();
                        if now >= sample {
                            edge.window.sample(edge.connection.rtt());
                            sample = now + Duration::from_millis(200);
                        }
                        buf.copy_to_bytes(buf.remaining())
                    })))
                })
            }
        };
        probe::phase("prefix");
        let mut pre = [0; 4];
        out.read_exact(&mut pre).await?;
        let repair = want && &pre == REPAIR_PREAMBLE;
        let adaptive = repair || link && &pre == LINK_PREAMBLE;
        ensure!(
            adaptive || &pre == PREAMBLE,
            "unexpected CDN response prefix"
        );
        Ok((out, supports_fin, adaptive, repair, guarded && adaptive, upstream))
    }
    async fn post(&self, url: &str, data: Bytes) -> Result<(u16, bool)> {
        let mut request = self.request(url, true)?;
        if data.is_empty() {
            request.headers_mut().insert(FIN, VERSION.parse()?);
        }
        request
            .headers_mut()
            .insert("content-length", data.len().to_string().parse()?);
        match self.clone() {
            Self::H2(tx, _) => {
                let (r, mut body) = tx.ready().await?.send_request(request, data.is_empty())?;
                send(&mut body, data, true).await?;
                let res = r.await?;
                Ok((res.status().as_u16(), field(res.headers(), HEADER, VERSION)))
            }
            Self::H3(mut tx, _) => {
                let mut stream = tx.send_request(request).await?;
                if !data.is_empty() {
                    stream.send_data(data).await?;
                }
                stream.finish().await?;
                let res = stream.recv_response().await?;
                Ok((res.status().as_u16(), field(res.headers(), HEADER, VERSION)))
            }
        }
    }
}
fn check_response<B>(r: &http::Response<B>) -> Result<()> {
    probe::status(r.status().as_u16());
    ensure!(
        r.status() == http::StatusCode::OK
            && field(r.headers(), HEADER, VERSION)
            && binary(r.headers()),
        "invalid CDN GET response ({})",
        r.status()
    );
    Ok(())
}
fn retryable(code: u16) -> bool {
    matches!(code, 409 | 429 | 500 | 502 | 503 | 504)
}
async fn deliver(tx: Sender, url: String, data: Bytes, mut watch: Option<realtime::Watch>) -> Result<()> {
    // Keep the exact ciphertext and sequence for retries. Never replay a
    // complete session and never acknowledge an unrelated 204 page.
    for attempt in 0..4 {
        let request = timeout(Duration::from_secs(20), tx.post(&url, data.clone()));
        let reply = if let Some(gap) = watch.take() {
            // Cancel only an overdue split POST before reusing this slot.
            // The origin deduplicates by session and sequence. This counts
            // against the same four attempts, never a second logical write.
            tokio::select! {
                biased;
                response = request => response,
                _ = gap.retry() => continue,
            }
        } else {
            request.await
        };
        match reply {
            Ok(Ok((204, true))) => return Ok(()),
            Ok(Ok((status, _))) if !retryable(status) => bail!("invalid CDN ACK ({status})"),
            _ if attempt < 3 => sleep(Duration::from_millis(100 << attempt)).await,
            Ok(Ok((status, _))) => bail!("CDN upload retries exhausted (HTTP {status})"),
            Ok(Err(e)) => return Err(e).context("CDN upload retries exhausted"),
            Err(_) => bail!("CDN upload retry deadline"),
        }
    }
    bail!("CDN upload failed")
}
// HTTP acknowledgements can return in a different order from the POSTs.
// At most eight actual requests are live. A late small ACK can leave room
// for later POSTs, but even a missing head cannot overrun the origin queue.
const POSTS: usize = 8;

#[derive(Default)]
struct PostWindow {
    head: u64,
    entries: std::collections::VecDeque<(usize, bool)>,
    bytes: usize,
}
impl PostWindow {
    fn available(&self) -> usize {
        if self.entries.len() >= 2 * POSTS {
            return 0;
        }
        (POSTS * PACKET - self.bytes).min(PACKET)
    }

    fn issue(&mut self, n: usize) -> Result<u64> {
        ensure!(n != 0 && n <= self.available(), "CDN POST window exceeded");
        let seq = self.head.checked_add(self.entries.len() as u64).context("upload sequence limit")?;
        ensure!(seq != u64::MAX, "upload sequence limit");
        self.entries.push_back((n, false));
        self.bytes += n;
        Ok(seq)
    }

    fn ack(&mut self, seq: u64) -> Result<()> {
        let pos = seq.checked_sub(self.head).context("stale CDN ACK")?;
        self.entries.get_mut(usize::try_from(pos)?).context("unknown CDN ACK")?.1 = true;
        while let Some(&(n, true)) = self.entries.front() {
            self.bytes -= n;
            self.head += 1;
            self.entries.pop_front();
        }
        Ok(())
    }
}

// A previous short POST must never cap the next read at the unused tail
// of its allocation. Allow the entire current window without waiting to
// fill it. A small in-flight POST should not pin a full 128 KiB buffer.
async fn read_post(
    input: &mut (impl AsyncRead + Unpin),
    buf: &mut bytes::BytesMut,
    room: usize,
) -> io::Result<Bytes> {
    debug_assert!(buf.is_empty() && (1..=PACKET).contains(&room));
    if buf.capacity() < room {
        *buf = bytes::BytesMut::with_capacity(room);
    }
    let n = input.take(room as u64).read_buf(buf).await?;
    if n >= PACKET / 2 {
        return Ok(buf.split().freeze());
    }
    let body = Bytes::copy_from_slice(buf);
    buf.clear();
    Ok(body)
}

// No numbered POST, ACK window or intermediate body reassembly on WS.
// END_STREAM half-closes only this logical upload, not the shared socket.
async fn stream_upload(
    mut stream: h2::SendStream<Bytes>,
    mut input: tokio::io::ReadHalf<DuplexStream>,
) -> Result<()> {
    let mut buf = bytes::BytesMut::new();
    loop {
        let b = read_post(&mut input, &mut buf, FRAME).await?;
        if b.is_empty() {
            stream.send_data(Bytes::new(), true)?;
            return Ok(());
        }
        timeout(STALL, send(&mut stream, b, false)).await??;
    }
}

async fn upload(
    tx: Sender,
    path: String,
    mut input: tokio::io::ReadHalf<DuplexStream>,
    finish: Option<tokio::sync::oneshot::Sender<()>>,
    rtt: Duration,
) -> Result<()> {
    let mut pending = FuturesUnordered::new();
    let mut window = PostWindow::default();
    let mut cadence = matches!(tx, Sender::H2(..)).then(|| realtime::Cadence::new(rtt));
    let mut buf = bytes::BytesMut::new();
    let mut end = false;
    while !end || !pending.is_empty() {
        let room = window.available();
        let can_read = !end && room > 0 && pending.len() < POSTS;
        let due = cadence.as_ref().and_then(|c| c.next(pending.len()));
        tokio::select! {
            biased;
            Some(result) = pending.next(), if !pending.is_empty() => {
                let (seq, elapsed) = result?;
                window.ack(seq)?;
                if let Some(c) = cadence.as_mut() {
                    let later = window.entries.iter().filter(|e| e.1).count();
                    c.ack(window.head, later, elapsed);
                }
            },
            body = async {
                if let Some(at) = due.filter(|at| *at > tokio::time::Instant::now()) {
                    tokio::time::sleep_until(at).await;
                }
                read_post(&mut input, &mut buf, room).await
            }, if can_read => {
                let body = body?;
                if body.is_empty() { end = true; continue; }
                let seq = window.issue(body.len())?;
                let now = tokio::time::Instant::now();
                let watch = cadence.as_mut().and_then(|c| c.start(seq, body.len(), now));
                let task = deliver(tx.clone(), format!("{path}/{seq}"), body, watch);
                pending.push(async move { task.await.map(|()| (seq, now.elapsed())) });
            }
        }
    }
    ensure!(window.entries.is_empty(), "CDN ACK gap at EOF");
    // Every previous sequence was acknowledged. This empty, numbered
    // POST carries no user bytes and only follows a negotiated capability.
    if let Some(done) = finish {
        deliver(tx, format!("{path}/{}", window.head), Bytes::new(), None).await?;
        let _ = done.send(());
    }
    Ok(())
}
async fn download(
    mut input: impl AsyncBufRead + Unpin,
    mut out: tokio::io::WriteHalf<DuplexStream>,
    mut receipt: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    let streaming = receipt.is_some();
    let mut eof = false;
    let mut scratch = Vec::new();
    loop {
        // Only time network reads. Application backpressure cannot mimic a stalled CDN.
        // A trickled header cannot extend a frame to three stall periods.
        let until = tokio::time::Instant::now() + STALL;
        let mut h = [0; 4];
        if tokio::time::timeout_at(until, input.read(&mut h[..1])).await?? == 0 {
            ensure!(!streaming || (eof && receipt.is_none()), "incomplete CDN WS shutdown");
            if !eof { out.shutdown().await?; }
            return Ok(());
        }
        tokio::time::timeout_at(until, input.read_exact(&mut h[1..])).await??;
        if streaming && h == WS_EOF {
            ensure!(!eof, "duplicate CDN WS EOF");
            eof = true;
            out.shutdown().await?;
            continue;
        }
        if streaming && h == WS_ACK {
            let ack = receipt.take().context("duplicate CDN WS ACK")?;
            let _ = ack.send(());
            continue;
        }
        let n = u32::from_be_bytes(h) as usize;
        ensure!(n <= FRAME, "oversized CDN frame");
        if n == 0 {
            continue;
        }
        ensure!(!eof, "CDN data after EOF");
        // Never forward a truncated frame. Contiguous frames borrow the
        // HTTP buffer; only split frames need a reusable scratch allocation.
        let chunk = tokio::time::timeout_at(until, input.fill_buf()).await??;
        if chunk.len() >= n {
            out.write_all(&chunk[..n]).await?;
            input.consume(n);
        } else {
            if scratch.len() < n {
                scratch.resize(n, 0);
            }
            tokio::time::timeout_at(until, input.read_exact(&mut scratch[..n])).await??;
            out.write_all(&scratch[..n]).await?;
        }
    }
}

pub struct Client {
    windows: Hint,
    sni: String,
    path: String,
    tls: rustls::ClientConfig,
    pub key: ClientKey,
}
impl Client {
    pub fn new(sni: &str, path: &str, key: &str, ca: Option<&str>) -> Result<Self> {
        server_name(sni)?;
        ensure!(valid_path(path), "invalid CDN path");
        let mut roots = rustls::RootCertStore::empty();
        if let Some(path) = ca {
            let mut reader = BufReader::new(std::fs::File::open(path)?);
            for c in rustls_pemfile::certs(&mut reader) {
                roots.add(c?)?;
            }
            ensure!(!roots.is_empty(), "empty CDN CA file");
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            windows: Hint::default(),
            sni: sni.into(),
            path: path.into(),
            tls,
            key: ClientKey::parse(key)?,
        })
    }
    pub async fn connect_h2<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        tcp: T,
        pooled: bool,
    ) -> Result<Carrier> {
        self.connect_h2_burst(tcp, pooled, || 0).await
    }
    pub async fn connect_h2_burst<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        tcp: T,
        pooled: bool,
        cold_burst: impl FnOnce() -> usize + Send,
    ) -> Result<Carrier> {
        let mut tls = self.tls.clone();
        probe::phase("tls");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(server_name(&self.sni)?, tcp)
            .await?;
        ensure!(
            stream.get_ref().1.alpn_protocol() == Some(&b"h2"[..]),
            "CDN did not negotiate h2"
        );
        let guard_until = (pooled && cold_burst() >= 3)
            .then(|| tokio::time::Instant::now() + Duration::from_secs(3));
        self.h2_carrier(stream, pooled, guard_until, false).await
    }

    pub async fn connect_ws<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self, tcp:T, pooled:bool, port:u16,
    ) -> Result<Carrier> {
        let mut tls = self.tls.clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        probe::phase("tls");
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(server_name(&self.sni)?, tcp).await?;
        probe::phase("upgrade");
        let ws = websocket::client(stream, &self.sni, port, &self.path).await?;
        self.h2_carrier(ws, pooled, None, true).await
    }

    async fn h2_carrier<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self, stream: T, pooled: bool, guard_until: Option<tokio::time::Instant>, duplex: bool,
    ) -> Result<Carrier> {
        probe::phase("h2");
        let (window, mut updates) = EdgeWindow::new(&self.windows);
        let (tx, mut connection) = h2::client::Builder::new()
            .max_frame_size(64 * 1024)
            .initial_window_size(BASE_WINDOW)
            .initial_connection_window_size(2 * BASE_WINDOW)
            .max_header_list_size(HEADERS)
            .handshake(stream)
            .await?;
        Ok(Carrier::new(
            Sender::H2(tx, EdgeH2 { window, guard_until, duplex }),
            async move {
                loop {
                    tokio::select! {
                        _ = &mut connection => return,
                        size = updates.next() => {
                            updates.apply(size, |n| {
                                if connection.set_initial_window_size(n).is_err() { return false; }
                                connection.set_target_window_size(n + BASE_WINDOW);
                                if std::env::var_os("SB_TEST_TRACE").is_some() {
                                    eprintln!("SB-CDN H2 rx window {n}");
                                }
                                true
                            });
                        }
                    }
                }
            },
            pooled,
        ))
    }
    pub async fn connect_h3(
        &self,
        socket: std::net::UdpSocket,
        peer: SocketAddr,
        pooled: bool,
    ) -> Result<Carrier> {
        let mut tls = self.tls.clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut ep = quinn::Endpoint::new(
            Default::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        let cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
        let mut client = quinn::ClientConfig::new(Arc::new(cfg));
        let mut transport = quinn::TransportConfig::default();
        // QUIC only allows a live connection-level update. Each stream
        // stays limited by the current aggregate credit plus its own ceiling.
        let (window, mut updates) = EdgeWindow::new(&self.windows);
        transport.stream_receive_window((4 * BASE_WINDOW).into());
        transport.receive_window(BASE_WINDOW.into());
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        client.transport_config(Arc::new(transport));
        ep.set_default_client_config(client);
        let conn = ep.connect(peer, &self.sni)?.await?;
        let (mut driver, tx) = h3::client::builder()
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await?;
        Ok(Carrier::new(
            Sender::H3(tx, EdgeH3 { window, connection: conn.clone() }),
            async move {
                let idle = driver.wait_idle();
                tokio::pin!(idle);
                loop {
                    tokio::select! {
                        _ = &mut idle => break,
                        size = updates.next() => {
                            updates.apply(size, |n| {
                                conn.set_receive_window(n.into());
                                if std::env::var_os("SB_TEST_TRACE").is_some() {
                                    eprintln!("SB-CDN H3 rx window {n}");
                                }
                                true
                            });
                        }
                    }
                }
                drop(ep);
            },
            pooled,
        ))
    }
    pub async fn start(&self, wire: &Carrier) -> Result<Pending> {
        self.start_link(wire, false).await
    }
    pub async fn start_link(&self, wire: &Carrier, link: bool) -> Result<Pending> {
        let (tx, session) = wire.begin()?;
        let mut tasks = Tasks::default();
        tasks.session = Some(session);
        let id = u128::from_be_bytes(enc::random::<16>()?);
        let base = format!("https://{}{}", self.sni, self.path);
        let get_started = tokio::time::Instant::now();
        let (down, fin, adaptive, repair, queue_guard, upstream) = tx
            .get(&format!("{base}/down/{id:032x}"), link)
            .await?;
        let rtt = get_started.elapsed();
        ensure!(upstream.is_none() || fin, "CDN WS peer lacks stream close");
        let finish = if fin {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tasks.finish = Some(rx);
            Some(tx)
        } else {
            None
        };
        let (io, other) = duplex(BUFFER);
        let (reader, writer) = tokio::io::split(other);
        // An END_STREAM queued in h2 has not reached the origin yet.
        // Keep the driver leased until the peer consumes the upload.
        let (receipt, finish) = if upstream.is_some() { (finish, None) } else { (None, finish) };
        tasks.spawn(async move {
            let sending = async move {
                match upstream {
                    Some(stream) => stream_upload(stream, reader).await,
                    None => upload(tx, format!("{base}/up/{id:032x}"), reader, finish, rtt).await,
                }
            };
            tokio::try_join!(sending, download(down, writer, receipt))?;
            Ok(())
        });
        if let Some(session) = &tasks.session {
            session.ready();
        }
        Ok(Pending {
            io,
            tasks,
            adaptive,
            repair,
            queue_guard,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn short_post_does_not_fragment_the_next_full_window() -> io::Result<()> {
        let mut buf = bytes::BytesMut::new();
        let mut retained = Vec::new();
        for n in [1, 16000, PACKET - 20000, PACKET, 31, PACKET] {
            let data = vec![n as u8; n];
            let mut input = &data[..];
            let packet = read_post(&mut input, &mut buf, PACKET).await?;
            assert_eq!(&packet[..], &data);
            assert!(input.is_empty());
            retained.push(packet);
        }
        let mut partial = &b"abcdef"[..];
        assert_eq!(&read_post(&mut partial, &mut buf, 3).await?[..], b"abc");
        assert_eq!(&read_post(&mut partial, &mut buf, PACKET).await?[..], b"def");
        assert!(read_post(&mut partial, &mut buf, PACKET).await?.is_empty());
        assert_eq!(retained[0][0], 1);
        Ok(())
    }

    #[test]
    fn small_out_of_order_acks_keep_the_pipe_open_but_bound_the_gap() -> Result<()> {
        let mut w = PostWindow::default();
        assert_eq!(w.issue(99)?, 0);
        for i in 1..2 * POSTS {
            assert_eq!(w.issue(111)?, i as u64);
            w.ack(i as u64)?;
        }
        assert_eq!(w.available(), 0);
        assert!(w.issue(1).is_err());
        w.ack(0)?;
        assert_eq!(w.head, (2 * POSTS) as u64);
        assert!(w.entries.is_empty());
        assert!(w.ack(0).is_err());
        for _ in 0..POSTS {
            w.issue(PACKET)?;
        }
        assert_eq!(w.available(), 0);
        w.ack(w.head + 1)?;
        assert_eq!(w.available(), 0);
        w.ack(w.head)?;
        assert_eq!(w.available(), PACKET);
        Ok(())
    }

    #[tokio::test]
    async fn fragmented_headers_and_credit_return() -> Result<()> {
        use std::collections::VecDeque;
        let (window, _updates) = EdgeWindow::new(&Hint::default());
        let mut parts = VecDeque::from([
            &b"\x00"[..], b"\0\0\x02a", b"b\0\0", b"\0\0\0\0\0\x02cd"
        ]);
        let mut credits = Vec::new();
        let input = down_body(window, move |cx, n| {
            if n != 0 {
                credits.push(n);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let item = parts.pop_front().map(Bytes::from_static);
            if item.is_none() { assert_eq!(credits, [1, 4, 3, 8]); }
            Poll::Ready(Ok(item))
        });
        let (mut result, other) = duplex(64);
        let (_, writer) = tokio::io::split(other);
        download(input, writer, None).await?;
        let mut data = Vec::new();
        result.read_to_end(&mut data).await?;
        assert_eq!(data, b"abcd");
        Ok(())
    }

    #[test]
    fn ack_and_errors() {
        assert!(retryable(502) && retryable(504));
        assert!(!retryable(403) && !retryable(204));
        let mut h = http::HeaderMap::new();
        assert!(!field(&h, HEADER, VERSION));
        h.append(HEADER, "1".parse().unwrap());
        assert!(field(&h, HEADER, VERSION));
        h.append(HEADER, "1".parse().unwrap());
        assert!(!field(&h, HEADER, VERSION));
    }
    #[tokio::test]
    async fn heartbeat_and_truncation() -> Result<()> {
        for invalid in [false, true] {
            let (mut source, input) = duplex(64);
            let (mut result, other) = duplex(64);
            let (_, writer) = tokio::io::split(other);
            source.write_all(&[0, 0, 0, 0, 0, 0, 0, 2, 42]).await?;
            if !invalid {
                source.write_all(&[43]).await?
            }
            drop(source);
            assert_eq!(download(tokio::io::BufReader::new(input), writer, None).await.is_err(), invalid);
            let mut data = Vec::new();
            result.read_to_end(&mut data).await?;
            assert_eq!(data, if invalid { vec![] } else { vec![42, 43] });
        }
        Ok(())
    }

    #[tokio::test]
    async fn ws_half_closes_require_both_markers_and_reject_late_data() -> Result<()> {
        for (markers, valid) in [
            (vec![WS_ACK, WS_EOF], true),
            (vec![WS_EOF, WS_ACK], true),
            (vec![WS_EOF], false),
            (vec![WS_ACK], false),
            (vec![WS_EOF, WS_EOF, WS_ACK], false),
            (vec![WS_ACK, WS_ACK, WS_EOF], false),
            (vec![WS_EOF, 1u32.to_be_bytes(), WS_ACK], false),
        ] {
            let (tx, _rx) = tokio::sync::oneshot::channel();
            let (_peer, pipe) = duplex(32);
            let (_, writer) = tokio::io::split(pipe);
            let data = markers.concat();
            assert_eq!(download(&data[..], writer, Some(tx)).await.is_ok(), valid);
        }
        Ok(())
    }
}
