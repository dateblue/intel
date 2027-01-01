use super::*;
mod carrier;
use anyhow::bail;
use bytes::Buf;
pub use carrier::{Carrier, snapshot};
use futures::{StreamExt, stream::FuturesOrdered};
use std::{
    io::{self, BufReader},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as Cx, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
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
    pub adaptive: bool,
    io: DuplexStream,
    tasks: Tasks,
}
impl Pending {
    // Switching carriers is only allowed before entering this method.
    pub async fn authenticate(mut self, key: &ClientKey) -> Result<Tunnel> {
        let keys = timeout(Duration::from_secs(12), key.handshake(&mut self.io))
            .await
            .context("CDN ENC handshake timeout")??;
        let (io, inner) = duplex(BUFFER);
        self.tasks.spawn(keys.pump(self.io, inner));
        Ok(Tunnel {
            io,
            tasks: self.tasks,
        })
    }
}

// Each download measures its own delivery. Only the H2 driver may
// change SETTINGS. Reuse the direct path's initial per-flow budget.
const CEILING: usize = 8 << 20;
struct EdgeRamp {
    credit: std::sync::atomic::AtomicUsize,
    grow: tokio::sync::Notify,
}

#[derive(Clone)]
enum Sender {
    H2(h2::client::SendRequest<Bytes>, Option<Arc<EdgeRamp>>),
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>),
}
impl Sender {
    fn request(&self, url: &str, post: bool) -> Result<http::Request<()>> {
        let version = match self {
            Self::H2(..) => http::Version::HTTP_2,
            Self::H3(_) => http::Version::HTTP_3,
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
        jobs: &mut Tasks,
        link: bool,
    ) -> Result<(DuplexStream, bool, bool, bool)> {
        let supports_fin;
        let mut request = self.request(url, false)?;
        if link {
            request.headers_mut().insert(
                sb_h2::link::HEADER,
                http::HeaderValue::from_static(sb_h2::link::VERSION),
            );
        }
        let want = link && matches!(self, Self::H2(..)) && sb_h2::link::offer_repair(request.headers_mut());
        let (mut out, mut sink) = duplex(BUFFER);
        match self.clone() {
            Self::H2(tx, ramp) => {
                let mut tx = tx.ready().await?;
                let sent = tokio::time::Instant::now();
                let response = tx.send_request(request, true)?.0.await?;
                let rtt = sent.elapsed().as_millis().clamp(6, 300) as usize;
                check_response(&response)?;
                supports_fin = field(response.headers(), FIN, VERSION);
                let mut body = response.into_body();
                jobs.spawn(async move {
                    let mut flight = sb_h2::BurstSample::default();
                    while let Some(data) = body.data().await {
                        let buf = data?;
                        let size = ramp.as_ref().map_or(0, |r| r.credit.load(std::sync::atomic::Ordering::Relaxed));
                        let started = (size != 0).then(tokio::time::Instant::now);
                        sink.write_all(&buf).await?;
                        body.flow_control().release_capacity(buf.len())?;
                        if let (Some(r), Some(start)) = (&ramp, started) {
                            let now = tokio::time::Instant::now();
                            let blocked = now.duration_since(start) >= Duration::from_millis(2);
                            if flight.filled(now, buf.len(), size, rtt, blocked) {
                                r.grow.notify_one();
                            }
                        }
                    }
                    Ok(())
                });
            }
            Self::H3(mut tx) => {
                let mut stream = tx.send_request(request).await?;
                stream.finish().await?;
                let response = stream.recv_response().await?;
                check_response(&response)?;
                supports_fin = field(response.headers(), FIN, VERSION);
                jobs.spawn(async move {
                    while let Some(mut buf) = stream.recv_data().await? {
                        let bytes = buf.copy_to_bytes(buf.remaining());
                        sink.write_all(&bytes).await?;
                    }
                    Ok(())
                });
            }
        }
        let mut pre = [0; 4];
        out.read_exact(&mut pre).await?;
        let repair = want && &pre == REPAIR_PREAMBLE;
        let adaptive = repair || link && &pre == LINK_PREAMBLE;
        ensure!(
            adaptive || &pre == PREAMBLE,
            "unexpected CDN response prefix"
        );
        Ok((out, supports_fin, adaptive, repair))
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
            Self::H3(mut tx) => {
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
async fn deliver(tx: Sender, url: String, data: Bytes) -> Result<()> {
    // Keep the exact ciphertext and sequence for retries. Never replay a
    // complete session and never acknowledge an unrelated 204 page.
    for attempt in 0..4 {
        let reply = timeout(Duration::from_secs(20), tx.post(&url, data.clone())).await;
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
async fn upload(
    tx: Sender,
    path: String,
    mut input: tokio::io::ReadHalf<DuplexStream>,
    finish: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    let mut pending = FuturesOrdered::new();
    let mut buf = vec![0; PACKET];
    let mut seq = 0u64;
    let mut end = false;
    while !end || !pending.is_empty() {
        tokio::select! {
            biased;
            ack=pending.next(),if !pending.is_empty()=>{ if let Some(result)=ack { result?; } },
            n=input.read(&mut buf),if !end && pending.len()<8=>{
                let n=n?;
                if n==0 {end=true;continue}
                pending.push_back(deliver(tx.clone(),format!("{path}/{seq}"),Bytes::copy_from_slice(&buf[..n])));
                seq=seq.checked_add(1).context("upload sequence limit")?;
            }
        }
    }
    // Every previous sequence was acknowledged. This empty, numbered
    // POST carries no user bytes and only follows a negotiated capability.
    if let Some(done) = finish {
        deliver(tx, format!("{path}/{seq}"), Bytes::new()).await?;
        let _ = done.send(());
    }
    Ok(())
}
async fn download(
    mut input: DuplexStream,
    mut out: tokio::io::WriteHalf<DuplexStream>,
) -> Result<()> {
    let mut buf = vec![0; FRAME];
    loop {
        // Only time network reads. Application backpressure cannot mimic a stalled CDN.
        // A trickled header cannot extend a frame to three stall periods.
        let until = tokio::time::Instant::now() + STALL;
        let mut h = [0; 4];
        if tokio::time::timeout_at(until, input.read(&mut h[..1])).await?? == 0 {
            out.shutdown().await?;
            return Ok(());
        }
        tokio::time::timeout_at(until, input.read_exact(&mut h[1..])).await??;
        let n = u32::from_be_bytes(h) as usize;
        ensure!(n <= FRAME, "oversized CDN frame");
        if n == 0 {
            continue;
        }
        tokio::time::timeout_at(until, input.read_exact(&mut buf[..n])).await??;
        out.write_all(&buf[..n]).await?;
    }
}

pub struct Client {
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
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(server_name(&self.sni)?, tcp)
            .await?;
        ensure!(
            stream.get_ref().1.alpn_protocol() == Some(&b"h2"[..]),
            "CDN did not negotiate h2"
        );
        let credit = if pooled { sb_h2::burst_credit(cold_burst()) } else { 0 };
        let ramp = (credit != 0).then(|| Arc::new(EdgeRamp {
            credit: credit.into(),
            grow: tokio::sync::Notify::new(),
        }));
        let initial = if credit != 0 { credit } else if pooled { CEILING } else { 4 << 20 };
        let (tx, mut connection) = h2::client::Builder::new()
            .initial_window_size(initial as u32)
            .initial_connection_window_size(if pooled { 16 << 20 } else { 8 << 20 })
            .max_header_list_size(HEADERS)
            .handshake(stream)
            .await?;
        Ok(Carrier::new(
            Sender::H2(tx, ramp.clone()),
            async move {
                if let Some(r) = ramp {
                    use std::sync::atomic::Ordering::Relaxed;
                    while r.credit.load(Relaxed) != 0 {
                        tokio::select! {
                            _ = &mut connection => return,
                            _ = r.grow.notified() => {
                                let next = (r.credit.load(Relaxed) * 2).min(CEILING);
                                if connection.set_initial_window_size(next as u32).is_ok() {
                                    r.credit.store(if next == CEILING { 0 } else { next }, Relaxed);
                                }
                            }
                        }
                    }
                }
                let _ = connection.await;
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
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        client.transport_config(Arc::new(transport));
        ep.set_default_client_config(client);
        let conn = ep.connect(peer, &self.sni)?.await?;
        let (mut driver, tx) = h3::client::builder()
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
            .await?;
        Ok(Carrier::new(
            Sender::H3(tx),
            async move {
                let _ = driver.wait_idle().await;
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
        let (down, fin, adaptive, repair) = tx
            .get(&format!("{base}/down/{id:032x}"), &mut tasks, link)
            .await?;
        let finish = if fin {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tasks.finish = Some(rx);
            Some(tx)
        } else {
            None
        };
        let (io, other) = duplex(BUFFER);
        let (reader, writer) = tokio::io::split(other);
        tasks.spawn(async move {
            tokio::try_join!(
                upload(tx, format!("{base}/up/{id:032x}"), reader, finish),
                download(down, writer)
            )?;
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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            assert_eq!(download(input, writer).await.is_err(), invalid);
            let mut data = Vec::new();
            result.read_to_end(&mut data).await?;
            assert_eq!(data, if invalid { vec![] } else { vec![42, 43] });
        }
        Ok(())
    }
}
