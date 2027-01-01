//! Private SB-XHTTP Vision profile, reachable only after REALITY + h2.
//! "Direct" here always means the same authenticated HTTP/2 DATA stream.
//! No socket descriptor, outer TLS record, or connection-level bytes escape.
use super::stream::VlessStream;
use crate::{
    common::io::{SendHeader, chunked::{ChunkDecoder, ChunkedReads, ChunkedStream, Frame}},
    proxy::{AnyStream, ProxyStream, transport::splice_tls::{RecordReads, record_reads}},
    session::SocksAddr,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::{Buf, BufMut, BytesMut};
use http::{HeaderMap, HeaderValue};
use rustls::{pki_types::{CertificateDer, PrivateKeyDer, ServerName}, version::TLS13};
use std::{
    io::{self, Read},
    pin::Pin,
    sync::{Arc, atomic::{AtomicBool, Ordering::{Acquire, Release}}},
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, time::timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

#[path = "sb_vision_probe.rs"]
mod probe;
use probe::Hello;

pub const FLOW: &str = "xtls-rprx-vision";
const NAME: &str = "sbxhttp-vision.internal";
const ALPN: &[u8] = b"sbxhttp-vision/1";
const DEADLINE: Duration = Duration::from_secs(10);
const MORE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;

fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}

fn timed_out(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SB-XHTTP inner TLS deadline")
}

/// One ephemeral certificate per listener. The authenticated outer connection
/// conveys the public certificate. No disk key or additional trust store.
pub struct Acceptor {
    tls: TlsAcceptor,
    der: HeaderValue,
}

impl Acceptor {
    pub fn new() -> io::Result<Self> {
        let identity = rcgen::generate_simple_self_signed(vec![NAME.to_owned()])
            .map_err(io::Error::other)?;
        let key = PrivateKeyDer::try_from(identity.signing_key.serialize_der())
            .map_err(io::Error::other)?;
        let cert = identity.cert.der().clone();
        let der = HeaderValue::from_str(&STANDARD.encode(cert.as_ref())).map_err(io::Error::other)?;
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        )).with_protocol_versions(&[&TLS13]).map_err(io::Error::other)?
            .with_no_client_auth().with_single_cert(vec![cert], key).map_err(io::Error::other)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.send_tls13_tickets = 0;
        Ok(Self { tls: TlsAcceptor::from(Arc::new(config)), der })
    }

    pub fn decorate(&self, h: &mut HeaderMap) {
        h.insert(sb_h2::VISION_HEADER, HeaderValue::from_static(sb_h2::VISION_MODE));
        h.insert(sb_h2::VISION_CERT, self.der.clone());
    }

    pub async fn accept(&self, h2: impl ProxyStream + 'static) -> io::Result<Carrier> {
        let tls = timeout(DEADLINE, self.tls.accept(record_reads(Box::new(h2))))
            .await.map_err(timed_out)??;
        if tls.get_ref().1.server_name() != Some(NAME) {
            return Err(invalid("unexpected inner SNI"));
        }
        Carrier::new(tls.into())
    }
}

async fn establish(h2: impl ProxyStream + 'static, cert: HeaderValue) -> io::Result<Carrier> {
    if cert.as_bytes().len() > 4096 { return Err(invalid("oversized Vision certificate")); }
    let der = CertificateDer::from(STANDARD.decode(cert.as_bytes()).map_err(io::Error::other)?);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).map_err(io::Error::other)?;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    )).with_protocol_versions(&[&TLS13]).map_err(io::Error::other)?
        .with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    let name = ServerName::try_from(NAME).map_err(io::Error::other)?;
    let connector = TlsConnector::from(Arc::new(config));
    let tls = timeout(DEADLINE, connector.connect(name, record_reads(Box::new(h2))))
        .await.map_err(timed_out)??;
    if tls.get_ref().1.peer_certificates().and_then(|chain| chain.first()) != Some(&der) {
        return Err(invalid("Vision certificate mismatch"));
    }
    Carrier::new(tls.into())
}

pub(super) async fn client(
    h2: impl ProxyStream + 'static, cert: HeaderValue, id: &str, destination: &SocksAddr, udp: bool,
) -> io::Result<AnyStream> {
    let uuid = uuid::Uuid::parse_str(id).map_err(io::Error::other)?.into_bytes();
    let inner = establish(h2, cert).await?;
    let flags = inner.flags.clone();
    let vless = SendHeader::new(VlessStream::new(
        Box::new(inner), id, destination, udp, (!udp).then(|| FLOW.to_string()),
    )?);
    // The private UDP path keeps its length-prefixed datagrams inside TLS.
    // UDP is never advertised as a Vision TCP flow.
    if udp { return Ok(Box::new(vless)); }
    Ok(Box::new(Framed::new(Box::new(vless), uuid, flags, false)))
}

#[derive(Default)]
struct Flags {
    read_direct: AtomicBool,
    write_direct: AtomicBool,
    seen_tls13: AtomicBool,
}

/// The TLS IO only reads one complete ciphertext record at a time. All
/// pre-fetched H2 bytes remain in RecordReads when a direction switches.
pub struct Carrier {
    tls: Box<TlsStream<RecordReads>>,
    flags: Arc<Flags>,
    reading_h2: bool,
}

impl Carrier {
    fn new(tls: TlsStream<RecordReads>) -> io::Result<Self> {
        if tls.get_ref().1.alpn_protocol() != Some(ALPN)
            || tls.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(invalid("SB-XHTTP inner TLS 1.3 / ALPN mismatch"));
        }
        Ok(Self { tls: Box::new(tls), flags: Arc::default(), reading_h2: false })
    }

    pub fn frame_server(self, uuid: [u8; 16]) -> Framed {
        let flags = self.flags.clone();
        Framed::new(Box::new(self), uuid, flags, true)
    }

    fn writer(&mut self) -> &mut (dyn AsyncWrite + Unpin + '_) {
        if self.flags.write_direct.load(Acquire) {
            self.tls.get_mut().0
        } else {
            &mut *self.tls
        }
    }
}

impl AsyncRead for Carrier {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        if !this.flags.read_direct.load(Acquire) {
            return Pin::new(&mut *this.tls).poll_read(cx, buf);
        }
        if !this.reading_h2 {
            // Drain any plaintext that was already authenticated. Do not
            // poll rustls for another record after the DIRECT frame.
            let dst = buf.initialize_unfilled();
            let result = match &mut *this.tls {
                TlsStream::Client(s) => s.get_mut().1.reader().read(dst),
                TlsStream::Server(s) => s.get_mut().1.reader().read(dst),
            };
            match result {
                Ok(n) if n != 0 => { buf.advance(n); return Poll::Ready(Ok(())); }
                Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Poll::Ready(Err(e)),
                _ => {}
            }
            this.tls.get_mut().0.0.set_passthrough();
            this.reading_h2 = true;
        }
        Pin::new(this.tls.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Carrier {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self.writer()).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.writer()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.writer()).poll_shutdown(cx)
    }
}
impl ProxyStream for Carrier {}

struct Decoder {
    uuid: Option<[u8; 16]>,
    flags: Arc<Flags>,
    hello: Option<Hello>,
}

impl ChunkDecoder for Decoder {
    fn header_len(&self) -> usize { if self.uuid.is_some() { 21 } else { 5 } }

    fn body_len(&mut self, head: &[u8]) -> io::Result<usize> {
        if let Some(id) = self.uuid && head[..16] != id {
            return Err(invalid("invalid Vision prefix"));
        }
        let h = &head[head.len() - 5..];
        if h[0] > DIRECT { return Err(invalid("invalid Vision command")); }
        let content = usize::from(u16::from_be_bytes([h[1], h[2]]));
        let padding = usize::from(u16::from_be_bytes([h[3], h[4]]));
        if content + padding > 65535 { return Err(invalid("oversized Vision frame")); }
        Ok(content + padding)
    }

    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
        let start = self.header_len();
        self.uuid = None;
        let h = &frame[start-5..start];
        let end = start + usize::from(u16::from_be_bytes([h[1], h[2]]));
        if let Some(probe) = &mut self.hello {
            if probe.feed(&frame[start..end]) {
                self.flags.seen_tls13.store(true, Release);
            }
        }
        match h[0] {
            MORE => Ok(Frame::Data(start..end)),
            END => Ok(Frame::Last(start..end)),
            DIRECT if self.flags.seen_tls13.load(Acquire) => {
                self.flags.read_direct.store(true, Release);
                Ok(Frame::Last(start..end))
            }
            _ => Err(invalid("unexpected Vision DIRECT without a TLS 1.3 ServerHello")),
        }
    }
}

pub struct Framed {
    io: ChunkedReads<AnyStream, Decoder>,
    flags: Arc<Flags>,
    send_id: Option<[u8; 16]>,
    hello: Option<Hello>,
    records: probe::Records,
    pending: BytesMut,
    command: u8,
    framed: bool,
    frames: u8,
    flushing: bool,
    parked: bool,
    closed: bool,
}

impl Framed {
    fn new(io: AnyStream, uuid: [u8; 16], flags: Arc<Flags>, server: bool) -> Self {
        let decode = Decoder {
            uuid: Some(uuid), flags: flags.clone(), hello: (!server).then(Hello::default),
        };
        Self {
            io: ChunkedReads(ChunkedStream::new(io, decode)),
            flags, send_id: Some(uuid), hello: server.then(Hello::default),
            records: probe::Records::default(),
            pending: BytesMut::new(), command: MORE, framed: true, frames: 0,
            flushing: false, parked: false, closed: false,
        }
    }

    fn enqueue(&mut self, data: &[u8]) -> usize {
        if let Some(probe) = &mut self.hello {
            if probe.feed(data) { self.flags.seen_tls13.store(true, Release); }
        }
        let tls13 = self.flags.seen_tls13.load(Acquire);
        let tls = tls13 || data.starts_with(&[22, 3]) || data.starts_with(&[20, 3]);
        let end = self.records.consume(data, tls13);
        let data = &data[..end.unwrap_or(data.len())];
        self.frames = self.frames.saturating_add(1);
        // Keep the short fallback for non-TLS streams. Give fragmented TLS
        // some extra observations, without queueing data to fill a record.
        let rejected = self.hello.as_ref().is_some_and(Hello::rejected);
        let limit = if self.records.tracking() && !rejected { 32 } else { 8 };
        self.command = if end.is_some() {
            DIRECT
        } else if self.frames >= limit {
            END
        } else {
            MORE
        };
        let pad = if tls && data.len() < 900 {
            900 - data.len() + rand::random_range(0usize..500)
        } else {
            rand::random_range(0usize..256)
        };
        self.pending.reserve(data.len()+pad+5+if self.send_id.is_some(){16}else{0});
        if let Some(id) = self.send_id.take() { self.pending.put_slice(&id); }
        self.pending.put_u8(self.command);
        self.pending.put_u16(data.len() as u16);
        self.pending.put_u16(pad as u16);
        self.pending.put_slice(data);
        let n = self.pending.len();
        self.pending.resize(n + pad, 0);
        rand::fill(&mut self.pending[n..]);
        self.flushing = true;
        data.len()
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending))?;
            if n == 0 { return Poll::Ready(Err(io::ErrorKind::WriteZero.into())); }
            if n==self.pending.len() { self.pending.clear(); }
            else { self.pending.advance(n); }
        }
        // Do not signal the writer until the last inner ciphertext is on h2.
        if self.flushing {
            ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.flushing = false;
            if self.command != MORE {
                self.framed = false;
                self.pending = BytesMut::new();
                if self.command == DIRECT {
                    self.flags.write_direct.store(true, Release);
                    if std::env::var_os("SB_TEST_TRACE").is_some() {
                        eprintln!("SB-XHTTP Vision DIRECT over h2");
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn drain_writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.parked = true;
        let status = self.drain(cx);
        if status.is_ready() { self.parked = false; }
        status
    }
}

impl AsyncRead for Framed {
    fn poll_read(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.parked && self.flushing && let Poll::Ready(Err(e)) = self.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Framed {
    fn poll_write(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed { return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())); }
        ready!(self.drain_writer(cx))?;
        if !self.framed { return Pin::new(&mut self.io).poll_write(cx, b); }
        if b.is_empty() { return Poll::Ready(Ok(0)); }
        // A coalesced tail must be retried by the caller after drain()
        // has flushed the DIRECT frame under the old inner TLS state.
        let n = self.enqueue(&b[..b.len().min(8192)]);
        // The entire accepted prefix is owned by pending. Even on Pending
        // the caller may safely drop its buffer or cancel the next write.
        if let Poll::Ready(Err(e)) = self.drain(cx) { return Poll::Ready(Err(e)); }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_writer(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed = true;
        ready!(self.drain_writer(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
impl ProxyStream for Framed {}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub fn check_frame_padding() {
    let (io, _peer) = tokio::io::duplex(4096);
    let id = [0x61; 16];
    let mut stream = Framed::new(Box::new(io), id, Arc::default(), false);
    let payload = [22, 3, 3, 0, 1, 0];
    stream.pending.resize(2048, 0xfe);
    stream.pending.clear();
    assert_eq!(stream.enqueue(&payload), payload.len());
    let frame = &stream.pending[..];
    assert_eq!(&frame[..16], &id);
    let body = usize::from(u16::from_be_bytes([frame[17], frame[18]]));
    let pad = usize::from(u16::from_be_bytes([frame[19], frame[20]]));
    assert_eq!(body, payload.len());
    assert_eq!(&frame[21..21 + body], &payload);
    assert_eq!(frame.len(), 21 + body + pad);
    assert!((900..1400).contains(&(body + pad)));
    assert!(!frame[21 + body..].iter().all(|b| *b == 0xfe));
}
