//! Optional Linux management over TLS. Plain HTTP retains the LAN-only guard.
//! TLS has a distinct router, credentials and origin, even on the same socket.
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use http::{HeaderValue, StatusCode, header};
use hyper_util::rt::{TokioIo, TokioTimer};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{LazyConfigAcceptor, server::TlsStream};
use tower::ServiceExt;

fn protected(path: &Path, dir: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if (if dir { !meta.is_dir() } else { !meta.is_file() })
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::other(
            "expected private Yacd directory (0700) or file (0600)",
        ));
    }
    Ok(())
}
fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
fn issue(dir: &Path, name: &str) -> io::Result<()> {
    // The CA private key is never exported. A compromised leaf cannot issue
    // certificates. Discarding this directory requires explicitly trusting a new CA.
    let now = time::OffsetDateTime::now_utc();
    let mut ca = CertificateParams::new(Vec::<String>::new()).map_err(io::Error::other)?;
    ca.not_before = now - time::Duration::days(1);
    ca.not_after = now + time::Duration::days(3652);
    ca.distinguished_name.push(
        DnType::CommonName,
        format!(
            "SB-Rust Yacd {}",
            name.split('.')
                .next()
                .unwrap_or("")
                .chars()
                .take(45)
                .collect::<String>()
        ),
    );
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(name.to_owned())],
        excluded_subtrees: vec![],
    });
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let signer = KeyPair::generate().map_err(io::Error::other)?;
    let root = ca.self_signed(&signer).map_err(io::Error::other)?;
    let mut leaf = CertificateParams::new(vec![name.to_owned()]).map_err(io::Error::other)?;
    leaf.not_before = ca.not_before;
    leaf.not_after = ca.not_after - time::Duration::days(1);
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.use_authority_key_identifier_extension = true;
    leaf.distinguished_name
        .push(DnType::CommonName, "SB-Rust Yacd");
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().map_err(io::Error::other)?;
    let cert = leaf
        .signed_by(&key, &Issuer::new(ca, signer))
        .map_err(io::Error::other)?;
    create(&dir.join("ca.crt"), root.pem().as_bytes())?;
    create(&dir.join("server.der"), cert.der().as_ref())?;
    create(&dir.join("server.key"), &key.serialize_der())?;
    create(
        &dir.join("token"),
        format!("{}\n", hex::encode(rand::random::<[u8; 32]>())).as_bytes(),
    )?;
    fs::File::open(dir)?.sync_all()
}

fn load(cwd: &str, name: &str) -> io::Result<(Arc<rustls::ServerConfig>, String)> {
    if !name.contains('.')
        || name.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(io::Error::other("invalid management hostname"));
    }
    let root = Path::new(cwd).join(".sb-yacd");
    if !root.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&root)?;
    }
    protected(&root, true)?;
    let dir = root.join(name);
    if !dir.try_exists()? {
        let tmp = root.join(format!(".new-{:016x}", rand::random::<u64>()));
        fs::DirBuilder::new().mode(0o700).create(&tmp)?;
        if let Err(e) = issue(&tmp, name).and_then(|_| fs::rename(&tmp, &dir)) {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e);
        }
        fs::File::open(&root)?.sync_all()?;
    }
    protected(&dir, true)?;
    for f in ["token", "server.der", "server.key", "ca.crt"] {
        protected(&dir.join(f), false)?;
    }
    let token = fs::read_to_string(dir.join("token"))?.trim().to_string();
    if token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(io::Error::other("invalid Yacd HTTPS token"));
    }
    let cert = CertificateDer::from(fs::read(dir.join("server.der"))?);
    let key =
        PrivateKeyDer::try_from(fs::read(dir.join("server.key"))?).map_err(io::Error::other)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(tls), token))
}

async fn validate(State(authority): State<Arc<str>>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let exact = |k, expected: &str| {
        let mut it = h.get_all(k).iter();
        it.next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case(expected))
            && it.next().is_none()
    };
    if req.uri().authority().is_some()
        || !exact(header::HOST, &authority)
        || (h.contains_key(header::ORIGIN)
            && !exact(header::ORIGIN, &format!("https://{authority}")))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

// Keep the permit in the transport so upgraded WebSockets count too.
struct Slot(TcpStream, OwnedSemaphorePermit);
impl AsyncRead for Slot {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let _permit = &self.1;
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Slot {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
async fn http1<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: T,
    peer: SocketAddr,
    app: Router,
) {
    let svc = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
        let mut req = req.map(Body::new);
        req.extensions_mut().insert(ConnectInfo(peer));
        app.clone().oneshot(super::rewrite_websocket_uri(req))
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(32768)
        .serve_connection(TokioIo::new(io), svc)
        .with_upgrades()
        .await;
}
// Keep the certificate, TLS session cache and authenticated router together.
// No domain is a default. Unknown SNI must never select the first certificate.
struct Site {
    tls: Arc<rustls::ServerConfig>,
    remote: Router,
}

#[derive(Clone)]
pub(super) struct Endpoint(Arc<HashMap<String, Site>>);

impl Endpoint {
    pub(super) async fn prepare(
        names: Vec<String>,
        cwd: String,
        port: u16,
        router: Router,
        has_yacd: bool,
    ) -> io::Result<Self> {
        tokio::task::spawn_blocking(move || {
            let mut sites = HashMap::new();
            for name in names {
                let domain = name.to_ascii_lowercase();
                if sites.contains_key(&domain) {
                    continue;
                }
                let (tls, token) = match load(&cwd, &domain) {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::error!(%domain, %error, "Yacd HTTPS disabled for this domain");
                        continue;
                    }
                };
                let app = router
                    .clone()
                    .route_layer(super::AuthMiddlewareLayer::new(token));
                let app = if has_yacd {
                    app.route_layer(middleware::from_fn(super::super::sb_ui::redirect_browser))
                } else {
                    app
                };
                let authority: Arc<str> = if port == 443 {
                    domain.as_str().into()
                } else {
                    format!("{domain}:{port}").into()
                };
                let remote = app.layer(middleware::from_fn_with_state(authority, validate));
                tracing::info!(%domain, port, "Yacd HTTPS enabled");
                sites.insert(domain, Site { tls, remote });
            }
            if sites.is_empty() {
                return Err(io::Error::other("no usable Yacd HTTPS domain"));
            }
            Ok(Self(Arc::new(sites)))
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn accept(&self, stream: Slot) -> Option<(TlsStream<Slot>, Router)> {
        let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
            .await
            .ok()?;
        let domain = hello.client_hello().server_name()?.to_ascii_lowercase();
        let site = self.0.get(&domain)?;
        let tls = hello.into_stream(site.tls.clone()).await.ok()?;
        if !tls.get_ref().1.server_name()?.eq_ignore_ascii_case(&domain) {
            return None;
        }
        Some((tls, site.remote.clone()))
    }

    pub(super) async fn serve(self, listener: TcpListener, local: Router) -> io::Result<()> {
        let lan = Arc::new(Semaphore::new(128));
        let wan = Arc::new(Semaphore::new(48));
        let mut tasks = JoinSet::new();
        loop {
            let (stream, peer) = tokio::select! {
                _=tasks.join_next(),if !tasks.is_empty()=>continue,
                pair=listener.accept()=>pair?,
            };
            let private = super::private_endpoint(peer.ip());
            let Ok(permit) = (if private { &lan } else { &wan })
                .clone()
                .try_acquire_owned()
            else {
                continue;
            };
            let endpoint = self.clone();
            let local = local.clone();
            tasks.spawn(async move {
                let stream = Slot(stream, permit);
                let deadline = Duration::from_secs(5);
                if private {
                    let mut head = [0];
                    if !matches!(timeout(deadline, stream.0.peek(&mut head)).await, Ok(Ok(1))) {
                        return;
                    }
                    if head[0] != 22 {
                        return http1(stream, peer, local).await;
                    }
                }
                // One timeout covers both reading ClientHello and the TLS handshake.
                if let Ok(Some((tls, remote))) = timeout(deadline, endpoint.accept(stream)).await {
                    http1(tls, peer, remote).await;
                }
            });
        }
    }
}
