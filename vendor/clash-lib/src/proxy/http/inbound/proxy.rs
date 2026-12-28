use crate::common::socket_mark::SocketMark;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use futures::{TryFutureExt, future::BoxFuture};

use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::Incoming,
    server::conn::http1,
    upgrade::{OnUpgrade, Upgraded},
};

use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo, TokioTimer},
};

type HttpClient = Client<Connector, Incoming>;
use tracing::{debug, instrument, warn};

use crate::{
    app::dispatcher::{Dispatcher, relay::copy_buf_bidirectional_with_timeout},
    common::{auth::ThreadSafeAuthenticator, errors::map_io_error, io::join_prefixed},
    proxy::{AnyStream, ProxyError},
    session::{Network, Session, SocksAddr, Type},
};

use super::{auth::authenticate_req, connector::Connector};

pub fn maybe_socks_addr(r: &Uri) -> Option<SocksAddr> {
    let port = r
        .port_u16()
        .unwrap_or(match r.scheme().map(|s| s.as_str()).unwrap_or("http") {
            "http" => 80 as _,
            s if s.eq_ignore_ascii_case("ws") => 80 as _,
            "https" => 443 as _,
            _ => return None,
        });

    r.host().map(|x| {
        // An IPv6 host keeps its brackets.
        if let Ok(ip) = x.trim_matches(['[', ']']).parse::<IpAddr>() {
            SocksAddr::Ip((ip, port).into())
        } else {
            SocksAddr::Domain(x.to_string(), port)
        }
    })
}

// RFC 9110 §9.3.6 requires an explicit host and port. Do not apply
// ordinary HTTP's port 80 default to a malformed tunnel request.
fn connect_target(uri: &Uri) -> Option<SocksAddr> {
    let authority = uri.authority()?;
    if uri.scheme().is_some()
        || uri.path_and_query().is_some()
        || authority.as_str().contains('@')
        || authority.host().is_empty()
        || authority.port_u16()? == 0
    {
        return None;
    }
    maybe_socks_addr(uri)
}

fn connect_response(status: StatusCode) -> Response<BoxBody<Bytes, std::io::Error>> {
    let mut response = Response::new(Empty::new().map_err(map_io_error).boxed());
    *response.status_mut() = status;
    // Discard any speculative TLS bytes on failure, never parse them as HTTP.
    if !status.is_success() {
        response.headers_mut().insert(
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("close"),
        );
    }
    response
}

async fn connect(
    mut req: Request<Incoming>,
    src: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    fw_mark: Option<SocketMark>,
) -> StatusCode {
    use std::io::ErrorKind;
    use tokio::time::timeout;
    let Some(destination) = connect_target(req.uri()) else {
        return StatusCode::BAD_REQUEST;
    };
    if req.headers().contains_key(hyper::header::TRANSFER_ENCODING)
        || req
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .is_some_and(|v| v != "0")
    {
        return StatusCode::BAD_REQUEST;
    }
    let session = Session {
        network: Network::Tcp,
        typ: Type::HttpConnect,
        source: src,
        destination,
        so_mark: fw_mark,
        ..Default::default()
    };
    // Keep the dial inline: a dropped request cancels it. No probe connection,
    // second DNS lookup or separate routing path for the subsequent relay.
    let prepared = match timeout(
        Duration::from_secs(20),
        dispatcher.prepare_http_connect(session),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(ErrorKind::PermissionDenied)) => return StatusCode::FORBIDDEN,
        Err(_) | Ok(Err(ErrorKind::TimedOut)) => return StatusCode::GATEWAY_TIMEOUT,
        Ok(Err(_)) => return StatusCode::BAD_GATEWAY,
    };
    // Hyper only completes OnUpgrade after we return 200 to the client.
    let upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        match timeout(Duration::from_secs(10), upgrade).await {
            Ok(Ok(upgraded)) => match into_stream(upgraded) {
                Some(stream) => prepared.relay(stream).await,
                None => warn!("HTTP CONNECT on an unknown stream"),
            },
            Ok(Err(e)) => debug!("HTTP CONNECT upgrade failed: {e}"),
            Err(_) => debug!("HTTP CONNECT upgrade timed out"),
        }
    });
    StatusCode::OK
}

/// Takes the client's stream back from hyper, which may have read ahead.
fn into_stream(upgraded: Upgraded) -> Option<AnyStream> {
    let parts = upgraded.downcast::<TokioIo<AnyStream>>().ok()?;
    let (r, w) = tokio::io::split(parts.io.into_inner());
    Some(join_prefixed(&parts.read_buf, r, w))
}

async fn proxy(
    mut req: Request<hyper::body::Incoming>,
    src: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<SocketMark>,
    client: HttpClient,
) -> Result<Response<BoxBody<Bytes, std::io::Error>>, ProxyError> {
    if authenticator.enabled()
        && let Some(res) = authenticate_req(&req, authenticator)
    {
        return Ok(res);
    }

    #[cfg(target_os = "android")]
    let stats = crate::hotspot::device(src.ip());
    if req.method() == Method::CONNECT {
        #[cfg(target_os = "android")]
        if let Some(d) = &stats {
            d.connect_start();
        }
        let status = connect(req, src, dispatcher, fw_mark).await;
        #[cfg(target_os = "android")]
        if let Some(d) = stats {
            d.connect_result(status.as_u16());
        }
        Ok(connect_response(status))
    } else {
        #[cfg(target_os = "android")]
        if let Some(d) = stats {
            d.http();
        }
        // This forwarder speaks plaintext HTTP. TLS requires CONNECT.
        // Keep explicit WS for clients using the HTTP/1.1 Upgrade path.
        if let Some(scheme) = req.uri().scheme_str()
            && !scheme.eq_ignore_ascii_case("http")
            && !(scheme.eq_ignore_ascii_case("ws")
                && req.headers().get(hyper::header::UPGRADE)
                    .is_some_and(|u| u.as_bytes().eq_ignore_ascii_case(b"websocket"))) {
            return Ok(connect_response(StatusCode::NOT_IMPLEMENTED));
        }
        // The proxy credentials are for us, not the target.
        req.headers_mut().remove(hyper::header::PROXY_AUTHORIZATION);
        req.headers_mut().remove("proxy-connection");
        let downstream = hyper::upgrade::on(&mut req);
        match client
            .request(req)
            .map_err(|x| ProxyError::General(x.to_string()))
            .await
        {
            Ok(mut res) => {
                if res.status() == hyper::StatusCode::SWITCHING_PROTOCOLS {
                    let upstream = hyper::upgrade::on(&mut res);
                    tokio::spawn(async move {
                        if let Err(e) = tunnel(downstream, upstream).await {
                            debug!("http proxy upgrade from {src} ended: {e}");
                        }
                    });
                }
                Ok(res.map(|b| b.map_err(map_io_error).boxed()))
            }
            Err(e) => {
                warn!("http proxy error: {}", e);
                Ok(Response::builder()
                    .status(hyper::StatusCode::BAD_GATEWAY)
                    .body(Empty::new().map_err(map_io_error).boxed())
                    .unwrap())
            }
        }
    }
}

/// Relays an upgraded connection, such as a WebSocket.
async fn tunnel(downstream: OnUpgrade, upstream: OnUpgrade) -> Result<(), ProxyError> {
    const TIMEOUT: Duration = Duration::from_secs(10);
    let upgraded = futures::future::try_join(downstream, upstream);
    let (downstream, upstream) = tokio::time::timeout(TIMEOUT, upgraded)
        .await
        .map_err(|_| ProxyError::General("upgrade timed out".to_owned()))?
        .map_err(|e| ProxyError::General(e.to_string()))?;
    copy_buf_bidirectional_with_timeout(
        &mut TokioIo::new(downstream),
        &mut TokioIo::new(upstream),
        16 * 1024,
        TIMEOUT,
        TIMEOUT,
        None,
    )
    .await
    .map_err(|e| ProxyError::General(format!("{e:?}")))?;
    Ok(())
}

struct ProxyService {
    src: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<SocketMark>,
    client: HttpClient,
}

impl hyper::service::Service<Request<hyper::body::Incoming>> for ProxyService {
    type Error = ProxyError;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;
    type Response = Response<BoxBody<Bytes, std::io::Error>>;

    fn call(&self, req: Request<Incoming>) -> Self::Future {
        Box::pin(proxy(
            req,
            self.src,
            self.dispatcher.clone(),
            self.authenticator.clone(),
            self.fw_mark,
            self.client.clone(),
        ))
    }
}

#[instrument(skip(stream, dispatcher, authenticator))]
pub async fn handle(
    stream: TokioIo<AnyStream>,
    src: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,
    fw_mark: Option<SocketMark>,
) {
    let client = Client::builder(TokioExecutor::new())
        .http1_title_case_headers(true)
        .http1_preserve_header_case(true)
        .pool_timer(TokioTimer::new())
        .pool_max_idle_per_host(4)
        .build(Connector::new(src, dispatcher.clone(), fw_mark));

    let result = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(
            stream,
            ProxyService {
                src,
                dispatcher,
                authenticator,
                fw_mark,
                client,
            },
        )
        .with_upgrades()
        .await;

    if let Err(http_err) = result {
        warn!("Error while serving HTTP connection: {}", http_err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_requires_an_authority_with_an_explicit_port() {
        for bad in [
            "a.test",
            "a.test:0",
            "a.test:65536",
            "user@a.test:443",
            "http://a.test:443/",
            "/path",
        ] {
            assert!(
                bad.parse::<Uri>()
                    .ok()
                    .and_then(|uri| connect_target(&uri))
                    .is_none(),
                "{bad}"
            );
        }
        for ok in ["a.test:443", "127.0.0.1:8443", "[::1]:443"] {
            assert!(connect_target(&ok.parse().unwrap()).is_some());
        }
    }

    /// The client may send data right behind its CONNECT request.
    #[tokio::test]
    async fn connect_returns_the_client_stream_and_early_data() -> anyhow::Result<()> {
        use anyhow::Context;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for early in ["", "early"] {
            let (mut client, server) = tokio::io::duplex(4096);
            let server: AnyStream = Box::new(server);
            let request = format!("CONNECT a.test:443 HTTP/1.1\r\n\r\n{early}");
            client.write_all(request.as_bytes()).await?;

            let (tx, mut upgraded) = tokio::sync::mpsc::channel(1);
            let service = hyper::service::service_fn(move |req| {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(hyper::upgrade::on(req).await).await;
                });
                std::future::ready(Ok::<_, std::io::Error>(
                    Response::new(Empty::<Bytes>::new()),
                ))
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .with_upgrades()
                .await?;
            let upgraded = upgraded.recv().await.context("no upgrade")??;
            let mut stream = into_stream(upgraded).context("not our stream")?;

            client.write_all(b" data").await?;
            client.shutdown().await?;
            let mut received = String::new();
            stream.read_to_string(&mut received).await?;
            assert_eq!(received, format!("{early} data"));

            stream.write_all(b"reply").await?;
            stream.shutdown().await?;
            let mut received = String::new();
            client.read_to_string(&mut received).await?;
            assert!(received.ends_with("\r\n\r\nreply"), "{received}");
        }
        Ok(())
    }

    #[test]
    fn ip_literals_are_not_taken_for_domains() -> anyhow::Result<()> {
        for (uri, expected) in [
            (
                "[2001:db8::1]:443",
                SocksAddr::Ip("[2001:db8::1]:443".parse()?),
            ),
            ("192.0.2.1:443", SocksAddr::Ip("192.0.2.1:443".parse()?)),
            ("http://[::1]/path", SocksAddr::Ip("[::1]:80".parse()?)),
            ("ws://192.0.2.1/ws", SocksAddr::Ip("192.0.2.1:80".parse()?)),
            ("Ws://192.0.2.1/ws", SocksAddr::Ip("192.0.2.1:80".parse()?)),
            ("ws://192.0.2.1:81/", SocksAddr::Ip("192.0.2.1:81".parse()?)),
            ("a.test:443", SocksAddr::Domain("a.test".to_owned(), 443)),
        ] {
            assert_eq!(maybe_socks_addr(&uri.parse()?), Some(expected));
        }
        Ok(())
    }
}
