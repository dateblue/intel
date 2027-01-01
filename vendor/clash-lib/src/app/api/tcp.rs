use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{Router, ServiceExt, middleware};
use tower::{Layer, util::MapRequestLayer};
use tracing::{error, info};

use super::middlewares::{
    auth::AuthMiddlewareLayer,
    origin::{OriginPolicy, RequestGuard, guard_request},
    websocket_uri_rewrite::rewrite_websocket_uri,
};

#[cfg(target_os = "linux")]
#[path = "remote.rs"]
mod remote;

pub async fn serve_tcp(
    bind_addr: String,
    router: Router,
    auth_secret: String,
    cors_allow_origins: Option<Vec<String>>,
    origin_policy: Arc<OriginPolicy>,
    has_yacd: bool,
    #[cfg(target_os = "linux")] remote_domains: Option<(Vec<String>, String)>,
) -> Result<(), crate::Error> {
    let mut failure = 0u32;
    loop {
        match bind_controller(&bind_addr).await {
            Ok(listener) => {
                if failure > 0 {
                    tracing::warn!(%bind_addr,failure,"TCP API listener recovered");
                }
                let result = run_listener(
                    listener,
                    router.clone(),
                    auth_secret.clone(),
                    cors_allow_origins.clone(),
                    origin_policy.clone(),
                    has_yacd,
                    #[cfg(target_os = "linux")]
                    remote_domains.clone(),
                )
                .await?;
                if result.is_ok() {
                    return Ok(());
                }
                failure = 1;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AddrInUse
                        | std::io::ErrorKind::AddrNotAvailable
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                ) =>
            {
                failure = failure.saturating_add(1);
                if failure.is_power_of_two() || failure.is_multiple_of(12) {
                    tracing::warn!(%bind_addr,%e,failure,"TCP API bind failed, retrying without restarting proxy");
                }
            }
            Err(e) => return Err(e.into()),
        }
        let delay = (250u64 << failure.saturating_sub(1).min(5)).min(5000);
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
}
async fn bind_controller(bind_addr: &str) -> std::io::Result<tokio::net::TcpListener> {
    // Windows requires IPV6_V6ONLY to be cleared *before* bind. An explicit
    // wildcard never changes the default loopback configuration.
    let listener = match bind_addr.parse::<SocketAddr>() {
        Ok(SocketAddr::V6(addr)) if addr.ip().is_unspecified() => {
            match tokio::net::TcpSocket::new_v6() {
                Ok(socket) => {
                    #[cfg(target_os = "linux")]
                    socket.set_reuseaddr(true)?;
                    socket2::SockRef::from(&socket).set_only_v6(false)?;
                    socket.bind(addr.into())?;
                    socket.listen(128)?
                }
                Err(e) if matches!(e.raw_os_error(), Some(97 | 10047)) => {
                    tracing::warn!("IPv6 disabled, serving the local API over IPv4");
                    tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, addr.port()))
                        .await?
                }
                Err(e) => return Err(e),
            }
        }
        _ => tokio::net::TcpListener::bind(bind_addr).await?,
    };
    Ok(listener)
}

// Only transient I/O failures can reach the retry loop. Invalid CORS or
// missing credentials on a non-loopback address stay hard errors.
async fn run_listener(
    listener: tokio::net::TcpListener,
    router: Router,
    auth_secret: String,
    cors_allow_origins: Option<Vec<String>>,
    origin_policy: Arc<OriginPolicy>,
    has_yacd: bool,
    #[cfg(target_os = "linux")] remote_domains: Option<(Vec<String>, String)>,
) -> Result<std::io::Result<()>, crate::Error> {
    let local_addr = listener.local_addr()?;
    let is_loopback = local_addr.ip().is_loopback();
    info!("API server is listening on TCP address {}", local_addr);
    // TCP related security checks
    if !is_loopback && auth_secret.is_empty() {
        error!(
            "API server is listening on a non-loopback address without a secret. \
             This is insecure!"
        );
        error!("Please set a secret in the configuration to secure the API server.");
        return Err(crate::Error::Operation(
            "API server is listening on a non-loopback address without a secret. \
             This is insecure!"
                .to_string(),
        ));
    }
    if !is_loopback && cors_allow_origins.is_none() {
        error!(
            "API server is listening on a non-loopback address without CORS \
             origins configured. This is insecure!"
        );
        error!("Please set CORS origins in the configuration to secure the API server.");
        return Err(crate::Error::Operation(
            "API server is listening on a non-loopback address without CORS \
             origins configured. This is insecure!"
                .to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    let secure =
        if let Some((names, cwd)) = remote_domains.filter(|_| local_addr.ip().is_unspecified()) {
            match remote::Endpoint::prepare(names, cwd, local_addr.port(), router.clone(), has_yacd)
                .await
            {
                Ok(endpoint) => Some(endpoint),
                Err(e) => {
                    error!("Yacd HTTPS disabled, local API remains available: {e}");
                    None
                }
            }
        } else {
            None
        };
    let guard = RequestGuard::new(origin_policy, is_loopback, !auth_secret.is_empty());
    let app = router.route_layer(AuthMiddlewareLayer::new(auth_secret));
    // Peer, Host and Origin checks wrap even the public dashboard redirect.
    // Every request reaching the API (including GET /) still goes through auth.
    let app = if has_yacd {
        app.route_layer(middleware::from_fn(super::sb_ui::redirect_browser))
    } else {
        app
    };
    let app = app.layer(middleware::from_fn_with_state(guard, guard_request));
    let app = if local_addr.ip().is_unspecified() {
        app.layer(middleware::from_fn_with_state(
            local_addr.port(),
            local_request,
        ))
    } else {
        app
    };
    #[cfg(target_os = "linux")]
    if let Some(endpoint) = secure {
        return Ok(endpoint.serve(listener, app).await);
    }
    let app = MapRequestLayer::new(rewrite_websocket_uri).layer(app);
    Ok(axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .inspect_err(|x| error!("TCP API server error: {}", x)))
}

// The address comes from the TCP peer. Never trust a proxy-supplied forwarded
// address. Guard the public /ui/ files and WebSocket upgrade routes as well.
fn private_endpoint(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => a.is_loopback() || a.is_unique_local(),
    }
}

async fn local_request(
    axum::extract::State(port): axum::extract::State<u16>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let host = request
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| request.uri().authority().map(|a| a.as_str()));
    let allowed = host.is_some_and(|s| {
        let Ok(a) = s.parse::<http::uri::Authority>() else {
            return false;
        };
        let name = a.host().trim_start_matches('[').trim_end_matches(']');
        !s.contains('@')
            && a.port_u16().unwrap_or(80) == port
            && (name.eq_ignore_ascii_case("localhost")
                || name.parse::<IpAddr>().is_ok_and(private_endpoint))
    });
    if !private_endpoint(peer.ip()) || !allowed {
        return http::StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}
