//! Process-local control, installed only for the lifetime of the Android VPN.
//! The UI never exposes Yacd or changes general allow-lan/listener settings.
use crate::{
    RuntimeComponents,
    common::auth::{PlainAuthenticator, ThreadSafeAuthenticator},
    proxy::{ProxyStream, mixed::dispatch_mixed},
    session::{Session, SocksAddr, Type},
};
#[path = "hotspot_policy.rs"]
mod policy;
#[path = "hotspot_stats.rs"]
mod stats;
use policy::Binding;
pub(crate) use policy::internet_address;
pub(crate) use stats::Device;
use stats::Metrics;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    runtime::Handle,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

type Components = Arc<RwLock<Arc<RuntimeComponents>>>;
static LIVE: Mutex<Option<Control>> = Mutex::new(None);
struct Control {
    runtime: Handle,
    components: Components,
    stop: CancellationToken,
    server: Option<Server>,
}
struct Server {
    metrics: Arc<Metrics>,
    policy: Binding,
    task: JoinHandle<()>,
    stop: CancellationToken,
    renewed: Arc<Mutex<Instant>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.cancel();
        self.task.abort();
    }
}
pub(crate) struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        LIVE.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}
pub(crate) fn install(components: Components, stop: CancellationToken) -> Guard {
    *LIVE.lock().unwrap_or_else(|p| p.into_inner()) = Some(Control {
        runtime: Handle::current(),
        components,
        stop,
        server: None,
    });
    Guard
}

// Only the app's private service calls this function, from its own HandlerThread.
// Reasserting the same configuration is a heartbeat, not a listener restart.
pub fn configure(command: &str) -> i32 {
    let mut slot = LIVE.lock().unwrap_or_else(|p| p.into_inner());
    let Some(active) = slot.as_mut() else {
        return 0;
    };
    if command == "-" || active.stop.is_cancelled() {
        active.server.take();
        return 0;
    }
    let Some(policy) = Binding::parse(command) else {
        active.server.take();
        return -1;
    };
    if let Some(server) = &active.server
        && server.policy == policy
        && !server.task.is_finished()
        && !server.stop.is_cancelled()
    {
        *server.renewed.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
        return 1;
    }
    active.server.take();
    // Register the socket with the existing VPN runtime from the Android worker.
    let _entered = active.runtime.enter();
    let listener = match bind(&policy) {
        Ok(l) => l,
        Err(e) => {
            return match e.kind() {
                io::ErrorKind::AddrInUse => -2,
                io::ErrorKind::AddrNotAvailable => -3,
                io::ErrorKind::PermissionDenied => -4,
                _ => -5,
            };
        }
    };
    let stop = active.stop.child_token();
    let renewed = Arc::new(Mutex::new(Instant::now()));
    let metrics = Arc::new(Metrics::new(&policy.clients));
    let task = active.runtime.spawn(accept_loop(
        listener,
        policy.clone(),
        active.components.clone(),
        stop.clone(),
        renewed.clone(),
        metrics.clone(),
    ));
    active.server = Some(Server {
        metrics,
        policy,
        task,
        stop,
        renewed,
    });
    1
}

// Never hold the runtime control lock while formatting UI output.
pub fn snapshot(reset: bool) -> Option<String> {
    let metrics = {
        let slot = LIVE.try_lock().ok()?;
        let server = slot.as_ref()?.server.as_ref()?;
        if server.stop.is_cancelled() {
            return None;
        }
        server.metrics.clone()
    };
    Some(metrics.snapshot(reset))
}

pub(crate) fn device(ip: IpAddr) -> Option<Arc<Device>> {
    if ip.is_loopback() {
        return None;
    }
    let metrics = {
        let slot = LIVE.lock().unwrap_or_else(|p| p.into_inner());
        let server = slot.as_ref()?.server.as_ref()?;
        if !server.policy.allows(ip) || server.stop.is_cancelled() {
            return None;
        }
        server.metrics.clone()
    };
    metrics.device(ip)
}

fn bind(policy: &Binding) -> io::Result<TcpListener> {
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddr::new(IpAddr::V4(policy.net.addr()), policy.port);
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    TcpListener::from_std(sock.into())
}

async fn accept_loop(
    listener: TcpListener,
    policy: Binding,
    components: Components,
    stop: CancellationToken,
    renewed: Arc<Mutex<Instant>>,
    metrics: Arc<Metrics>,
) {
    let _end = stop.clone().drop_guard();
    let slots = Arc::new(Semaphore::new(128));
    let auth: ThreadSafeAuthenticator = Arc::new(PlainAuthenticator::new(vec![]));
    let mut check = tokio::time::interval(Duration::from_secs(3));
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let accepted = tokio::select! {
            biased;
            _=stop.cancelled()=>return,
            _=check.tick()=>{
                if renewed.lock().unwrap_or_else(|p|p.into_inner()).elapsed()>Duration::from_secs(15){return}
                continue
            },
            result=listener.accept()=>result
        };
        let (socket, peer) = match accepted {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(_) => return,
        };
        if !policy.allows(peer.ip()) {
            metrics.blocked();
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            metrics.busy();
            continue;
        };
        let dispatcher = match components.read() {
            Ok(c) => c.dispatcher.clone(),
            Err(_) => return,
        };
        let auth = auth.clone();
        let token = stop.clone();
        let device = metrics.accept(peer.ip());
        tokio::spawn(async move {
            let _ = socket.set_nodelay(true);
            let mut first = [0; 1];
            let serving = async {
                if !matches!(
                    tokio::time::timeout(Duration::from_secs(10), socket.peek(&mut first)).await,
                    Ok(Ok(1))
                ) {
                    return;
                }
                if first[0] == 5 {
                    device.socks();
                }
                let lease = token.clone();
                dispatch_mixed(first[0], socket, peer, dispatcher, auth, None, move |tcp| {
                    Box::new(HttpSocket {
                        tcp,
                        _permit: permit,
                        read_stop: Box::pin(lease.clone().cancelled_owned()),
                        write_stop: Box::pin(lease.cancelled_owned()),
                    })
                })
                .await;
            };
            tokio::select! {biased; _=token.cancelled()=>{}, _=serving=>{}}
        });
    }
}

// Hyper transfers the underlying stream to a detached CONNECT / WebSocket
// task. Keep the permit and independent read/write cancellation wakers there.
struct HttpSocket {
    tcp: TcpStream,
    _permit: OwnedSemaphorePermit,
    read_stop: Pin<Box<WaitForCancellationFutureOwned>>,
    write_stop: Pin<Box<WaitForCancellationFutureOwned>>,
}
impl ProxyStream for HttpSocket {}
impl AsyncRead for HttpSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}
impl AsyncWrite for HttpSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        Pin::new(&mut self.tcp).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

// Android profiles still require loopback for every user-configurable mixed,
// HTTP and SOCKS inbound. Only this listener supplies a non-loopback source.
pub(crate) fn shared(sess: &Session) -> bool {
    matches!(sess.typ, Type::Http | Type::HttpConnect | Type::Socks5)
        && !sess.source.ip().to_canonical().is_loopback()
}
pub(crate) fn blocked(dst: &SocksAddr) -> bool {
    match dst {
        SocksAddr::Ip(a) => !internet_address(a.ip()),
        SocksAddr::Domain(name, _) => {
            let s = name.trim_end_matches('.').to_ascii_lowercase();
            let numeric = s.trim_start_matches('[').trim_end_matches(']');
            s == "localhost"
                || s.ends_with(".localhost")
                || s.ends_with(".local")
                || numeric
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| !internet_address(ip))
        }
    }
}
