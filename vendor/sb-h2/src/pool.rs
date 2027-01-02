//! One multiplexed physical connection, selected by the owning outbound.
//! A permit follows each HTTP/2 stream, including while awaiting headers.
//! Retiring a connection stops new admissions but preserves existing streams.
use super::mux_stats as stats;
use super::{
    AsyncRead, AsyncWrite, BASE_WINDOW, Bytes, FRAME, HEADERS, Hint, Instant, Lease, MIB, Progress,
    Stream, invalid, post, response_profile, route, valid_path,
};
use std::{
    fmt, io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{sleep, sleep_until, timeout},
};

// Stagger retirements even if a burst created all sockets in one clock tick.
static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
fn rotation() -> (usize, Duration) {
    let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    (
        600 + id.wrapping_mul(113) % 301,
        Duration::from_secs(540 + (id.wrapping_mul(47) % 121) as u64),
    )
}
// Spare connections must expire before the origin’s first POST deadline.
const IDLE: Duration = Duration::from_secs(10);
// Below the server's 90 s idle limit. Idle health checks never extend it.
const WARM_IDLE: Duration = Duration::from_secs(75);
const SAMPLE_INTERVAL: Duration = Duration::from_secs(3);
const MAX_ACTIVE: usize = 16;

type Sender = h2::client::SendRequest<Bytes>;

struct Admission {
    // Setting this to None also releases the driver's last sender once any
    // already-admitted requests have submitted HEADERS.
    sender: Option<Sender>,
    requests: usize,
    rotation: (usize, Duration),
    active: usize,
    idle_since: Instant,
    warm: bool,
    // Keep the negotiated pin while gating speculative first flights.
    verify_after_idle: bool,
}

impl Admission {
    fn idle_limit(&self) -> Duration {
        if self.warm { WARM_IDLE } else { IDLE }
    }

    fn expire(&mut self, born: Instant) {
        if self.requests >= self.rotation.0
            || born.elapsed() >= self.rotation.1
            || (self.active == 0 && self.idle_since.elapsed() >= self.idle_limit())
        {
            self.sender.take();
        }
    }
}

pub(super) type Head =
    std::pin::Pin<Box<dyn Future<Output = io::Result<(h2::RecvStream, usize)>> + Send + Sync>>;
struct State {
    // Capability and the Vision pin are valid only on this physical carrier.
    profile: Mutex<Option<(bool, Option<http::HeaderValue>, bool)>>,
    admission: Mutex<Admission>,
    changed: Notify,
    available: Notify,
    first_write: Notify,
    awaiting: AtomicUsize,
    progress: Progress,
    // One window lease per physical connection, not per concurrent POST.
    lease: Mutex<Option<Lease>>,
    // An advisory for the origin writer. It never changes H2 credit.
    guard_until: Option<Instant>,
    ping_started: AtomicUsize,
    low_ms: AtomicUsize,
    bulk_tick: [AtomicUsize; 2],
}

struct Owner {
    state: Arc<State>,
    uri: http::Uri,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.state.retire();
    }
}

#[derive(Clone)]
pub struct MuxConn(Arc<Owner>);

impl fmt::Debug for MuxConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxConn")
            .field("active", &self.active())
            .finish_non_exhaustive()
    }
}

// The third field is 0 before data, 1 waiting for the first reply, 2 done.
// No per-stream timer task survives cancellation.
pub(super) struct Permit(
    Arc<State>,
    [AtomicUsize; 2],
    std::sync::atomic::AtomicU8,
    bool, // This admission must wait for response HEADERS.
);

impl Drop for Permit {
    fn drop(&mut self) {
        self.finish_first();
        stats::ACTIVE.fetch_sub(1, Ordering::Relaxed);
        let mut a = self.0.admission.lock().unwrap();
        a.active -= 1;
        self.0.available.notify_waiters();
        if a.active == 0 {
            for tick in &self.0.bulk_tick {
                tick.store(0, Ordering::Relaxed);
            }
            a.idle_since = Instant::now();
            self.0.changed.notify_one();
        }
    }
}

impl Permit {
    pub(super) fn check(&self) -> io::Result<()> {
        self.0.progress.check()
    }

    // Count each POST and direction separately. A hundred small responses
    // never qualify one stream as bulk. No timers are scheduled per stream.
    fn account(&self, n: usize, dir: usize) {
        const BULK: usize = 64 * 1024;
        let old = self.1[dir].fetch_add(n, Ordering::Relaxed);
        let new = old.wrapping_add(n);
        if dir == 0 {
            stats::TX.fetch_add(n as u64, Ordering::Relaxed);
        } else {
            stats::RX.fetch_add(n as u64, Ordering::Relaxed);
        }
        if new >= BULK && old >> 16 != new >> 16 {
            self.0.bulk_tick[dir].store(self.0.tick(), Ordering::Relaxed);
            if old < BULK {
                let count = if dir == 0 { &stats::UP } else { &stats::DOWN };
                count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    fn finish_first(&self) {
        if self.2.swap(2, Ordering::Relaxed) == 1 {
            self.0.awaiting.fetch_sub(1, Ordering::Relaxed);
        }
    }
    pub(super) fn sent(&self, n: usize) {
        if n != 0 && self.2.load(Ordering::Relaxed) == 0 {
            self.0.awaiting.fetch_add(1, Ordering::Relaxed);
            if self
                .2
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                self.0.first_write.notify_one();
            } else {
                self.0.awaiting.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.account(n, 0);
        self.0.progress.measure.notify_one();
    }

    pub(super) fn received(&self, n: usize, downstream_blocked: bool) {
        if n != 0 && self.2.load(Ordering::Relaxed) != 2 {
            self.finish_first();
        }
        self.account(n, 1);
        let p = &self.0.progress;
        let now = p.received();
        p.measure.notify_one();
        if let Some(lease) = self.0.lease.lock().unwrap().as_mut() {
            if downstream_blocked {
                lease.reader_blocked(now);
            }
            lease.observe(n, now, p);
            lease.account_at(n, Some(now));
        }
    }
}

impl State {
    fn timed_out(&self) -> io::Error {
        self.retire();
        stats::TIMEOUT.fetch_add(1, Ordering::Relaxed);
        io::Error::new(io::ErrorKind::TimedOut, "SB-XMUX header deadline")
    }
    fn retire(&self) {
        self.admission.lock().unwrap().sender.take();
        self.available.notify_waiters();
        self.changed.notify_one();
    }

    fn active(&self) -> usize {
        self.admission.lock().unwrap().active
    }

    fn begin(self: &Arc<Self>) -> io::Result<(Sender, Permit)> {
        let mut a = self.admission.lock().unwrap();
        a.expire(self.progress.start);
        let sender = a
            .sender
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "SB-XHTTP mux draining"))?;
        if a.active >= MAX_ACTIVE.min(sender.current_max_send_streams().max(1)) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "SB-XHTTP mux full",
            ));
        }
        // No background ping while idle. Revalidate on the actual POST so
        // a stale carrier can still be replaced before any application bytes.
        // Latch across concurrent admissions and cancellations until success.
        if a.active == 0 && a.warm && a.idle_since.elapsed() >= IDLE {
            a.verify_after_idle = true;
        }
        a.active += 1;
        stats::ACTIVE.fetch_add(1, Ordering::Relaxed);
        a.requests += 1;
        if a.active == 1 {
            self.changed.notify_one();
        }
        self.progress.measure.notify_one();
        Ok((
            sender,
            Permit(
                self.clone(),
                Default::default(),
                Default::default(),
                a.verify_after_idle,
            ),
        ))
    }

    // Waiters own neither a permit nor a reservation. Wake on every
    // release, not just when all POSTs are idle.
    async fn admit(self: &Arc<Self>) -> io::Result<(Sender, Permit)> {
        loop {
            let available = self.available.notified();
            tokio::pin!(available);
            available.as_mut().enable();
            match self.begin() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => available.await,
                other => return other,
            }
        }
    }

    fn header_limit(&self) -> Duration {
        let p = &self.progress;
        // Header responses precede VLESS, target DNS and application data.
        // A fresh dial retains the full handshake allowance.
        // Concurrent followers can arrive before the first HEADERS. An
        // admission is not evidence that the peer has answered yet.
        if !p.fast || !self.admission.lock().unwrap().warm {
            return super::DIAL;
        }
        let baseline = self.low_ms.load(Ordering::Relaxed).clamp(1, 1250) as u64;
        Duration::from_millis((baseline * 5 + 250).clamp(1250, 4200))
    }

    // This task owns the only idle timer. Admission and expiry are serialized
    // so a new POST cannot race a stale idle decision.
    async fn retired(&self) {
        loop {
            let until = {
                let mut a = self.admission.lock().unwrap();
                a.expire(self.progress.start);
                if a.sender.is_none() {
                    if a.active == 0 {
                        return;
                    }
                    None
                } else {
                    let age = self.progress.start + a.rotation.1;
                    Some(if a.active == 0 {
                        age.min(a.idle_since + a.idle_limit())
                    } else {
                        age
                    })
                }
            };
            match until {
                None => self.changed.notified().await,
                Some(t) => tokio::select! {
                    _ = self.changed.notified() => {},
                    _ = sleep_until(t) => {},
                },
            }
        }
    }

    fn tick(&self) -> usize {
        (self.progress.start.elapsed().as_millis() as usize).wrapping_add(1)
    }

    fn bulk_mask(&self) -> u8 {
        let now = self.tick();
        let busy = |dir: usize| {
            let at = self.bulk_tick[dir].load(Ordering::Relaxed);
            u8::from(at != 0 && now.wrapping_sub(at) < 750)
        };
        busy(0) | (busy(1) << 1)
    }

    fn stalled(&self) -> bool {
        let start = self.ping_started.load(Ordering::Acquire);
        let low = self.low_ms.load(Ordering::Relaxed);
        start != 0
            && self.tick().wrapping_sub(start) > (2 * low + 50).max(300)
            && self.active() != 0
    }

    // One outstanding PING at a time. Activity across all streams coalesces
    // into a single notification. Never probe a pool with no live requests.
    async fn monitor(&self, mut ping: h2::PingPong) {
        let progress = &self.progress;
        let keepalive = Duration::from_secs(if progress.fast { 20 } else { 40 });
        let deadline = Duration::from_secs(if progress.fast { 8 } else { 15 });
        let mut earliest = Instant::now();
        let mut last_probe = None;
        let mut hist = [usize::MAX; 12];
        let mut head = 0;
        loop {
            let urgent = tokio::select! {
                biased;
                _ = self.first_write.notified(), if progress.fast => true,
                _ = progress.measure.notified() => false,
                _ = sleep(progress.remaining(keepalive)), if self.active() != 0 => false,
            };
            let urgent = if !urgent && Instant::now() < earliest && progress.fast {
                tokio::select! {
                    _ = self.first_write.notified() => true,
                    _ = sleep_until(earliest) => false,
                }
            } else {
                urgent
            };
            if urgent && self.awaiting.load(Ordering::Relaxed) > 0 {
                // One coalesced probe after roughly two RTTs. A slow target
                // with a healthy PONG never triggers application replay.
                let rtt = progress.sample_ms.load(Ordering::Relaxed) as u64;
                let gap = Duration::from_millis((2 * rtt + 40).clamp(180, 900));
                if let Some(last) = last_probe {
                    sleep_until(earliest.min(last + gap)).await;
                }
                if self.awaiting.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                stats::CHECK.fetch_add(1, Ordering::Relaxed);
            } else if Instant::now() < earliest {
                if urgent {
                    continue;
                }
                sleep_until(earliest).await;
            }
            if self.active() == 0 {
                continue;
            }
            let now = Instant::now();
            self.ping_started.store(self.tick(), Ordering::Release);
            let pong = ping.ping(h2::Ping::opaque());
            tokio::pin!(pong);
            loop {
                match timeout(deadline, &mut pong).await {
                    Ok(Ok(_)) => break,
                    Ok(Err(_)) => return,
                    Err(_) if progress.remaining(deadline).is_zero() => {
                        progress.expired.store(true, Ordering::Release);
                        return;
                    }
                    Err(_) => {} // Still delivering data. Keep this PING.
                }
            }
            self.ping_started.store(0, Ordering::Release);
            let elapsed = now.elapsed();
            hist[head] = elapsed.as_millis().clamp(1, 1250) as usize;
            head = (head + 1) % hist.len();
            self.low_ms
                .store(*hist.iter().min().unwrap(), Ordering::Relaxed);
            progress.received();
            progress.sampled(elapsed);
            last_probe = Some(Instant::now());
            // PINGs are activity-triggered, with one outstanding per TCP.
            // Sample active bulk sockets more often without probing idle sockets.
            earliest = Instant::now()
                + if self.bulk_mask() != 0 {
                    (elapsed * 4).clamp(Duration::from_millis(700), SAMPLE_INTERVAL)
                } else {
                    SAMPLE_INTERVAL
                };
        }
    }
}

impl MuxConn {
    /// Build from an already authenticated H2 transport. Capability negotiation
    /// happens per POST, before VLESS, destination or user bytes are written.
    pub async fn new<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        io: S,
        host: &str,
        path: &str,
        window: usize,
        fast: bool,
        hint: &Hint,
        burst: bool,
    ) -> io::Result<Self> {
        Self::with_load(io, host, path, window, fast, hint, if burst { 4 } else { 0 }).await
    }

    pub async fn with_load<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        io: S,
        host: &str,
        path: &str,
        window: usize,
        fast: bool,
        hint: &Hint,
        active: usize,
    ) -> io::Result<Self> {
        if !valid_path(path) || (window != 0 && !(MIB..=16 * MIB).contains(&window)) {
            return Err(invalid("invalid SB-XHTTP mux profile"));
        }
        let uri = route(host, path)?;
        let mut lease = hint.reserve(window);
        let mut updates = lease.updates();
        // A full stream must leave other streams some connection credit.
        // The 4 MiB reserve is per connection even when a stream grows.
        let initial = lease.n as u32;
        if std::env::var_os("SB_TEST_TRACE").is_some() {
            eprintln!("SB-XHTTP initial window {initial}");
        }
        let (sender, mut conn) = h2::client::Builder::new()
            .initial_window_size(initial)
            .initial_connection_window_size(initial + BASE_WINDOW)
            .max_frame_size(FRAME)
            .max_header_list_size(HEADERS)
            .enable_push(false)
            .handshake(io)
            .await
            .map_err(io::Error::other)?;
        let ping = conn
            .ping_pong()
            .ok_or_else(|| invalid("no mux ping handle"))?;
        lease.start();
        let state = Arc::new(State {
            profile: Mutex::new(None),
            admission: Mutex::new(Admission {
                sender: Some(sender),
                requests: 0,
                rotation: rotation(),
                active: 0,
                idle_since: Instant::now(),
                warm: false,
                verify_after_idle: false,
            }),
            changed: Notify::new(),
            available: Notify::new(),
            first_write: Notify::new(),
            awaiting: AtomicUsize::new(0),
            lease: Mutex::new(Some(lease)),
            progress: Progress::new(fast),
            guard_until: (active >= 3 && window == 0 && initial == BASE_WINDOW)
                .then(|| Instant::now() + Duration::from_secs(3)),
            ping_started: AtomicUsize::new(0),
            low_ms: AtomicUsize::new(0),
            bulk_tick: Default::default(),
        });
        let owner = Arc::new(Owner {
            state: state.clone(),
            uri,
        });
        let physical = stats::Physical::opened();
        tokio::spawn(async move {
            let _physical = physical;
            let monitor = state.monitor(ping);
            let retiring = state.retired();
            tokio::pin!(monitor, retiring);
            loop {
                tokio::select! {
                    _ = &mut conn => break,
                    _ = &mut monitor => break,
                    _ = &mut retiring => {
                        // We have no live application streams left. Bounded
                        // grace for H2 to flush any queued END_STREAM frames.
                        let _ = timeout(Duration::from_secs(2), &mut conn).await;
                        break;
                    }
                    size = updates.next() => {
                        updates.apply(size, |n| {
                            if conn.set_initial_window_size(n).is_err() { return false; }
                            conn.set_target_window_size(n + BASE_WINDOW);
                            if std::env::var_os("SB_TEST_TRACE").is_some() {
                                eprintln!("SB-XHTTP rx window {n}");
                            }
                            true
                        });
                    }
                }
            }
            state.retire();
            state.ping_started.store(0, Ordering::Release);
            state.lease.lock().unwrap().take();
        });
        Ok(Self(owner))
    }

    pub fn reusable(&self) -> bool {
        let state = &self.0.state;
        let mut a = state.admission.lock().unwrap();
        a.expire(state.progress.start);
        a.sender.is_some() && !state.progress.expired.load(Ordering::Acquire)
    }

    /// Bit 0 upload, bit 1 download. Count only transports with active POSTs.
    pub fn bulk_mask(&self) -> u8 {
        if self.active() == 0 {
            0
        } else {
            self.0.state.bulk_mask()
        }
    }

    pub fn active(&self) -> usize {
        self.0.state.active()
    }
    pub fn retire(&self) {
        self.0.state.retire();
    }
    pub fn stalled(&self) -> bool {
        self.0.state.stalled()
    }

    /// (sample serial number, last raw RTT in milliseconds). A zero serial
    /// means no complete observation yet. Never count one PING twice.
    pub fn sample(&self) -> (usize, usize) {
        let sample = self.0.state.progress.observation.load(Ordering::Relaxed);
        (sample >> 11, sample & 2047)
    }

    pub async fn open(&self, vision: bool) -> io::Result<(Stream, Option<http::HeaderValue>)> {
        self.open_link(vision, false).await
    }

    pub async fn open_link(
        &self,
        vision: bool,
        link: bool,
    ) -> io::Result<(Stream, Option<http::HeaderValue>)> {
        let mut req = post(self.0.uri.clone(), vision, true)?;
        let state = self.0.state.clone();
        if link {
            req.headers_mut().insert(
                super::link::HEADER,
                http::HeaderValue::from_static(super::link::VERSION),
            );
        }
        let guard = link && state.guard_until.is_some_and(|until| Instant::now() < until);
        if guard {
            super::link::request_queue_guard(req.headers_mut());
        }
        let repair = link && super::link::offer_repair(req.headers_mut());
        let limit = state.header_limit();
        let (sender, permit) = timeout(limit, state.admit()).await.map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "SB-XMUX admission timeout")
        })??;
        let deadline = Instant::now() + limit;
        let ready = tokio::time::timeout_at(deadline, sender.ready())
            .await
            .map_err(|_| state.timed_out())?;
        let mut ready = ready.map_err(|e| {
            state.retire();
            io::Error::other(e)
        })?;
        let issued = Instant::now();
        let (reply, tx) = ready.send_request(req, false).map_err(|e| {
            state.retire();
            io::Error::other(e)
        })?;
        drop(ready);
        let known = state
            .profile
            .lock()
            .unwrap()
            .clone()
            .filter(|(mode, _, _)| link && !permit.3 && vision == *mode);
        let fast = state.progress.fast;
        let verify = async move {
            let r = tokio::time::timeout_at(deadline, reply)
                .await
                .map_err(|_| state.timed_out())?
                .map_err(|e| {
                    if e.is_reset() {
                        stats::RESET.fetch_add(1, Ordering::Relaxed);
                    } else if e.is_go_away() || e.is_io() {
                        state.retire();
                    }
                    io::Error::other(e)
                })?;
            let header_ms = issued.elapsed().as_millis().clamp(1, 60_000) as usize;
            let cert = response_profile(&r, vision, true)?;
            let enabled = link && super::link::offered(r.headers());
            let paired = repair && enabled && super::link::repair_offered(r.headers());
            if r.headers().contains_key(super::link::REPAIR) && !paired {
                state.retire();
                return Err(invalid("invalid repair capability"));
            }
            if r.headers().contains_key(super::link::HEADER) && !enabled {
                return Err(invalid("bad XMUX delivery negotiation"));
            }
            {
                let mut cache = state.profile.lock().unwrap();
                if enabled {
                    if cache.as_ref().is_some_and(|(mode, pin, old)| {
                        *old != paired || *mode != vision || pin != &cert
                    }) {
                        state.retire();
                        return Err(invalid("XMUX response pin changed"));
                    }
                    *cache = Some((vision, cert.clone(), paired));
                } else if link && cache.is_some() {
                    state.retire();
                    return Err(invalid("XMUX delivery mode changed"));
                }
            }
            state.progress.received();
            stats::POSTS.fetch_add(1, Ordering::Relaxed);
            let mut admission = state.admission.lock().unwrap();
            if admission.warm {
                stats::REUSED.fetch_add(1, Ordering::Relaxed);
            }
            admission.warm = true;
            admission.verify_after_idle = false;
            Ok((r.into_body(), header_ms, cert, enabled, paired))
        };
        let mut stream = Stream::with_receiver(None, tx, fast);
        stream.pooled = Some(permit);
        stream.queue_guard = guard;
        if let Some((_, cert, paired)) = known {
            stream.repair = paired;
            // HEADERS and first flight overlap. No retry boundary remains once
            // we have returned this stream. Reads always verify this POST.
            stream.adaptive = true;
            stream.head = Some(Box::pin(async move {
                let (rx, ms, _, _, _) = verify.await?;
                Ok((rx, ms))
            }));
            Ok((stream, cert))
        } else {
            let (rx, ms, cert, enabled, paired) = verify.await?;
            stream.repair = paired;
            stream.rx = Some(rx);
            stream.header_ms = ms;
            stream.adaptive = enabled;
            Ok((stream, cert))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MUX_HEADER, MUX_MODE};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::sync::mpsc;

    type Request = (
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    );

    async fn pair(hint: &Hint, window: usize) -> (MuxConn, mpsc::UnboundedReceiver<Request>) {
        let (client, server) = duplex(65536);
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .max_concurrent_streams(16)
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            while let Some(Ok(req)) = h2.accept().await {
                if tx.send(req).is_err() {
                    break;
                }
            }
        });
        let conn = MuxConn::new(client, "example.org", "/m", window, true, hint, false)
            .await
            .unwrap();
        (conn, rx)
    }

    fn link_response() -> http::Response<()> {
        let mut resp = crate::response();
        resp.headers_mut()
            .insert(MUX_HEADER, MUX_MODE.parse().unwrap());
        resp.headers_mut()
            .insert(crate::link::HEADER, crate::link::VERSION.parse().unwrap());
        resp
    }

    #[tokio::test]
    async fn idle_carrier_checks_headers_before_all_first_flights() {
        timeout(Duration::from_secs(4), async {
            let (conn, mut rx) = pair(&Hint::default(), 0).await;
            let (first, server) = tokio::join!(conn.open_link(false, true), async {
                let (req, mut reply) = rx.recv().await.unwrap();
                let tx = reply.send_response(link_response(), false).unwrap();
                (req, tx)
            });
            assert!(first.unwrap().0.adaptive());
            drop(server);
            let state = &conn.0.state;
            assert_eq!(state.active(), 0);
            state.admission.lock().unwrap().idle_since = Instant::now() - IDLE;
            // Cancelling the first admission must not restore early writes.
            drop(state.begin().unwrap());
            let (a, b, _servers) = tokio::join!(
                conn.open_link(false, true),
                conn.open_link(false, true),
                async {
                    let (a, mut ra) = rx.recv().await.unwrap();
                    let (b, mut rb) = rx.recv().await.unwrap();
                    let ta = ra.send_response(link_response(), false).unwrap();
                    let tb = rb.send_response(link_response(), false).unwrap();
                    (a, ta, b, tb)
                }
            );
            let a = a.unwrap().0;
            let b = b.unwrap().0;
            assert!(a.adaptive() && !a.early() && b.adaptive() && !b.early());
            assert!(conn.open_link(false, true).await.unwrap().0.early());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn delivery_negotiation_legacy_and_first_flight() {
        timeout(Duration::from_secs(4), async {
            let (conn, mut rx) = pair(&Hint::default(), 0).await;
            let (opened, server) = tokio::join!(conn.open_link(false, true), accept(&mut rx));
            let legacy = opened.unwrap().0;
            assert!(!legacy.adaptive() && !legacy.early());
            drop((legacy, server));
            let (conn, mut rx) = pair(&Hint::default(), 0).await;
            let (opened, first) = tokio::join!(conn.open_link(false, true), async {
                let (req, mut reply) = rx.recv().await.unwrap();
                assert!(crate::link::offered(req.headers()));
                let tx = reply.send_response(link_response(), false).unwrap();
                Stream::new(req.into_body(), tx, true)
            });
            let cold = opened.unwrap().0;
            assert!(cold.adaptive() && !cold.early());
            let mut hot = conn.open_link(false, true).await.unwrap().0;
            assert!(hot.adaptive() && hot.early());
            hot.write_all(b"first").await.unwrap();
            let (mut request, mut response) = rx.recv().await.unwrap();
            // The peer must see the flight BEFORE it releases HEADERS.
            assert_eq!(
                &request.body_mut().data().await.unwrap().unwrap()[..],
                b"first"
            );
            let mut server = response.send_response(link_response(), false).unwrap();
            server.send_data(Bytes::from_static(b"good"), true).unwrap();
            let mut buf = Vec::new();
            hot.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"good");
            assert!(!hot.early());
            let mut rejected = conn.open_link(false, true).await.unwrap().0;
            let (_req, mut reply) = rx.recv().await.unwrap();
            let mut bad = link_response();
            bad.headers_mut().remove(crate::link::HEADER);
            let mut tx = reply.send_response(bad, false).unwrap();
            tx.send_data(Bytes::from_static(b"never exposed"), true)
                .unwrap();
            buf.clear();
            assert!(rejected.read_to_end(&mut buf).await.is_err());
            assert!(buf.is_empty() && !conn.reusable());
            drop((cold, first));
        })
        .await
        .unwrap();
    }

    async fn accept(rx: &mut mpsc::UnboundedReceiver<Request>) -> Stream {
        let (req, mut reply) = rx.recv().await.unwrap();
        assert!(crate::matches_mux(req.headers(), true));
        let mut resp = crate::response();
        assert!(!crate::has_retired_headers(req.headers()));
        resp.headers_mut()
            .insert(MUX_HEADER, MUX_MODE.parse().unwrap());
        let tx = reply.send_response(resp, false).unwrap();
        Stream::new(req.into_body(), tx, true)
    }

    async fn open(conn: &MuxConn, rx: &mut mpsc::UnboundedReceiver<Request>) -> (Stream, Stream) {
        let (request, remote) = tokio::join!(conn.open(false), accept(rx));
        (request.unwrap().0, remote)
    }

    #[tokio::test]
    async fn server_upload_counts_async_reads_and_direct_relay_together() {
        timeout(Duration::from_secs(10), async {
            let (conn, mut rx) = pair(&Hint::default(), MIB).await;
            let (mut a, mut first) = open(&conn, &mut rx).await;
            let (mut b, mut second) = open(&conn, &mut rx).await;
            let budget = Hint::default();
            let (window, mut updates) = crate::UploadWindow::new(&budget);
            first.track_mux_upload(&window);
            second.track_mux_upload(&window);
            // Neither stream can meet the 8 MiB growth threshold on its own.
            let data = vec![1; 4 * MIB];
            let mut sink = tokio::io::sink();
            let (_, read, relayed) = tokio::join!(
                async {
                    a.write_all(&data).await.unwrap();
                    a.shutdown().await.unwrap();
                    b.write_all(&data).await.unwrap();
                    b.shutdown().await.unwrap();
                },
                tokio::io::copy(&mut first, &mut sink),
                second.relay_tcp(tokio::io::empty(), tokio::io::sink())
            );
            assert_eq!(read.unwrap(), data.len() as u64);
            assert_eq!(relayed.unwrap(), (data.len() as u64, 0));
            let n = updates.next().await;
            assert_eq!(n, 8 * MIB as u32);
            assert!(updates.apply(n, |_| true));
            drop(first);
            assert_eq!(budget.1.load(Ordering::Acquire), 4 * MIB);
            drop(window);
            assert_eq!(budget.1.load(Ordering::Acquire), 0);
        })
        .await
        .expect("shared upload never grew");
    }

    #[tokio::test]
    async fn multiple_posts_isolate_reset_and_drain_after_retirement() {
        timeout(Duration::from_secs(4), async {
            let hint = Hint::default();
            hint.remember(8 * MIB, Instant::now(), crate::window::generation());
            let (conn, mut rx) = pair(&hint, 0).await;
            let (a, b, mut peers) = tokio::join!(conn.open(false), conn.open(false), async {
                [accept(&mut rx).await, accept(&mut rx).await]
            },);
            let a = a.unwrap().0;
            let mut b = b.unwrap().0;
            let i = peers
                .iter()
                .position(|p| {
                    p.rx.as_ref().unwrap().stream_id() == b.rx.as_ref().unwrap().stream_id()
                })
                .unwrap();
            assert_ne!(
                a.rx.as_ref().unwrap().stream_id(),
                b.rx.as_ref().unwrap().stream_id()
            );
            assert_eq!(conn.active(), 2);
            assert_eq!(hint.1.load(Ordering::Acquire), 4 * MIB);
            drop(a);
            assert_eq!(conn.active(), 1);
            conn.retire();
            assert!(!conn.reusable());
            assert!(conn.open(false).await.is_err());
            drop(conn);
            let mut bytes = [0; 2];
            b.write_all(b"up").await.unwrap();
            b.shutdown().await.unwrap();
            peers[i].read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"up");
            assert_eq!(peers[i].read(&mut bytes).await.unwrap(), 0);
            peers[i].write_all(b"ok").await.unwrap();
            peers[i].shutdown().await.unwrap();
            b.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ok");
            assert_eq!(b.read(&mut bytes).await.unwrap(), 0);
            drop((b, peers));
            assert!(rx.recv().await.is_none());
            assert_eq!(hint.1.load(Ordering::Acquire), 0);
        })
        .await
        .expect("lost a live stream or leaked its physical connection");
    }

    #[tokio::test]
    async fn full_stream_and_cancelled_headers_do_not_block_other_posts() {
        timeout(Duration::from_secs(5), async {
            let (conn, mut rx) = pair(&Hint::default(), MIB).await;
            let (a, mut peer) = open(&conn, &mut rx).await;
            // Fill the entire per-stream window, then leave it unread.
            peer.write_all(&vec![3; MIB]).await.unwrap();
            let mut cancelled = Box::pin(conn.open(false));
            let pending = tokio::select! {
                req = rx.recv() => req.unwrap(),
                _ = &mut cancelled => panic!("no response yet"),
            };
            assert_eq!(conn.active(), 2);
            drop(cancelled);
            drop(pending);
            assert_eq!(conn.active(), 1);
            let (mut b, mut second) = open(&conn, &mut rx).await;
            second.write_all(b"z").await.unwrap();
            assert_eq!(b.read_u8().await.unwrap(), b'z');
            drop((a, b, peer, second));
            assert_eq!(conn.active(), 0);
            assert!(conn.reusable());
            while conn.sample().0 == 0 {
                tokio::task::yield_now().await;
            }
            assert!(conn.sample().1 > 0);
        })
        .await
        .expect("one stream consumed the whole connection window");
    }

    #[tokio::test]
    async fn mux_requires_unique_ack_and_rejects_retired_framing() {
        let (conn, mut rx) = pair(&Hint::default(), 0).await;
        for mode in 0..3 {
            let (out, ()) = tokio::join!(conn.open(false), async {
                let (_req, mut reply) = rx.recv().await.unwrap();
                let mut res = crate::response();
                let h = res.headers_mut();
                if mode != 0 {
                    h.insert(MUX_HEADER, MUX_MODE.parse().unwrap());
                }
                if mode == 1 {
                    h.append(MUX_HEADER, MUX_MODE.parse().unwrap());
                }
                if mode == 2 {
                    h.insert("x-sbxhttp-elastic", "xor-v1".parse().unwrap());
                }
                reply.send_response(res, true).unwrap();
            });
            assert!(out.is_err());
            assert_eq!(conn.active(), 0);
        }
    }

    #[tokio::test]
    async fn peer_reset_before_headers_preserves_other_streams_and_reuse() {
        timeout(Duration::from_secs(4), async {
            let (conn, mut rx) = pair(&Hint::default(), MIB).await;
            let (mut live, mut peer) = open(&conn, &mut rx).await;
            let (out, ()) = tokio::join!(conn.open(false), async {
                let (_req, mut send) = rx.recv().await.unwrap();
                send.send_reset(h2::Reason::CANCEL);
            });
            assert!(out.is_err() && conn.reusable());
            peer.write_all(b"Z").await.unwrap();
            assert_eq!(live.read_u8().await.unwrap(), b'Z');
            let _more = open(&conn, &mut rx).await;
            assert_eq!(conn.active(), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn auto_burst_and_manual_credit_reach_the_peer() {
        for (active, fixed, guard) in [(8, 0, true), (1, 0, false), (4, 1 << 20, false)] {
            let (client, server) = duplex(65536);
            let task = tokio::spawn(async move {
                // Avoid the server test fixture's 400 KiB local buffering
                // limit masking the stream credit advertised by the client.
                let mut h2 = h2::server::Builder::new()
                    .max_send_buffer_size(8 << 20)
                    .handshake::<_, Bytes>(server).await.unwrap();
                let (request, mut reply) = h2.accept().await.unwrap().unwrap();
                let offered = request.headers().contains_key(crate::link::GUARD);
                let mut tx = reply.send_response(link_response(), false).unwrap();
                tx.reserve_capacity(8 << 20);
                let observed;
                // Drive the connection while the peer's SETTINGS are applied.
                tokio::select! {
                    _ = h2.accept() => panic!("unexpected end of connection"),
                    n = std::future::poll_fn(|cx|tx.poll_capacity(cx)) => {
                        observed = n.unwrap().unwrap();
                    }
                }
                (offered, observed)
            });
            let c = MuxConn::with_load(client, "example.org", "/m", fixed, true, &Hint::default(), active)
                .await.unwrap();
            let _held = c.open_link(false, true).await;
            let (offered, credit) = timeout(Duration::from_secs(3),task).await.unwrap().unwrap();
            assert_eq!(offered, guard);
            assert_eq!(credit, if fixed == 0 {4 << 20} else {fixed});
        }
    }

    #[tokio::test]
    async fn small_transfers_do_not_sum_into_a_bulk_signal() {
        let (conn, _rx) = pair(&Hint::default(), MIB).await;
        let (_, a) = conn.0.state.begin().unwrap();
        let (_, b) = conn.0.state.begin().unwrap();
        a.sent(40_000);
        b.sent(40_000);
        a.received(40_000, false);
        assert_eq!(conn.bulk_mask(), 0);
        a.sent(40_000);
        assert_eq!(conn.bulk_mask(), 1);
        b.received(300_000, false);
        assert_eq!(conn.bulk_mask(), 3);
        drop((a, b));
        assert_eq!(conn.bulk_mask(), 0);
    }

    #[tokio::test]
    async fn idle_and_request_limits_stop_admission_only() {
        timeout(Duration::from_secs(4), async {
            let (conn, mut rx) = pair(&Hint::default(), 0).await;
            {
                let mut a = conn.0.state.admission.lock().unwrap();
                a.requests = a.rotation.0 - 1;
            }
            let (mut a, mut server) = open(&conn, &mut rx).await;
            assert!(!conn.reusable());
            assert!(conn.open(false).await.is_err());
            server.write_all(b"q").await.unwrap();
            assert_eq!(a.read_u8().await.unwrap(), b'q');
            drop((a, server));
            assert!(rx.recv().await.is_none());
            let (conn, mut rx) = pair(&Hint::default(), MIB).await;
            drop(open(&conn, &mut rx).await);
            {
                let mut a = conn.0.state.admission.lock().unwrap();
                a.warm = false;
                a.idle_since = Instant::now() - IDLE;
            }
            conn.0.state.changed.notify_one();
            assert!(rx.recv().await.is_none());
            assert!(!conn.reusable());
            let (conn, mut rx) = pair(&Hint::default(), MIB).await;
            drop(open(&conn, &mut rx).await);
            {
                let mut a = conn.0.state.admission.lock().unwrap();
                a.warm = true;
                a.idle_since = Instant::now() - IDLE;
            }
            assert!(conn.reusable());
            conn.0.state.admission.lock().unwrap().idle_since = Instant::now() - WARM_IDLE;
            conn.0.state.changed.notify_one();
            assert!(rx.recv().await.is_none());
            assert!(!conn.reusable());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn outstanding_probe_counts_as_stalled_only_during_a_live_post() {
        timeout(Duration::from_secs(4), async {
            // Hold the peer without reading the preface. It cannot reply to
            // the active probe until the client cancels the request.
            let (client, _peer) = duplex(65536);
            let conn = MuxConn::new(
                client,
                "example.org",
                "/",
                MIB,
                true,
                &Hint::default(),
                false,
            )
            .await
            .unwrap();
            assert_eq!(conn.sample(), (0, 0));
            assert!(!conn.stalled());
            let mut pending = Box::pin(conn.open(false));
            tokio::select! {
                _ = &mut pending => panic!("the peer returned no headers"),
                _ = async {
                    while !conn.stalled() { sleep(Duration::from_millis(20)).await; }
                } => {}
            }
            assert_eq!(conn.active(), 1);
            drop(pending);
            assert_eq!(conn.active(), 0);
            assert!(!conn.stalled());
        })
        .await
        .expect("an unanswered probe was not observed");
    }

    #[tokio::test]
    async fn blocked_admission_wakes_on_a_single_release_or_retirement() {
        let (conn, _rx) = pair(&Hint::default(), MIB).await;
        let state = &conn.0.state;
        let mut held: Vec<_> = (0..MAX_ACTIVE).map(|_| state.begin().unwrap()).collect();
        let short = Duration::from_millis(10);
        assert!(timeout(short, state.admit()).await.is_err());
        assert_eq!(conn.active(), MAX_ACTIVE);
        let mut wait = Box::pin(state.admit());
        assert!(timeout(short, &mut wait).await.is_err());
        held.pop();
        let one = timeout(Duration::from_secs(1), wait)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(conn.active(), MAX_ACTIVE);
        let mut wait = Box::pin(state.admit());
        assert!(timeout(short, &mut wait).await.is_err());
        conn.retire();
        assert_eq!(
            timeout(Duration::from_secs(1), wait)
                .await
                .unwrap()
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotConnected
        );
        drop((held, one));
        assert_eq!(conn.active(), 0);
    }

    #[tokio::test]
    async fn stalled_headers_retire_admission_without_resetting_a_live_post() {
        let (conn, mut rx) = pair(&Hint::default(), MIB).await;
        assert_eq!(conn.0.state.header_limit(), super::super::DIAL);
        let (_, opening) = conn.0.state.begin().unwrap();
        assert_eq!(conn.0.state.header_limit(), super::super::DIAL);
        drop(opening);
        let (mut client, mut remote) = open(&conn, &mut rx).await;
        assert!(conn.0.state.header_limit() <= Duration::from_millis(4200));
        let (result, held) = tokio::join!(conn.open(false), rx.recv());
        assert!(held.is_some());
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
        assert!(!conn.reusable());
        remote.write_all(b"ok").await.unwrap();
        let mut buf = [0; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    }

    #[tokio::test]
    async fn first_reply_and_cancellation_clear_the_probe_counter_once() {
        let (conn, _rx) = pair(&Hint::default(), MIB).await;
        let s = &conn.0.state;
        let (_, a) = s.begin().unwrap();
        let (_, b) = s.begin().unwrap();
        a.sent(12);
        a.sent(23);
        b.sent(1);
        assert_eq!(s.awaiting.load(Ordering::Relaxed), 2);
        a.received(10, false);
        a.received(20, false);
        a.sent(100);
        drop(a);
        assert_eq!(s.awaiting.load(Ordering::Relaxed), 1);
        drop(b);
        assert_eq!(s.awaiting.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn stream_limit_is_reusable_after_cancellation() {
        let (conn, _rx) = pair(&Hint::default(), MIB).await;
        let mut permits = Vec::new();
        for _ in 0..MAX_ACTIVE {
            permits.push(conn.0.state.begin().unwrap());
        }
        assert_eq!(conn.active(), MAX_ACTIVE);
        assert_eq!(
            conn.0.state.begin().err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        permits.pop();
        assert!(conn.0.state.begin().is_ok());
        drop(permits);
        assert_eq!(conn.active(), 0);
        assert!(conn.reusable());
    }

    #[tokio::test]
    async fn late_reset_after_end_stream_cancels_idle_remote() {
        timeout(Duration::from_secs(4), async {
            let (conn, mut rx) = pair(&Hint::default(), MIB).await;
            let (mut a, server) = open(&conn, &mut rx).await;
            let (mut app, site) = duplex(1024);
            let (r, w) = tokio::io::split(site);
            let relay = tokio::spawn(server.relay_tcp(r, w));
            a.shutdown().await.unwrap();
            assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
            drop(a);
            assert!(relay.await.unwrap().is_err());
            assert!(conn.reusable());
        })
        .await
        .expect("late RST did not wake an idle remote");
    }
}
