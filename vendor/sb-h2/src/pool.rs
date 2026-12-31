//! One multiplexed physical connection, selected by the owning outbound.
//! A permit follows each HTTP/2 stream, including while awaiting headers.
//! Retiring a connection stops new admissions but preserves existing streams.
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

const MAX_AGE: Duration = Duration::from_secs(600);
const IDLE: Duration = Duration::from_secs(45);
// Below the server's 90 s idle limit. Idle health checks never extend it.
const WARM_IDLE: Duration = Duration::from_secs(75);
const SAMPLE_INTERVAL: Duration = Duration::from_secs(3);
const MAX_REQUESTS: usize = 1024;
const MAX_ACTIVE: usize = 16;

type Sender = h2::client::SendRequest<Bytes>;

struct Admission {
    // Setting this to None also releases the driver's last sender once any
    // already-admitted requests have submitted HEADERS.
    sender: Option<Sender>,
    requests: usize,
    active: usize,
    idle_since: Instant,
    warm: bool,
}

impl Admission {
    fn idle_limit(&self) -> Duration {
        if self.warm { WARM_IDLE } else { IDLE }
    }

    fn expire(&mut self, born: Instant) {
        if self.requests >= MAX_REQUESTS
            || born.elapsed() >= MAX_AGE
            || (self.active == 0 && self.idle_since.elapsed() >= self.idle_limit())
        {
            self.sender.take();
        }
    }
}

struct State {
    admission: Mutex<Admission>,
    changed: Notify,
    available: Notify,
    first_write: Notify,
    awaiting: AtomicUsize,
    progress: Progress,
    // One window lease per physical connection, not per concurrent POST.
    lease: Mutex<Option<Lease>>,
    elastic: std::sync::atomic::AtomicBool,
    ping_started: AtomicUsize,
    low_ms: AtomicUsize,
    bulk_tick: AtomicUsize,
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
pub(super) struct Permit(Arc<State>, AtomicUsize, std::sync::atomic::AtomicU8);

impl Drop for Permit {
    fn drop(&mut self) {
        self.finish_first();
        let mut a = self.0.admission.lock().unwrap();
        a.active -= 1;
        self.0.available.notify_waiters();
        if a.active == 0 {
            a.idle_since = Instant::now();
            self.0.changed.notify_one();
        }
    }
}

impl Permit {
    pub(super) fn check(&self) -> io::Result<()> {
        self.0.progress.check()
    }

    // Per POST, so many tiny responses do not masquerade as one download.
    fn account(&self, n: usize) {
        let old = self.1.fetch_add(n, Ordering::Relaxed);
        let new = old.wrapping_add(n);
        if new >= 512 * 1024 && old >> 16 != new >> 16 {
            self.0.bulk_tick.store(self.0.tick(), Ordering::Relaxed);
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
        self.account(n);
        self.0.progress.measure.notify_one();
    }

    pub(super) fn received(&self, n: usize, downstream_blocked: bool) {
        if n != 0 && self.2.load(Ordering::Relaxed) != 2 {
            self.finish_first();
        }
        self.account(n);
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
        a.active += 1;
        a.requests += 1;
        if a.active == 1 {
            self.changed.notify_one();
        }
        self.progress.measure.notify_one();
        Ok((
            sender,
            Permit(self.clone(), AtomicUsize::new(0), Default::default()),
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
        if !p.fast || self.admission.lock().unwrap().requests == 0 {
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
                    let age = self.progress.start + MAX_AGE;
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
                super::fec::stats::first_check();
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
            // Limit detection delay for an active elastic download.
            earliest = Instant::now()
                + if self.elastic.load(Ordering::Relaxed) {
                    (elapsed * 3).clamp(Duration::from_millis(400), SAMPLE_INTERVAL)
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
            admission: Mutex::new(Admission {
                sender: Some(sender),
                requests: 0,
                active: 0,
                idle_since: Instant::now(),
                warm: false,
            }),
            changed: Notify::new(),
            available: Notify::new(),
            first_write: Notify::new(),
            awaiting: AtomicUsize::new(0),
            lease: Mutex::new(Some(lease)),
            progress: Progress::new(fast),
            elastic: Default::default(),
            ping_started: AtomicUsize::new(0),
            low_ms: AtomicUsize::new(0),
            bulk_tick: AtomicUsize::new(0),
        });
        let owner = Arc::new(Owner {
            state: state.clone(),
            uri,
        });
        tokio::spawn(async move {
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

    pub fn bulk_active(&self) -> bool {
        let state = &self.0.state;
        let last = state.bulk_tick.load(Ordering::Relaxed);
        last != 0 && state.tick().wrapping_sub(last) < 900 && state.active() > 0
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

    pub async fn open(
        &self,
        vision: bool,
        fec: bool,
        auto: bool,
    ) -> io::Result<(Stream, Option<http::HeaderValue>)> {
        self.open_profile(vision, fec, auto, false)
            .await
            .map(|(s, c, _)| (s, c))
    }

    /// Missing acknowledgement means a v1 server. Only a full, exact echo
    /// enables the additional authenticated control POST.
    pub async fn open_profile(
        &self,
        vision: bool,
        fec: bool,
        auto: bool,
        offer: bool,
    ) -> io::Result<(Stream, Option<http::HeaderValue>, bool)> {
        self.open_extended(vision, fec, auto, offer, false)
            .await
            .map(|(s, c, g, _)| (s, c, g))
    }
    pub async fn open_extended(
        &self,
        vision: bool,
        fec: bool,
        auto: bool,
        offer: bool,
        elastic: bool,
    ) -> io::Result<(Stream, Option<http::HeaderValue>, bool, bool)> {
        let mut req = post(self.0.uri.clone(), vision, fec, true, auto)?;
        if elastic {
            if !auto || fec || offer {
                return Err(invalid("invalid elastic offer"));
            }
            req.headers_mut().insert(
                super::TIMING_HEADER,
                http::HeaderValue::from_static(super::TIMING_MODE),
            );
            req.headers_mut().insert(
                super::STANDBY_HEADER,
                http::HeaderValue::from_static(super::STANDBY_MODE),
            );
            req.headers_mut().insert(
                super::ELASTIC_HEADER,
                http::HeaderValue::from_static(super::ELASTIC_MODE),
            );
        }
        if offer {
            if !auto || !fec {
                return Err(invalid("feedback requires adaptive FEC"));
            }
            req.headers_mut().insert(
                super::GAP_HEADER,
                http::HeaderValue::from_static(super::GAP_MODE),
            );
        }
        if offer || elastic {
            req.headers_mut().insert(
                super::BUDGET_HEADER,
                http::HeaderValue::from_static(super::BUDGET_MODE),
            );
        }
        if elastic {
            self.0.state.elastic.store(true, Ordering::Relaxed);
        }
        let limit = self.0.state.header_limit();
        // A saturated pool is healthy. Never retire it for a local wait.
        let (sender, permit) = timeout(limit, self.0.state.admit()).await.map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "SB-XMUX admission timeout")
        })??;
        let heads = async {
            let mut ready = sender.ready().await.map_err(|e| {
                self.retire();
                io::Error::other(e)
            })?;
            let issued = Instant::now();
            let (reply, tx) = ready.send_request(req, false).map_err(|e| {
                self.retire();
                io::Error::other(e)
            })?;
            drop(ready);
            let response = reply.await.map_err(io::Error::other)?;
            let header_ms = issued.elapsed().as_millis().clamp(1, 60_000) as usize;
            Ok::<_, io::Error>((response, tx, header_ms))
        };
        let (r, tx, header_ms) = timeout(limit, heads).await.map_err(|_| {
            self.retire();
            super::fec::stats::retired_headers();
            io::Error::new(io::ErrorKind::TimedOut, "SB-XMUX header deadline")
        })??;
        let cert = response_profile(&r, vision, fec, true, auto)?;
        self.0.state.progress.received();
        let r_gap = r.headers().contains_key(super::GAP_HEADER);
        if (r_gap && !offer) || !super::matches_gap(r.headers(), r_gap) {
            return Err(invalid("unexpected feedback capability"));
        }
        let accepted = r.headers().contains_key(super::ELASTIC_HEADER);
        if (accepted && !elastic) || !super::matches_elastic(r.headers(), accepted) {
            return Err(invalid("unexpected elastic capability"));
        }
        let coordinated = r.headers().contains_key(super::BUDGET_HEADER);
        if (coordinated && !(accepted || r_gap)) || !super::matches_budget(r.headers(), coordinated)
        {
            return Err(invalid("unexpected delivery feedback capability"));
        }
        let standby = r.headers().contains_key(super::STANDBY_HEADER);
        if (standby && !accepted) || !super::matches_standby(r.headers(), standby) {
            return Err(invalid("unexpected standby capability"));
        }
        let timed = r.headers().contains_key(super::TIMING_HEADER);
        if (timed && !(elastic && accepted && coordinated))
            || !super::matches_timing(r.headers(), timed)
        {
            return Err(invalid("unexpected timing capability"));
        }
        let mut stream = Stream::new(r.into_body(), tx, self.0.state.progress.fast);
        stream.header_ms = header_ms;
        stream.timed = timed;
        stream.coordinated = coordinated;
        stream.standby = standby;
        if stream.standby {
            self.0.state.admission.lock().unwrap().warm = true;
        }
        stream.pooled = Some(permit);
        Ok((stream, cert, r_gap, accepted))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AUTO_HEADER, AUTO_MODE, FEC_HEADER, FEC_MODE, MUX_HEADER, MUX_MODE};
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
        let conn = MuxConn::new(client, "example.org", "/m", window, true, hint)
            .await
            .unwrap();
        (conn, rx)
    }

    async fn accept(rx: &mut mpsc::UnboundedReceiver<Request>) -> Stream {
        let (req, mut reply) = rx.recv().await.unwrap();
        assert!(crate::matches_mux(req.headers(), true));
        let mut resp = crate::response();
        for name in [MUX_HEADER, FEC_HEADER, AUTO_HEADER] {
            if let Some(v) = req.headers().get(name) {
                resp.headers_mut().insert(name, v.clone());
            }
        }
        let tx = reply.send_response(resp, false).unwrap();
        Stream::new(req.into_body(), tx, true)
    }

    async fn open(conn: &MuxConn, rx: &mut mpsc::UnboundedReceiver<Request>) -> (Stream, Stream) {
        let (request, remote) = tokio::join!(conn.open(false, false, false), accept(rx));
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
            let (a, b, mut peers) = tokio::join!(
                conn.open(false, false, false),
                conn.open(false, true, true),
                async { [accept(&mut rx).await, accept(&mut rx).await] },
            );
            let a = a.unwrap().0;
            let mut b = b.unwrap().0;
            let i = peers
                .iter()
                .position(|p| p.rx.stream_id() == b.rx.stream_id())
                .unwrap();
            assert_ne!(a.rx.stream_id(), b.rx.stream_id());
            assert_eq!(conn.active(), 2);
            assert_eq!(hint.1.load(Ordering::Acquire), 4 * MIB);
            drop(a);
            assert_eq!(conn.active(), 1);
            conn.retire();
            assert!(!conn.reusable());
            assert!(conn.open(false, false, false).await.is_err());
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
            let mut cancelled = Box::pin(conn.open(false, false, false));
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
    async fn mux_and_auto_require_unique_response_acknowledgements() {
        timeout(Duration::from_secs(3), async {
            let (conn, mut rx) = pair(&Hint::default(), 0).await;
            // An XMUX-only server cannot accept even the first (uncoded)
            // auto request. Never wait until the first slowdown to find out.
            let (plain, ()) = tokio::join!(conn.open(false, false, true), async {
                let (req, mut reply) = rx.recv().await.unwrap();
                assert_eq!(req.headers()[AUTO_HEADER], AUTO_MODE);
                assert!(!req.headers().contains_key(FEC_HEADER));
                let mut resp = crate::response();
                resp.headers_mut()
                    .insert(MUX_HEADER, MUX_MODE.parse().unwrap());
                reply.send_response(resp, true).unwrap();
            });
            assert!(plain.is_err());
            for mode in 0..4 {
                let (out, ()) = tokio::join!(conn.open(false, true, true), async {
                    let (req, mut reply) = rx.recv().await.unwrap();
                    for (name, value) in [
                        (MUX_HEADER, MUX_MODE),
                        (FEC_HEADER, FEC_MODE),
                        (AUTO_HEADER, AUTO_MODE),
                    ] {
                        assert_eq!(req.headers()[name], value);
                    }
                    let mut resp = crate::response();
                    let h = resp.headers_mut();
                    h.insert(FEC_HEADER, FEC_MODE.parse().unwrap());
                    if mode != 0 {
                        h.insert(MUX_HEADER, MUX_MODE.parse().unwrap());
                    }
                    if mode != 1 {
                        h.insert(AUTO_HEADER, AUTO_MODE.parse().unwrap());
                    }
                    if mode == 2 {
                        h.append(MUX_HEADER, MUX_MODE.parse().unwrap());
                    }
                    if mode == 3 {
                        h.append(AUTO_HEADER, AUTO_MODE.parse().unwrap());
                    }
                    reply.send_response(resp, true).unwrap();
                });
                assert!(out.is_err());
                assert_eq!(conn.active(), 0);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn idle_and_request_limits_stop_admission_only() {
        timeout(Duration::from_secs(4), async {
            let (conn, mut rx) = pair(&Hint::default(), 0).await;
            conn.0.state.admission.lock().unwrap().requests = MAX_REQUESTS - 1;
            let (mut a, mut server) = open(&conn, &mut rx).await;
            assert!(!conn.reusable());
            assert!(conn.open(false, false, false).await.is_err());
            server.write_all(b"q").await.unwrap();
            assert_eq!(a.read_u8().await.unwrap(), b'q');
            drop((a, server));
            assert!(rx.recv().await.is_none());
            let (conn, mut rx) = pair(&Hint::default(), MIB).await;
            drop(open(&conn, &mut rx).await);
            conn.0.state.admission.lock().unwrap().idle_since = Instant::now() - IDLE;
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
            let conn = MuxConn::new(client, "example.org", "/", MIB, true, &Hint::default())
                .await
                .unwrap();
            assert_eq!(conn.sample(), (0, 0));
            assert!(!conn.stalled());
            let mut pending = Box::pin(conn.open(false, false, false));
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
        let (mut client, mut remote) = open(&conn, &mut rx).await;
        assert!(conn.0.state.header_limit() <= Duration::from_millis(4200));
        let (result, held) = tokio::join!(conn.open(false, false, false), rx.recv());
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
