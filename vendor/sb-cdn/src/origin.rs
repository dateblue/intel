//! Linux origin. GET and POST can arrive over independent edge connections.
use super::*;
use anyhow::bail;
use h2::{RecvStream, server::SendResponse};
use http::{Request, Response};
use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::BufReader,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const SESSIONS: usize = 128;
const WINDOW: u64 = 32;
const REQUEST: Duration = Duration::from_secs(20);
const PULSE: Duration = Duration::from_secs(20);
fn lock<T>(v: &Mutex<T>) -> MutexGuard<'_, T> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}
#[derive(Default)]
struct Queue {
    closed: bool,
    fin: Option<u64>,
    next: u64,
    pending: BTreeMap<u64, Bytes>,
    memory: usize,
}
impl Queue {
    fn finish(&mut self, seq: u64) -> u16 {
        if self.closed {
            return 409;
        }
        if let Some(old) = self.fin {
            return if old == seq { 204 } else { 409 };
        }
        // ACKs are issued after insertion. Reject a FIN with any gap or
        // accepted bytes beyond the declared end; never truncate a session.
        if self.next.checked_add(self.pending.len() as u64) != Some(seq)
            || self
                .pending
                .last_key_value()
                .is_some_and(|(&k, _)| k >= seq)
        {
            return 409;
        }
        self.fin = Some(seq);
        204
    }
    fn push(&mut self, seq: u64, bytes: Bytes) -> u16 {
        if self.closed {
            return 409;
        }
        if bytes.is_empty() || bytes.len() > PACKET {
            return 413;
        }
        if self.fin.is_some_and(|n| seq >= n) {
            return 409;
        }
        if seq < self.next {
            return 204;
        }
        if seq - self.next >= WINDOW {
            return 409;
        }
        if let Some(prev) = self.pending.get(&seq) {
            return if *prev == bytes { 204 } else { 400 };
        }
        // Reserve one slot for the missing head even when the queue is full.
        if seq != self.next && self.memory + bytes.len() > 8 * PACKET {
            return 429;
        }
        self.memory += bytes.len();
        self.pending.insert(seq, bytes);
        204
    }
    fn pop(&mut self) -> Option<Bytes> {
        let data = self.pending.remove(&self.next)?;
        self.memory -= data.len();
        self.next = self.next.checked_add(1)?;
        Some(data)
    }
}
struct Session {
    streaming: bool,
    queue: Mutex<Queue>,
    negotiated: bool,
    wake: Notify,
    readers: Semaphore,
}
impl Session {
    async fn assemble(&self, mut wire: tokio::io::WriteHalf<DuplexStream>) -> Result<()> {
        loop {
            let (next, finished) = {
                let mut q = lock(&self.queue);
                let end = q.fin == Some(q.next);
                (q.pop(), end)
            };
            if finished {
                wire.shutdown().await?;
                return Ok(());
            }
            match next {
                Some(bytes) => timeout(STALL, wire.write_all(&bytes)).await??,
                None => self.wake.notified().await,
            }
        }
    }
}
type Table = Mutex<HashMap<String, Arc<Session>>>;
struct Registration<'a> {
    id: String,
    table: &'a Table,
    session: Arc<Session>,
}
impl<'a> Registration<'a> {
    // The check and insertion have a single linearization point. Never
    // send a response (which may wake h2 tasks) while holding this lock.
    fn claim(table: &'a Table, id: &str, negotiated: bool, streaming: bool) -> std::result::Result<Self, u16> {
        let mut sessions = lock(table);
        if sessions.contains_key(id) {
            return Err(409);
        }
        if sessions.len() >= SESSIONS {
            return Err(429);
        }
        let session = Arc::new(Session {
            streaming,
            negotiated,
            queue: Mutex::default(),
            wake: Notify::new(),
            readers: Semaphore::new(16),
        });
        sessions.insert(id.to_owned(), session.clone());
        Ok(Self {
            id: id.to_owned(),
            table,
            session,
        })
    }
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        lock(&self.session.queue).closed = true;
        let mut sessions = lock(self.table);
        if sessions
            .get(&self.id)
            .is_some_and(|s| Arc::ptr_eq(s, &self.session))
        {
            sessions.remove(&self.id);
        }
    }
}
pub struct Origin {
    allow_ws: bool,
    upload_budget: sb_h2::Hint,
    scope: u64,
    xmux: bool,
    tls: tokio_rustls::TlsAcceptor,
    key: ServerKey,
    base: String,
    table: Table,
    readers: Semaphore,
    streams: Semaphore,
}
fn headers(code: u16) -> http::response::Builder {
    Response::builder()
        .status(code)
        .header("cache-control", "no-store, no-transform")
        .header("x-content-type-options", "nosniff")
}
fn answer(mut response: SendResponse<Bytes>, code: u16) -> Result<()> {
    let mut reply = headers(code);
    if code == 204 {
        reply = reply.header(HEADER, VERSION)
    }
    response.send_response(reply.body(())?, true)?;
    Ok(())
}
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
async fn body(mut stream: RecvStream) -> Result<Bytes> {
    // Short control messages normally fit in one DATA frame. Keep its Bytes
    // until a second nonempty frame actually requires joining the body.
    let mut first = Bytes::new();
    let mut joined = bytes::BytesMut::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk?;
        let n = chunk.len();
        ensure!(first.len() + joined.len() + n <= PACKET, "oversized POST");
        if !chunk.is_empty() {
            if first.is_empty() && joined.is_empty() {
                first = chunk;
            } else {
                if !first.is_empty() {
                    joined.reserve(first.len() + n);
                    joined.extend_from_slice(&first);
                    first = Bytes::new();
                }
                joined.extend_from_slice(&chunk);
            }
        }
        stream.flow_control().release_capacity(n)?;
    }
    let data = if first.is_empty() { joined.freeze() } else { first };
    ensure!(!data.is_empty(), "empty POST");
    Ok(data)
}

impl Origin {
    pub fn new(cert: &str, key: &str, spec: &str, path: &str, allow_ws: bool) -> Result<Self> {
        ensure!(valid_path(path), "invalid CDN path");
        let certs = rustls_pemfile::certs(&mut BufReader::new(File::open(cert)?))
            .collect::<std::io::Result<Vec<_>>>()?;
        let sk = rustls_pemfile::private_key(&mut BufReader::new(File::open(key)?))?
            .context("missing TLS key")?;
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, sk)?;
        config.alpn_protocols = vec![b"h2".to_vec()];
        if allow_ws { config.alpn_protocols.push(b"http/1.1".to_vec()); }
        Ok(Self {
            allow_ws,
            scope: sb_h2::link::listener_id(),
            upload_budget: sb_h2::Hint::default(),
            xmux: false,
            tls: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
            key: ServerKey::parse(spec)?,
            base: format!("{path}/"),
            table: Mutex::default(),
            readers: Semaphore::new(96),
            streams: Semaphore::new(512),
        })
    }
    /// CDN edges may already coalesce unrelated requests onto one H2 link.
    /// This opt-in raises connection credit only. Session and body limits stay fixed.
    pub fn with_xmux(mut self, enabled: bool) -> Self {
        self.xmux = enabled;
        self
    }
    pub async fn serve<F, Fut>(
        self: Arc<Self>,
        addr: SocketAddr,
        stop: CancellationToken,
        relay: F,
    ) -> Result<()>
    where
        F: Fn(DuplexStream, Option<sb_h2::link::Lane>) -> Fut + Send + Sync + Clone + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let listener = TcpListener::bind(addr).await?;
        let slots = Arc::new(Semaphore::new(256));
        let mut workers = JoinSet::new();
        loop {
            tokio::select! {
                _=stop.cancelled()=>return Ok(()),
                Some(_)=workers.join_next()=>{},
                next=listener.accept()=>{
                    let (s,_)=next?;
                    let Ok(permit)=slots.clone().try_acquire_owned() else {continue};
                    let origin=self.clone();
                    let relay=relay.clone();
                    workers.spawn(async move{
                        let _permit=permit;
                        let _=origin.accept(s,relay).await;
                    });
                }
            }
        }
    }
    async fn accept<F, Fut>(self: Arc<Self>, tcp: TcpStream, relay: F) -> Result<()>
    where
        F: Fn(DuplexStream, Option<sb_h2::link::Lane>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        tcp.set_nodelay(true)?;
        let tls = timeout(REQUEST, self.tls.accept(tcp)).await??;
        match tls.get_ref().1.alpn_protocol() {
            Some(b"h2") => self.serve_h2(tls, relay, false).await,
            Some(b"http/1.1") | None if self.allow_ws => {
                let ws = timeout(REQUEST, websocket::server(tls, &self.base)).await??;
                self.serve_h2(ws, relay, true).await
            }
            _ => bail!("CDN ALPN mismatch"),
        }
    }

    async fn serve_h2<T, F, Fut>(self: Arc<Self>, tls:T, relay:F, streaming:bool) -> Result<()>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        F: Fn(DuplexStream, Option<sb_h2::link::Lane>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let mut conn = timeout(
            REQUEST,
            h2::server::Builder::new()
                .max_concurrent_streams(64)
                // One bounded POST holds at most PACKET. Only the aggregate
                // credit can constrain a burst of independently numbered POSTs.
                .initial_window_size(if streaming { sb_h2::BASE_WINDOW } else { 512 * 1024 })
                .initial_connection_window_size(sb_h2::BASE_WINDOW)
                .max_header_list_size(HEADERS)
                .handshake(tls),
        )
        .await??;
        let mut workers = JoinSet::new();
        let fair = sb_h2::link::Lane::server(true);
        let (window, mut updates) = sb_h2::EdgeWindow::new(&self.upload_budget);
        loop {
            tokio::select! {
                Some(_)=workers.join_next()=>{},
                _=tokio::time::sleep(STALL), if workers.is_empty()=>return Ok(()),
                size = updates.next() => {
                    updates.apply(size, |n| {
                        conn.set_target_window_size(n);
                        if std::env::var_os("SB_TEST_TRACE").is_some() {
                            eprintln!("SB-CDN origin upload window {n}");
                        }
                        true
                    });
                }
                req=conn.accept()=>{
                    let Some(pair)=req else{break};
                    let (req,res)=match pair {
                        Err(e) if e.is_reset()=>continue,
                        Err(_)=>break,
                        Ok(pair)=>pair,
                    };
                    if workers.len()>=64 {let _=answer(res,429);continue}
                    let origin=self.clone();
                    let relay=relay.clone();
                    let fair=fair.clone();
                    let window=window.clone();
                    workers.spawn(async move{
                        let Ok(_permit)=origin.streams.try_acquire() else{return answer(res,429)};
                        origin.request(req,res,relay,fair,window,streaming).await
                    });
                }
            }
        }
        // A GET whose END_STREAM has already left this H2 socket can
        // still own a live upload from other edge sockets. Dropping its
        // JoinSet here truncates acknowledged POSTs. Unfinished downloads
        // observe the broken sender. Completed ones have their own upload
        // inactivity deadline and remain charged to the global limits.
        drop(conn);
        while workers.join_next().await.is_some() {}
        Ok(())
    }
    async fn request<F, Fut>(
        &self,
        req: Request<RecvStream>,
        mut res: SendResponse<Bytes>,
        relay: F,
        fair: sb_h2::link::Lane,
        window: sb_h2::EdgeWindow,
        streaming: bool,
    ) -> Result<()>
    where
        F: Fn(DuplexStream, Option<sb_h2::link::Lane>) -> Fut + Send + Sync,
        Fut: Future<Output = Result<()>> + Send,
    {
        if !field(req.headers(), HEADER, VERSION)
            || req.uri().query().is_some()
            || req.headers().contains_key("content-encoding")
        {
            return answer(res, 404);
        }
        let Some(route) = req.uri().path().strip_prefix(&self.base) else {
            return answer(res, 404);
        };
        let mut parts = route.split('/');
        let (Some(action), Some(id)) = (parts.next(), parts.next()) else {
            return answer(res, 404);
        };
        if !valid_id(id) {
            return answer(res, 404);
        }
        if !streaming && req.method() == http::Method::POST && action == "up" && binary(req.headers()) {
            let Some(num) = parts.next() else {
                return answer(res, 404);
            };
            let Ok(seq) = num.parse::<u64>() else {
                return answer(res, 400);
            };
            if num != seq.to_string() || seq == u64::MAX || parts.next().is_some() {
                return answer(res, 400);
            }
            let session = { lock(&self.table).get(id).cloned() };
            let Some(session) = session else {
                return answer(res, 409);
            };
            if session.streaming { return answer(res, 409); }
            // Reject an impossible sequence before reserving a body buffer.
            // push() verifies the window again after the await.
            {
                let q = lock(&session.queue);
                if q.closed || seq.saturating_sub(q.next) >= WINDOW {
                    return answer(res, 409);
                }
            }
            if field(req.headers(), FIN, VERSION) {
                if !session.negotiated {
                    return answer(res, 400);
                }
                // A proxy is allowed to terminate a zero-length POST with
                // an empty DATA frame instead of ending it on HEADERS.
                let mut payload = req.into_body();
                if !payload.is_end_stream() {
                    let empty = async {
                        while let Some(frame) = payload.data().await {
                            if !frame.is_ok_and(|b| b.is_empty()) {
                                return false;
                            }
                        }
                        true
                    };
                    if !matches!(timeout(REQUEST, empty).await, Ok(true)) {
                        return answer(res, 400);
                    }
                }
                let status = lock(&session.queue).finish(seq);
                if status == 204 {
                    session.wake.notify_one()
                }
                return answer(res, status);
            }
            let Ok(_slot) = self.readers.try_acquire() else {
                return answer(res, 429);
            };
            let Ok(_one) = session.readers.try_acquire() else {
                return answer(res, 429);
            };
            let data = match timeout(REQUEST, body(req.into_body())).await {
                Ok(Ok(buf)) => buf,
                Ok(Err(_)) => return answer(res, 400),
                Err(_) => return answer(res, 503),
            };
            let len = data.len();
            let (status, wake, fresh) = {
                let mut queue = lock(&session.queue);
                let fresh = seq >= queue.next && !queue.pending.contains_key(&seq);
                let deliver = seq == queue.next && fresh;
                (queue.push(seq, data), deliver, fresh)
            };
            // Retransmitted sequence numbers do not buy extra credit.
            if status == 204 && fresh {
                window.delivered(len, false);
            }
            if status == 204 && wake {
                session.wake.notify_one()
            }
            return answer(res, status);
        }
        let valid = if streaming {
            req.method() == http::Method::POST && binary(req.headers())
                && field(req.headers(), FIN, VERSION)
        } else { req.method() == http::Method::GET };
        if !valid || action != "down" || parts.next().is_some() {
            return answer(res, 404);
        }
        let negotiated = field(req.headers(), FIN, VERSION);
        let registration = match Registration::claim(&self.table, id, negotiated, streaming) {
            Ok(registration) => registration,
            Err(code) => return answer(res, code),
        };
        let mut reply = headers(200)
            .header("content-type", BINARY)
            .header(HEADER, VERSION);
        if negotiated {
            reply = reply.header(FIN, VERSION);
        }
        let reply = reply.body(())?;
        let mut tx = res.send_response(reply, false)?;
        // The prefix survives proxies which strip response extension headers.
        let link = (self.xmux && sb_h2::link::offered(req.headers())).then(|| fair.edge_session().server_repair(req.headers(),self.scope));
        let prefix = if link.as_ref().is_some_and(|l| l.negotiated()) {
            REPAIR_PREAMBLE
        } else if link.is_some() {
            LINK_PREAMBLE
        } else {
            PREAMBLE
        };
        timeout(REQUEST, send(&mut tx, Bytes::from_static(prefix), false)).await??;
        let (mut wire, other) = duplex(BUFFER);
        let (mut down, up) = tokio::io::split(other);
        let dispatch = async {
            let keys = timeout(Duration::from_secs(30), self.key.handshake(&mut wire)).await??;
            let (plain, inner) = duplex(BUFFER);
            tokio::try_join!(keys.pump(wire, inner), relay(plain, link))?;
            Ok::<_, anyhow::Error>(())
        };
        let (upload_done, mut uploaded) = tokio::sync::oneshot::channel();
        let receive = async {
            if !streaming { return registration.session.assemble(up).await; }
            let mut body = req.into_body();
            let mut up = up;
            while let Some(part) = body.data().await {
                let chunk = part?;
                if chunk.is_empty() { continue; }
                timeout(STALL, up.write_all(&chunk)).await??;
                body.flow_control().release_capacity(chunk.len())?;
                window.delivered(chunk.len(), false);
                // Also bound an upload that outlives its response by inactivity.
                lock(&registration.session.queue).next += 1;
            }
            up.shutdown().await?;
            let _ = upload_done.send(());
            Ok(())
        };
        let response = async {
            // Include the four-byte prefix in the 32 KiB write so a full
            // record fits in two default H2 frames without a tiny third DATA.
            let mut buf = vec![0; FRAME];
            let mut acked = !streaming;
            let mut eof = false;
            let mut last = (tokio::time::Instant::now(), 0);
            loop {
                if eof && acked {
                    tx.send_data(Bytes::new(), true)?;
                    break;
                }
                let n = tokio::select! {
                    reset=poll_fn(|cx|tx.poll_reset(cx))=>bail!("downstream reset: {:?}",reset),
                    ack=&mut uploaded, if !acked => {
                        ack.context("CDN WS upload cancelled")?;
                        timeout(STALL, send(&mut tx, Bytes::from_static(&WS_ACK), false)).await??;
                        acked = true;
                        continue;
                    },
                    r=down.read(&mut buf[4..]), if !eof => {
                        let n=r?;
                        if n == 0 {
                            eof = true;
                            if streaming {
                                timeout(STALL, send(&mut tx, Bytes::from_static(&WS_EOF), false)).await??;
                                last = (tokio::time::Instant::now(), lock(&registration.session.queue).next);
                            }
                            continue;
                        }
                        n
                    },
                    _=tokio::time::sleep(PULSE)=>{
                        if eof {
                            let progress = lock(&registration.session.queue).next;
                            if last.1 != progress { last = (tokio::time::Instant::now(), progress); }
                            ensure!(last.0.elapsed() < STALL, "CDN WS upload idle after EOF");
                        }
                        0
                    },
                };
                let packet = if n == 0 {
                    Bytes::from_static(&[0, 0, 0, 0])
                } else {
                    buf[..4].copy_from_slice(&(n as u32).to_be_bytes());
                    Bytes::copy_from_slice(&buf[..4 + n])
                };
                timeout(STALL, send(&mut tx, packet, false)).await??;
            }
            Ok::<_, anyhow::Error>(())
        };
        if negotiated {
            // Keep draining buffered download DATA after dispatch completes.
            // A target may half-close first. Bound that state by inactivity,
            // not by the total time spent uploading.
            let session = &registration.session;
            let transfer = async {
                tokio::try_join!(dispatch, receive)?;
                Ok::<_, anyhow::Error>(())
            };
            tokio::pin!(transfer);
            tokio::pin!(response);
            tokio::select! {
                result=&mut transfer=>{result?;return response.await;}
                result=&mut response=>result?,
            }
            loop {
                let seq = lock(&session.queue).next;
                match timeout(STALL, &mut transfer).await {
                    Ok(result) => return result,
                    Err(_) if seq == lock(&session.queue).next => {
                        bail!("CDN upload idle after EOF")
                    }
                    Err(_) => {}
                }
            }
        }
        tokio::select! {
            r=dispatch=>r,
            r=receive=>r,
            r=response=>r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_upload_fin() {
        let mut q = Queue::default();
        assert_eq!(q.push(1, Bytes::from_static(b"b")), 204);
        assert_eq!(q.finish(1), 409);
        assert_eq!(q.finish(2), 409);
        assert_eq!(q.push(0, Bytes::from_static(b"a")), 204);
        assert_eq!(q.finish(2), 204);
        assert_eq!(q.finish(2), 204);
        assert_eq!(q.finish(3), 409);
        assert_eq!(q.push(2, Bytes::from_static(b"c")), 409);
        assert_eq!(q.pop().unwrap().as_ref(), b"a");
        assert_eq!(q.pop().unwrap().as_ref(), b"b");
        assert_eq!(q.fin, Some(q.next));
    }
    #[test]
    fn duplicate_get_leaves_active_stream_and_queued_upload_intact() {
        let table = Table::default();
        let id = "0123456789abcdef0123456789abcdef";
        let live = Registration::claim(&table, id, false, false).unwrap();
        assert_eq!(
            lock(&live.session.queue).push(0, Bytes::from_static(b"A")),
            204
        );
        assert!(matches!(Registration::claim(&table, id, false, false), Err(409)));
        assert!(Arc::ptr_eq(lock(&table).get(id).unwrap(), &live.session));
        assert_eq!(
            lock(&live.session.queue).pop(),
            Some(Bytes::from_static(b"A"))
        );
        let old = live.session.clone();
        drop(live);
        assert!(lock(&old.queue).closed && lock(&table).is_empty());
        let new = Registration::claim(&table, id, false, false).unwrap();
        assert!(!Arc::ptr_eq(&old, &new.session));
    }

    #[test]
    fn out_of_order_and_ack_loss() {
        let mut q = Queue::default();
        let a = Bytes::from_static(b"A");
        let b = Bytes::from_static(b"B");
        assert_eq!(q.push(1, b.clone()), 204);
        assert_eq!(q.push(1, b.clone()), 204);
        assert_eq!(q.push(1, a.clone()), 400);
        assert_eq!(q.push(32, a.clone()), 409);
        assert_eq!(q.push(0, a.clone()), 204);
        assert_eq!(q.pop().unwrap(), a);
        assert_eq!(q.push(0, a), 204);
        assert_eq!(q.pop().unwrap(), b);
        assert!(q.pop().is_none());
        q.closed = true;
        assert_eq!(q.push(1, b), 409);
    }
}
