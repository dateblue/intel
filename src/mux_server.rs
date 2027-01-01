//! One authenticated outer connection, with opt-in independent H2 POSTs.
//! Both protocols use the same VLESS reader, Vision framing and target relay.
use super::{relay, relay_vision};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use clash_lib::sb_vision;
use h2::server::{Connection, SendResponse};
use http::{HeaderValue, Request, StatusCode};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use uuid::Uuid;

const MAX_STREAMS: u32 = 16;
const LISTENER_MUX_STREAMS: usize = 512;
const IDLE: Duration = Duration::from_secs(90);
type Post = (Request<h2::RecvStream>, SendResponse<Bytes>);

pub(super) struct DirectProfile {
    scope: u64,
    path: String,
    window: u32,
    fast: bool,
    users: HashSet<Uuid>,
    vision: Option<sb_vision::Acceptor>,
    upload_budget: sb_h2::Hint,
    mux_slots: Option<Arc<Semaphore>>,
}

impl DirectProfile {
    pub(super) fn new(
        path: String,
        window: u32,
        fast: bool,
        users: HashSet<Uuid>,
        vision: Option<sb_vision::Acceptor>,
        mux: bool,
    ) -> Self {
        Self {
            scope: sb_h2::link::listener_id(),
            path,
            window,
            fast,
            users,
            vision,
            upload_budget: sb_h2::Hint::default(),
            mux_slots: mux.then(|| Arc::new(Semaphore::new(LISTENER_MUX_STREAMS))),
        }
    }

    fn check<B>(&self, req: &Request<B>, mux: bool) -> Result<(), StatusCode> {
        let h = req.headers();
        if (mux && self.mux_slots.is_none())
            || !sb_h2::matches_mux(h, mux)
            || sb_h2::has_retired_headers(h)
            || !sb_h2::matches_vision(h, self.vision.is_some())
            || h.contains_key(sb_h2::VISION_CERT)
        {
            return Err(StatusCode::UPGRADE_REQUIRED);
        }
        if req.method() != http::Method::POST
            || req.uri().path() != self.path
            || req.uri().query().is_some()
            || !sb_h2::binary(h)
        {
            return Err(StatusCode::NOT_FOUND);
        }
        Ok(())
    }

    fn start(&self, (req, mut reply): Post, mux: bool) -> Result<sb_h2::Stream> {
        if let Err(status) = self.check(&req, mux) {
            reply.send_response(http::Response::builder().status(status).body(())?, true)?;
            bail!("rejected H2 envelope")
        }
        let mut res = sb_h2::response();
        let h = res.headers_mut();
        if mux {
            if sb_h2::link::offered(req.headers()) {
                if sb_h2::link::repair_offered(req.headers()) {
                    sb_h2::link::offer_repair(h);
                }
                h.insert(
                    sb_h2::link::HEADER,
                    HeaderValue::from_static(sb_h2::link::VERSION),
                );
            }
            h.insert(sb_h2::MUX_HEADER, HeaderValue::from_static(sb_h2::MUX_MODE));
        }
        if let Some(inner) = &self.vision {
            inner.decorate(h);
        }
        let tx = reply.send_response(res, false)?;
        Ok(sb_h2::Stream::new(req.into_body(), tx, self.fast))
    }

    async fn transfer(&self, stream: sb_h2::Stream, link: Option<sb_h2::link::Lane>) -> Result<()> {
        match &self.vision {
            Some(inner) => relay_vision(stream, &self.users, inner, link).await,
            None if link.is_some() => {
                let stall = stream.stall_timeout();
                super::relay_plain(
                    sb_h2::link::Io::new(stream, link.clone().unwrap()),
                    &self.users,
                    stall, link,
                )
                .await
            }
            None => relay(stream, &self.users).await,
        }
    }

    pub(super) async fn serve<T: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        io: T,
    ) -> Result<()> {
        self.serve_measured(io, sb_h2::link::Lane::server(false)).await
    }

    pub(super) async fn serve_measured<T: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>, io: T, lane: sb_h2::link::Lane,
    ) -> Result<()> {
        let window = if self.window == 0 {
            sb_h2::BASE_WINDOW
        } else {
            self.window
        };
        let max = if self.mux_slots.is_some() {
            MAX_STREAMS
        } else {
            1
        };
        let (mut conn, first) = timeout(sb_h2::DIAL, async {
            let mut conn = h2::server::Builder::new()
                .max_concurrent_streams(max)
                .max_header_list_size(sb_h2::HEADERS)
                .max_frame_size(sb_h2::FRAME)
                .initial_window_size(window)
                .initial_connection_window_size(window)
                .handshake::<_, Bytes>(io)
                .await?;
            let first = conn.accept().await.context("no SB-XHTTP request")??;
            Ok::<_, anyhow::Error>((conn, first))
        })
        .await??;
        let mux = sb_h2::matches_mux(first.0.headers(), true);
        let result = if mux && self.mux_slots.is_some() {
            // No stream can withhold the whole connection's receive credit.
            // Changing SETTINGS per POST would resize every other upload.
            conn.set_target_window_size(window + sb_h2::BASE_WINDOW);
            self.multi(&mut conn, first, lane).await
        } else {
            self.single(&mut conn, first).await
        };
        conn.graceful_shutdown();
        let _ = timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| conn.poll_closed(cx)),
        )
        .await;
        result
    }

    // Preserve R2.7.0's dynamic settings and one request per socket even
    // when that client connects to a listener that also accepts pooled H2.
    async fn single<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut Connection<T, Bytes>,
        first: Post,
    ) -> Result<()> {
        let mut stream = self.start(first, false)?;
        let mut updates = if self.window == 0 {
            stream.track_upload(&self.upload_budget)
        } else {
            sb_h2::WindowUpdates::default()
        };
        let transfer = self.transfer(stream, None);
        tokio::pin!(transfer);
        loop {
            tokio::select! {
                r = &mut transfer => return r,
                size = updates.next() => {
                    updates.apply(size, |size| {
                        if conn.set_initial_window_size(size).is_err() { return false; }
                        conn.set_target_window_size(size);
                        if std::env::var_os("SB_TEST_TRACE").is_some() {
                            eprintln!("SB-XHTTP rx window {size}");
                        }
                        true
                    });
                }
                more = conn.accept() => match more {
                    Some(Ok((_,mut second))) => second.send_reset(h2::Reason::REFUSED_STREAM),
                    Some(Err(e)) => return Err(e.into()),
                    // A graceful GOAWAY can arrive while the target is
                    // still consuming the final buffered request DATA.
                    None => return timeout(Duration::from_secs(8), &mut transfer)
                        .await.context("SB-XHTTP final write stalled")?,
                }
            }
        }
    }

    fn submit(
        self: &Arc<Self>,
        jobs: &mut JoinSet<()>,
        mut post: Post,
        upload: Option<&sb_h2::UploadWindow>,
        lane: &sb_h2::link::Lane,
    ) -> Result<()> {
        // Count jobs as well as H2 streams. After a reset or END_STREAM a
        // target socket may still be winding down in its own task.
        while jobs.try_join_next().is_some() {}
        let slots = self.mux_slots.as_ref().context("mux disabled")?;
        let permit = if jobs.len() < MAX_STREAMS as usize {
            slots.clone().try_acquire_owned().ok()
        } else {
            None
        };
        let Some(permit) = permit else {
            post.1.send_reset(h2::Reason::REFUSED_STREAM);
            bail!("mux at capacity")
        };
        let link = sb_h2::link::offered(post.0.headers()).then(|| lane.server_repair(post.0.headers(), self.scope));
        let mut stream = self.start(post, true)?;
        if let Some(window) = upload {
            stream.track_mux_upload(window);
        }
        let profile = self.clone();
        jobs.spawn(async move {
            let _permit = permit;
            if let Err(e) = profile.transfer(stream, link).await {
                if std::env::var_os("SB_TEST_TRACE").is_some() {
                    eprintln!("SB-XHTTP mux stream: {e:#}");
                }
            }
        });
        Ok(())
    }

    async fn multi<T: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        conn: &mut Connection<T, Bytes>,
        first: Post,
        lane: sb_h2::link::Lane,
    ) -> Result<()> {
        // Dropping JoinSet aborts all its own workers on EOF, transport
        // failure or listener cancellation. No detached target lives on.
        let mut jobs = JoinSet::new();
        // A connection changes its SETTINGS only once per step even when
        // multiple POSTs jointly cross the growth threshold.
        let (upload, mut updates) = if self.window == 0 {
            let (account, updates) = sb_h2::UploadWindow::new(&self.upload_budget);
            (Some(account), updates)
        } else {
            (None, sb_h2::WindowUpdates::default())
        };
        // The client can open siblings before receiving its first reply.
        // A reset of that first POST must not abort the queued siblings.
        let _ = self.submit(&mut jobs, first, upload.as_ref(), &lane);
        let mut idle = Instant::now() + IDLE;
        loop {
            tokio::select! {
                _ = jobs.join_next(), if !jobs.is_empty() => {
                    if jobs.is_empty() { idle = Instant::now() + IDLE; }
                }
                _ = sleep_until(idle), if jobs.is_empty() => return Ok(()),
                size = updates.next() => {
                    updates.apply(size, |size| {
                        if conn.set_initial_window_size(size).is_err() { return false; }
                        conn.set_target_window_size(size + sb_h2::BASE_WINDOW);
                        if std::env::var_os("SB_TEST_TRACE").is_some() {
                            eprintln!("SB-XHTTP rx window {size}");
                        }
                        true
                    });
                }
                next = conn.accept() => match next {
                    Some(Ok(post)) => {
                        // A malformed POST or early RST is local to its stream.
                        let _ = self.submit(&mut jobs, post, upload.as_ref(),&lane);
                    }
                    Some(Err(e)) if e.is_reset() => continue,
                    Some(Err(e)) => return Err(e.into()),
                    None => {
                        // Bound the entire drain, not each remaining POST.
                        let _ = timeout(Duration::from_secs(8), async {
                            while jobs.join_next().await.is_some() {}
                        }).await;
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        net::TcpListener,
    };

    const USER: Uuid = Uuid::from_u128(42);

    fn profile(mux: bool) -> DirectProfile {
        DirectProfile::new("/x".to_owned(), 0, false, [USER].into(), None, mux)
    }

    fn request(mux: bool) -> Request<()> {
        let mut r = Request::post("https://test.invalid/x")
            .version(http::Version::HTTP_2)
            .header("content-type", "application/octet-stream");
        if mux {
            r = r.header(sb_h2::MUX_HEADER, sb_h2::MUX_MODE);
        }
        r.body(()).unwrap()
    }

    #[test]
    fn plain_or_multiplexed_only() {
        let p = profile(true);
        assert_eq!(p.check(&request(false), false), Ok(()));
        assert_eq!(p.check(&request(true), true), Ok(()));
        let bad = Err(StatusCode::UPGRADE_REQUIRED);
        assert_eq!(p.check(&request(true), false), bad);
        assert_eq!(p.check(&request(false), true), bad);
        assert_eq!(profile(false).check(&request(true), true), bad);
        for name in sb_h2::RETIRED_HEADERS {
            let mut r = request(true);
            r.headers_mut().insert(name, HeaderValue::from_static("v1"));
            assert_eq!(p.check(&r, true), bad);
        }
        let mut r = request(true);
        r.headers_mut()
            .append(sb_h2::MUX_HEADER, HeaderValue::from_static(sb_h2::MUX_MODE));
        assert_eq!(p.check(&r, true), bad);
    }

    #[tokio::test]
    async fn cancelled_limited_and_invalid_posts_do_not_break_a_sibling() -> Result<()> {
        timeout(Duration::from_secs(6), async {
            let mut p = profile(true);
            let slots = Arc::new(Semaphore::new(2));
            p.mux_slots = Some(slots.clone());
            let (client, origin) = duplex(64 * 1024);
            let server = tokio::spawn(async move { Arc::new(p).serve(origin).await });
            let (mut h, driver) = h2::client::handshake(client).await?;
            let driver = tokio::spawn(driver);
            let post = || request(true);
            let (a, mut delayed) = h.send_request(post(), false)?;
            let first = a.await?;
            assert!(sb_h2::matches_mux(first.headers(), true));
            let (bad, _) = h.send_request(request(false), true)?;
            assert_eq!(bad.await?.status(), StatusCode::UPGRADE_REQUIRED);
            let (b, mut cancelled) = h.send_request(post(), false)?;
            let _second = b.await?;
            let (full, _tx) = h.send_request(post(), false)?;
            assert!(full.await.unwrap_err().is_reset());
            cancelled.send_reset(h2::Reason::CANCEL);
            while slots.available_permits() == 0 {
                tokio::task::yield_now().await;
            }

            // An unauthenticated POST fails before the destination and
            // releases its own permit. A valid sibling then gets the reply.
            let dst = TcpListener::bind("127.0.0.1:0").await?;
            let mut pre = vec![0];
            pre.extend_from_slice(USER.as_bytes());
            pre.extend_from_slice(&[0, 1]);
            pre.extend_from_slice(&dst.local_addr()?.port().to_be_bytes());
            pre.extend_from_slice(&[1, 127, 0, 0, 1]);
            let (wrong, mut invalid) = h.send_request(post(), false)?;
            let mut wrong = wrong.await?.into_body();
            let mut broken = pre.clone();
            broken[1] ^= 1;
            invalid.send_data(broken.into(), true)?;
            assert!(!matches!(wrong.data().await, Some(Ok(bytes)) if !bytes.is_empty()));
            while slots.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
            let (res, mut tx) = h.send_request(post(), false)?;
            let mut body = res.await?.into_body();
            pre.extend_from_slice(b"query");
            tx.send_data(pre.into(), true)?;
            let (mut echo, _) = dst.accept().await?;
            let mut data = Vec::new();
            echo.read_to_end(&mut data).await?;
            assert_eq!(data, b"query");
            echo.write_all(b"reply after EOF").await?;
            echo.shutdown().await?;
            let mut answer = Vec::new();
            while let Some(chunk) = body.data().await {
                answer.extend_from_slice(&chunk?);
            }
            assert_eq!(answer, b"\0\0reply after EOF");
            delayed.send_reset(h2::Reason::CANCEL);
            while slots.available_permits() != 2 {
                tokio::task::yield_now().await;
            }
            driver.abort();
            let _ = server.await?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(())
    }
}
