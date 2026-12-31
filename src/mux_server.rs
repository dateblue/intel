//! One authenticated outer connection, with opt-in independent H2 POSTs.
//! Both protocols use the same VLESS reader, Vision framing and target relay.
use super::{Groups, relay, relay_vision};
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

// The first POST determines whether this connection may be reused. FEC
// remains per POST, so an open plain stream never changes framing midway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Repair {
    Plain,
    Fixed,
    Adaptive,
    Feedback,
    Elastic,
}

pub(super) struct DirectProfile {
    path: String,
    window: u32,
    fast: bool,
    users: HashSet<Uuid>,
    vision: Option<sb_vision::Acceptor>,
    upload_budget: sb_h2::Hint,
    fixed: Option<Groups>,
    adaptive: Option<Groups>,
    feedback: Option<Groups>,
    elastic: Option<Groups>,
    mux_slots: Option<Arc<Semaphore>>,
}

impl DirectProfile {
    pub(super) fn new(
        path: String,
        window: u32,
        fast: bool,
        users: HashSet<Uuid>,
        vision: Option<sb_vision::Acceptor>,
        fec: bool,
        mux: bool,
    ) -> Self {
        Self {
            path,
            window,
            fast,
            users,
            vision,
            upload_budget: sb_h2::Hint::default(),
            fixed: fec.then(Groups::default),
            // Keep the registration namespaces distinct even for a reused
            // token. A client cannot combine lanes using different codecs.
            adaptive: (fec && mux).then(Groups::adaptive),
            feedback: (fec && mux).then(Groups::feedback),
            elastic: (fec && mux).then(Groups::elastic),
            mux_slots: mux.then(|| Arc::new(Semaphore::new(LISTENER_MUX_STREAMS))),
        }
    }

    fn check<B>(&self, req: &Request<B>, mux: bool) -> Result<Repair, StatusCode> {
        let h = req.headers();
        let fec = h.contains_key(sb_h2::FEC_HEADER);
        let auto = h.contains_key(sb_h2::AUTO_HEADER);
        let gap = h.contains_key(sb_h2::GAP_HEADER);
        let live = h.contains_key(sb_h2::ELASTIC_HEADER);
        let delivery = h.contains_key(sb_h2::BUDGET_HEADER);
        let standby = h.contains_key(sb_h2::STANDBY_HEADER);
        let timed = h.contains_key(sb_h2::TIMING_HEADER);
        if (timed && !(live && delivery))
            || !sb_h2::matches_timing(h, timed)
            || (delivery && !(live || gap))
            || (standby && !live)
            || !sb_h2::matches_standby(h, standby)
            || !sb_h2::matches_budget(h, delivery)
            || !sb_h2::matches_elastic(h, live)
            || (live && !(mux && auto && !fec && !gap && self.elastic.is_some()))
            || (gap && !(mux && fec && auto && self.feedback.is_some()))
            || !sb_h2::matches_gap(h, gap)
            || (mux && self.mux_slots.is_none())
            || !sb_h2::matches_mux(h, mux)
            || (fec && self.fixed.is_none())
            || !sb_h2::matches_fec(h, fec)
            || (auto && (!mux || self.adaptive.is_none()))
            || !sb_h2::matches_auto(h, auto)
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
        Ok(if live {
            Repair::Elastic
        } else if gap {
            Repair::Feedback
        } else if auto && fec {
            Repair::Adaptive
        } else if fec {
            Repair::Fixed
        } else {
            Repair::Plain
        })
    }

    fn start(&self, (req, mut reply): Post, mux: bool) -> Result<(sb_h2::Stream, Repair)> {
        let mode = match self.check(&req, mux) {
            Ok(mode) => mode,
            Err(status) => {
                reply.send_response(http::Response::builder().status(status).body(())?, true)?;
                bail!("rejected H2 envelope")
            }
        };
        let mut res = sb_h2::response();
        let h = res.headers_mut();
        if mux {
            h.insert(sb_h2::MUX_HEADER, HeaderValue::from_static(sb_h2::MUX_MODE));
        }
        if req.headers().contains_key(sb_h2::BUDGET_HEADER) {
            h.insert(
                sb_h2::BUDGET_HEADER,
                HeaderValue::from_static(sb_h2::BUDGET_MODE),
            );
        }
        if req.headers().contains_key(sb_h2::TIMING_HEADER) {
            h.insert(sb_h2::TIMING_HEADER, HeaderValue::from_static(sb_h2::TIMING_MODE));
        }
        if mode == Repair::Feedback {
            h.insert(sb_h2::GAP_HEADER, HeaderValue::from_static(sb_h2::GAP_MODE));
        }
        if mode == Repair::Elastic {
            if req.headers().contains_key(sb_h2::STANDBY_HEADER) {
                h.insert(
                    sb_h2::STANDBY_HEADER,
                    HeaderValue::from_static(sb_h2::STANDBY_MODE),
                );
            }
            h.insert(
                sb_h2::ELASTIC_HEADER,
                HeaderValue::from_static(sb_h2::ELASTIC_MODE),
            );
        } else if mode != Repair::Plain {
            h.insert(sb_h2::FEC_HEADER, HeaderValue::from_static(sb_h2::FEC_MODE));
        }
        if req.headers().contains_key(sb_h2::AUTO_HEADER) {
            h.insert(
                sb_h2::AUTO_HEADER,
                HeaderValue::from_static(sb_h2::AUTO_MODE),
            );
        }
        if let Some(inner) = &self.vision {
            inner.decorate(h);
        }
        let tx = reply.send_response(res, false)?;
        let standby = mode == Repair::Elastic && req.headers().contains_key(sb_h2::STANDBY_HEADER);
        Ok((
            sb_h2::Stream::new(req.into_body(), tx, self.fast).with_standby(standby),
            mode,
        ))
    }

    async fn transfer(
        &self,
        stream: sb_h2::Stream,
        mode: Repair,
        budgets: Option<super::fec_group::Budgets>,
    ) -> Result<()> {
        let groups = match mode {
            Repair::Plain => None,
            Repair::Elastic => Some(
                self.elastic
                    .as_ref()
                    .context("missing elastic FEC support")?,
            ),
            Repair::Fixed => Some(self.fixed.as_ref().context("missing FEC support")?),
            Repair::Feedback => Some(self.feedback.as_ref().context("missing feedback support")?),
            Repair::Adaptive => Some(
                self.adaptive
                    .as_ref()
                    .context("missing adaptive FEC support")?,
            ),
        };
        match &self.vision {
            Some(inner) => relay_vision(stream, &self.users, inner, groups, budgets).await,
            None => relay(stream, &self.users, groups, budgets).await,
        }
    }

    pub(super) async fn serve<T: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        io: T,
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
            self.multi(&mut conn, first).await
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
        let (mut stream, mode) = self.start(first, false)?;
        let mut updates = if self.window == 0 {
            stream.track_upload(&self.upload_budget)
        } else {
            sb_h2::WindowUpdates::default()
        };
        let transfer = self.transfer(stream, mode, None);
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
                    None => return Ok(()),
                }
            }
        }
    }

    fn submit(
        self: &Arc<Self>,
        jobs: &mut JoinSet<()>,
        mut post: Post,
        upload: Option<&sb_h2::UploadWindow>,
        budgets: &super::fec_group::Budgets,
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
        let budgets = post
            .0
            .headers()
            .contains_key(sb_h2::BUDGET_HEADER)
            .then(|| budgets.for_post(post.0.headers().contains_key(sb_h2::TIMING_HEADER)));
        let (mut stream, mode) = self.start(post, true)?;
        if let Some(window) = upload {
            stream.track_mux_upload(window);
        }
        let profile = self.clone();
        jobs.spawn(async move {
            let _permit = permit;
            if let Err(e) = profile.transfer(stream, mode, budgets).await {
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
        // The primary H2 connection owns one independent registry. Only
        // authenticated POSTs from the same user can acquire the same budget.
        let budgets = super::fec_group::Budgets::default();
        let _ = self.submit(&mut jobs, first, upload.as_ref(), &budgets);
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
                        let _ = self.submit(&mut jobs, post, upload.as_ref(), &budgets);
                    }
                    Some(Err(e)) if e.is_reset() => continue,
                    Some(Err(e)) => return Err(e.into()),
                    None => return Ok(()),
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

    fn profile(mux: bool, fec: bool) -> DirectProfile {
        DirectProfile::new("/x".to_owned(), 0, false, [USER].into(), None, fec, mux)
    }

    fn request(mux: bool, fec: bool, auto: bool) -> Request<()> {
        let mut r = Request::post("https://test.invalid/x")
            .version(http::Version::HTTP_2)
            .header("content-type", "application/octet-stream");
        if mux {
            r = r.header(sb_h2::MUX_HEADER, sb_h2::MUX_MODE);
        }
        if fec {
            r = r.header(sb_h2::FEC_HEADER, sb_h2::FEC_MODE);
        }
        if auto {
            r = r.header(sb_h2::AUTO_HEADER, sb_h2::AUTO_MODE);
        }
        r.body(()).unwrap()
    }

    #[test]
    fn arrival_requires_elastic_delivery_and_single_exact_offer() {
        let server = profile(true, true);
        let mut r = request(true, false, true);
        let bad = Err(StatusCode::UPGRADE_REQUIRED);
        let v = HeaderValue::from_static(sb_h2::TIMING_MODE);
        r.headers_mut().insert(sb_h2::TIMING_HEADER, v.clone());
        r.headers_mut().insert(sb_h2::ELASTIC_HEADER, HeaderValue::from_static(sb_h2::ELASTIC_MODE));
        assert_eq!(server.check(&r, true), bad);
        r.headers_mut().insert(sb_h2::BUDGET_HEADER, HeaderValue::from_static(sb_h2::BUDGET_MODE));
        assert_eq!(server.check(&r, true), Ok(Repair::Elastic));
        r.headers_mut().append(sb_h2::TIMING_HEADER, v);
        assert_eq!(server.check(&r, true), bad);
        r.headers_mut().insert(sb_h2::TIMING_HEADER, HeaderValue::from_static("unknown"));
        assert_eq!(server.check(&r, true), bad);
    }

    #[test]
    fn delivery_requires_feedback_transport_and_one_exact_offer() {
        let server = profile(true, true);
        let mut r = request(true, false, true);
        let bad = Err(StatusCode::UPGRADE_REQUIRED);
        let value = HeaderValue::from_static(sb_h2::BUDGET_MODE);
        r.headers_mut().insert(sb_h2::BUDGET_HEADER, value.clone());
        assert_eq!(server.check(&r, true), bad);
        r.headers_mut().insert(
            sb_h2::ELASTIC_HEADER,
            HeaderValue::from_static(sb_h2::ELASTIC_MODE),
        );
        assert_eq!(server.check(&r, true), Ok(Repair::Elastic));
        r.headers_mut().append(sb_h2::BUDGET_HEADER, value);
        assert_eq!(server.check(&r, true), bad);
        r.headers_mut().insert(
            sb_h2::BUDGET_HEADER,
            HeaderValue::from_static("unsupported"),
        );
        assert_eq!(server.check(&r, true), bad);
    }
    #[test]
    fn standby_requires_an_exact_single_offer_on_an_elastic_stream() {
        let server = profile(true, true);
        let bad = Err(StatusCode::UPGRADE_REQUIRED);
        let mut r = request(true, false, true);
        let v = HeaderValue::from_static(sb_h2::STANDBY_MODE);
        r.headers_mut().insert(sb_h2::STANDBY_HEADER, v.clone());
        assert_eq!(server.check(&r, true), bad);
        r.headers_mut().insert(
            sb_h2::ELASTIC_HEADER,
            HeaderValue::from_static(sb_h2::ELASTIC_MODE),
        );
        assert_eq!(server.check(&r, true), Ok(Repair::Elastic));
        r.headers_mut().append(sb_h2::STANDBY_HEADER, v);
        assert_eq!(server.check(&r, true), bad);
        r.headers_mut()
            .insert(sb_h2::STANDBY_HEADER, HeaderValue::from_static("unknown"));
        assert_eq!(server.check(&r, true), bad);
    }

    #[test]
    fn elastic_requires_mux_auto_and_one_exact_offer() {
        let server = profile(true, true);
        let bad = Err(StatusCode::UPGRADE_REQUIRED);
        for (mux, fec, auto) in [
            (true, false, true),
            (false, false, true),
            (true, true, true),
            (true, false, false),
        ] {
            let mut r = request(mux, fec, auto);
            r.headers_mut().insert(
                sb_h2::ELASTIC_HEADER,
                HeaderValue::from_static(sb_h2::ELASTIC_MODE),
            );
            assert_eq!(
                server.check(&r, mux),
                if mux && !fec && auto {
                    Ok(Repair::Elastic)
                } else {
                    bad
                }
            );
            assert_eq!(profile(true, false).check(&r, mux), bad);
            r.headers_mut().append(
                sb_h2::ELASTIC_HEADER,
                HeaderValue::from_static(sb_h2::ELASTIC_MODE),
            );
            assert_eq!(server.check(&r, mux), bad);
        }
    }

    #[test]
    fn repair_requires_an_unambiguous_coded_mux_post() {
        let server = profile(true, true);
        let with_gap = |mux, fec, auto| {
            let mut r = request(mux, fec, auto);
            r.headers_mut()
                .insert(sb_h2::GAP_HEADER, HeaderValue::from_static(sb_h2::GAP_MODE));
            r
        };
        let mut ok = with_gap(true, true, true);
        assert_eq!(server.check(&ok, true), Ok(Repair::Feedback));
        let bad = Err(StatusCode::UPGRADE_REQUIRED);
        assert_eq!(profile(true, false).check(&ok, true), bad);
        for (m, f, a) in [
            (true, false, true),
            (false, true, false),
            (true, true, false),
        ] {
            assert_eq!(server.check(&with_gap(m, f, a), m), bad);
        }
        ok.headers_mut()
            .append(sb_h2::GAP_HEADER, HeaderValue::from_static(sb_h2::GAP_MODE));
        assert_eq!(server.check(&ok, true), bad);
        ok.headers_mut()
            .insert(sb_h2::GAP_HEADER, HeaderValue::from_static("unknown"));
        assert_eq!(server.check(&ok, true), bad);
    }

    #[test]
    fn independent_negotiation_and_strict_headers() {
        let p = profile(true, true);
        assert_eq!(
            p.check(&request(false, false, false), false),
            Ok(Repair::Plain)
        );
        assert_eq!(
            p.check(&request(false, true, false), false),
            Ok(Repair::Fixed)
        );
        assert_eq!(
            p.check(&request(true, false, false), true),
            Ok(Repair::Plain)
        );
        assert_eq!(
            p.check(&request(true, true, false), true),
            Ok(Repair::Fixed)
        );
        assert_eq!(
            p.check(&request(true, true, true), true),
            Ok(Repair::Adaptive)
        );
        let mismatch = Err(StatusCode::UPGRADE_REQUIRED);
        assert_eq!(p.check(&request(true, true, false), false), mismatch);
        assert_eq!(p.check(&request(false, true, false), true), mismatch);
        assert_eq!(p.check(&request(false, true, true), false), mismatch);
        assert_eq!(
            p.check(&request(true, false, true), true),
            Ok(Repair::Plain)
        );
        assert_eq!(
            profile(true, false).check(&request(true, false, true), true),
            mismatch
        );
        assert_eq!(
            profile(false, true).check(&request(true, true, true), true),
            mismatch
        );
        assert_eq!(
            profile(true, false).check(&request(true, true, true), true),
            mismatch
        );
        for (header, mode) in [
            (sb_h2::MUX_HEADER, sb_h2::MUX_MODE),
            (sb_h2::FEC_HEADER, sb_h2::FEC_MODE),
            (sb_h2::AUTO_HEADER, sb_h2::AUTO_MODE),
        ] {
            let mut r = request(true, true, true);
            r.headers_mut()
                .append(header, HeaderValue::from_static(mode));
            assert_eq!(p.check(&r, true), mismatch);
            r.headers_mut()
                .insert(header, HeaderValue::from_static("unknown"));
            assert_eq!(p.check(&r, true), mismatch);
        }
    }

    #[tokio::test]
    async fn cancelled_limited_and_invalid_posts_do_not_break_a_sibling() -> Result<()> {
        timeout(Duration::from_secs(6), async {
            let mut p = profile(true, true);
            let slots = Arc::new(Semaphore::new(2));
            p.mux_slots = Some(slots.clone());
            let (client, origin) = duplex(64 * 1024);
            let server = tokio::spawn(async move { Arc::new(p).serve(origin).await });
            let (mut h, driver) = h2::client::handshake(client).await?;
            let driver = tokio::spawn(driver);
            let post = || request(true, false, false);
            let (a, mut delayed) = h.send_request(post(), false)?;
            let first = a.await?;
            assert!(sb_h2::matches_mux(first.headers(), true));
            let (bad, _) = h.send_request(request(false, false, false), true)?;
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
