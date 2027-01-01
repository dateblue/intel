//! A stream offset lives only for this POST. DATA = length + relative TX time
//! + bytes. REPORT = zero length + echoed TX time + offset + RX time. Reports
//! never elicit reports. They are offered immediately or omitted under pressure.
use super::{
    Lane, Relaxed,
    stripe::{HELLO, MARK, PARITY, Stripe},
};
use bytes::{Buf, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
const DATA: usize = 10;
const REPORT: usize = 26;
const BLOCKED: u64 = 1 << 63;
const PACED: u64 = 1 << 62;
const TIME: u64 = PACED - 1;
const CHUNK: usize = 32768;
#[derive(Default, Clone, Copy)]
struct Point {
    bytes: u64,
    tx: u64,
    rx: u64,
    ack: u64,
}
#[derive(Default)]
struct History {
    last: Option<Point>,
    rtt_min: Option<u64>,
    delivery: u64,
    valid: Option<Instant>,
}
impl History {
    fn sample(&mut self, lane: &Lane, dir: usize, p: Point, blocked: bool, feedback: bool) {
        let Some(last) = self.last else {
            self.last = Some(p);
            return;
        };
        if p.bytes <= last.bytes || p.tx < last.tx || p.rx < last.rx {
            return;
        }
        self.last = Some(p);
        let (n, tx, rx) = (p.bytes - last.bytes, p.tx - last.tx, p.rx - last.rx);
        let ack = p.ack.saturating_sub(last.ack);
        if blocked
            || n < 16384
            || tx.max(rx) > 750_000
            || rx < 3_000
            || tx < 1000
            || (feedback && (ack > 1_500_000 || p.ack.saturating_sub(p.tx) > 2_000_000))
        {
            if feedback {
                self.valid = None;
            }
            lane.counters().skips.fetch_add(1, Relaxed);
            return;
        }
        let reverse = ack as i64 - rx as i64;
        if feedback {
            let rtt = p.ack.saturating_sub(p.tx);
            let rate = n.saturating_mul(1_000_000) / rx.max(tx);
            if self
                .valid
                .is_none_or(|t| t.elapsed() > Duration::from_secs(2))
            {
                self.rtt_min = Some(rtt);
                self.delivery = rate;
            } else {
                self.rtt_min = Some(rtt.min(self.rtt_min.unwrap_or(rtt)));
                self.delivery = (self.delivery * 3 + rate) / 4;
            }
            // A slow feedback path alone must never impose a forward limit.
            self.valid = if reverse <= 8_000 {
                Some(Instant::now())
            } else {
                None
            };
        }
        lane.sample(dir, n, tx, rx, feedback.then_some(reverse))
    }

    fn spacing(&self, sent: u64) -> Option<Duration> {
        let point = self.last?;
        let rtt = self.rtt_min?;
        if self.valid?.elapsed() > Duration::from_millis(350) || self.delivery == 0 {
            return None;
        }
        // Leave at least the measured BDP and two data quanta in flight. Only
        // pace excess lead, and never wait on an ACK to unblock a stream.
        let budget = self.delivery.saturating_mul(rtt) / 1_000_000 + 2 * CHUNK as u64;
        let extra = sent.saturating_sub(point.bytes).saturating_sub(budget);
        if extra == 0 {
            return None;
        }
        let us = extra.saturating_mul(125_000) / self.delivery;
        Some(Duration::from_micros(us.clamp(200, 1500)))
    }
}
pub struct Io<T> {
    io: T,
    stripe: Option<Box<Stripe>>,
    lane: Lane,
    birth: Instant,
    header: [u8; REPORT],
    used: usize,
    left: usize,
    tx: u64,
    rx: u64,
    echo: u64,
    stamp: u64,
    rx_checkpoint: u64,
    rx_tick: u64,
    rx_blocked: bool,
    read_ready: Option<u64>,
    tx_history: History,
    rx_history: History,
    frame: BytesMut,
    writer_waiting: bool,
    closed: bool,
    recent: usize,
    slice: usize,
    yielded: bool,
    delay: Option<Pin<Box<tokio::time::Sleep>>>,
    quantum: usize,
    id: u64,
    paced: bool,
}
impl<T> Drop for Io<T> {
    fn drop(&mut self) {
        self.lane.0.fair.active.fetch_sub(1, Relaxed);
    }
}
impl<T> Io<T> {
    pub fn new(io: T, lane: Lane) -> Self {
        lane.counters().flows.fetch_add(1, Relaxed);
        lane.0.fair.active.fetch_add(1, Relaxed);
        let hot = lane.0.path.hot(lane.0.send);
        if hot {
            lane.counters().bursts.fetch_add(1, Relaxed);
        }
        let frame = BytesMut::new();
        let stripe = Stripe::new(&lane);
        Self {
            stripe,
            io,
            lane,
            birth: Instant::now(),
            header: [0; REPORT],
            used: 0,
            left: 0,
            tx: 0,
            rx: 0,
            echo: 0,
            stamp: 0,
            rx_checkpoint: 0,
            rx_tick: 0,
            rx_blocked: false,
            read_ready: None,
            tx_history: Default::default(),
            rx_history: Default::default(),
            frame,
            writer_waiting: false,
            closed: false,
            recent: 0,
            slice: 0,
            yielded: false,
            delay: None,
            paced: false,
            id: super::SERIAL.fetch_add(1, Relaxed),
            quantum: if hot { 256 * 1024 } else { 96 * 1024 },
        }
    }
    fn tick(&self) -> u64 {
        self.birth.elapsed().as_micros() as u64
    }
    fn field(&self, i: usize) -> u64 {
        u64::from_be_bytes(self.header[i..i + 8].try_into().unwrap())
    }
    fn feedback(&mut self) {
        let now = self.tick();
        let p = Point {
            bytes: self.field(10),
            tx: self.field(2)
                & (if self.stripe.is_some() {
                    TIME & !MARK
                } else {
                    TIME
                }),
            rx: self.field(18),
            ack: now,
        };
        if p.bytes == 0
            || p.bytes > self.tx
            || p.tx > self.stamp
            || p.rx > i64::MAX as u64
            || self
                .tx_history
                .last
                .is_some_and(|q| p.bytes <= q.bytes || p.tx < q.tx || p.rx < q.rx)
        {
            self.lane.counters().skips.fetch_add(1, Relaxed);
            return;
        }
        if self.field(2) & MARK != 0
            && let Some(x) = &mut self.stripe
            && !x.peer_joined
        {
            self.lane.counters().kernel.fetch_add(1, Relaxed);
            x.peer_joined = true;
        }
        if self.field(2) & PACED != 0
            && let Some(s) = &self.stripe
        {
            s.confirmed();
        }
        self.lane.counters().feedback.fetch_add(1, Relaxed);
        self.tx_history.sample(
            &self.lane,
            self.lane.0.send,
            p,
            self.field(2) & BLOCKED != 0,
            true,
        );
    }
    // Recent traffic, not lifetime bytes, controls scheduling. Under contention
    // each bulk writer yields at most once per turn, with a guaranteed quantum.
    fn allowance(&mut self, cx: &mut Context<'_>) -> Poll<usize> {
        if let Some(timer) = &mut self.delay {
            ready!(timer.as_mut().poll(cx));
            self.delay = None;
        }
        let lane = &self.lane.0.fair;
        let idle = self.tick().saturating_sub(self.stamp);
        if idle > 100_000 {
            self.recent = 0;
            self.slice = 0;
        }
        let now = lane.birth.elapsed().as_micros() as u64 + 1;
        if self.recent < CHUNK {
            lane.owner.store(self.id, Relaxed);
            lane.small.store(now, Relaxed);
            return Poll::Ready(CHUNK);
        }
        let competing = lane.active.load(Relaxed) > 1;
        let mark = lane.small.load(Relaxed);
        let interactive = competing
            && lane.owner.load(Relaxed) != self.id
            && mark != 0
            && now.saturating_sub(mark) < 8_000;
        let cap = if interactive {
            8192
        } else if competing {
            65536
        } else {
            self.quantum
        };
        if self.slice >= cap && !self.yielded {
            self.slice = 0;
            self.yielded = true;
            // Don't add a second permanent rate limit on top of TCP. Bound
            // only the lead of a backlogged sender, then sample again.
            if self.recent >= self.quantum
                && self.lane.pressured()
                && let Some(pause) = self.tx_history.spacing(self.tx)
            {
                self.paced = true;
                self.lane.counters().paced.fetch_add(1, Relaxed);
                let mut delay = Box::pin(tokio::time::sleep(pause));
                if delay.as_mut().poll(cx).is_pending() {
                    self.delay = Some(delay);
                    return Poll::Pending;
                }
            } else if competing {
                if interactive {
                    self.lane.counters().priority.fetch_add(1, Relaxed);
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        Poll::Ready(if interactive { 8192 } else { CHUNK })
    }
}
impl<T: AsyncWrite + Unpin> Io<T> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.frame.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.frame))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if n == self.frame.len() {
                self.frame.clear()
            } else {
                self.frame.advance(n)
            }
        }
        Poll::Ready(Ok(()))
    }
    fn report(&mut self, cx: &mut Context<'_>, now: u64) {
        let elapsed = now.saturating_sub(self.rx_tick);
        let n = self.rx - self.rx_checkpoint;
        let edge = self.lane.0.path.0.edge;
        // On CDN each isolated feedback write can become a real POST.
        let (floor, interval, threshold) = if edge {
            (65_536, 120_000, 2_097_152)
        } else {
            (16_384, 45_000, 524_288)
        };
        if n < floor
            || (elapsed < interval
                && (n < threshold || elapsed < if edge { 40_000 } else { 8_000 }))
        {
            return;
        }
        let blocked = std::mem::take(&mut self.rx_blocked);
        let p = Point {
            bytes: self.rx,
            tx: self.echo,
            rx: now,
            ack: 0,
        };
        self.rx_history
            .sample(&self.lane, 1 - self.lane.0.send, p, blocked, false);
        self.rx_checkpoint = self.rx;
        self.rx_tick = now;
        if self.closed
            || self.writer_waiting
            || !self.frame.is_empty()
            || self.stripe.as_ref().is_some_and(|x| !x.hello.is_empty())
        {
            return;
        }
        let mut msg = [0u8; REPORT];
        let saved = self.stripe.as_ref().is_some_and(|x| x.saved);
        let joined = self.stripe.as_ref().is_some_and(|x| x.joined);
        msg[2..10].copy_from_slice(
            &(p.tx
                | if joined { MARK } else { 0 }
                | if blocked { BLOCKED } else { 0 }
                | if saved { PACED } else { 0 })
            .to_be_bytes(),
        );
        msg[10..18].copy_from_slice(&p.bytes.to_be_bytes());
        msg[18..].copy_from_slice(&now.to_be_bytes());
        if let Poll::Ready(Ok(written @ 1..)) = Pin::new(&mut self.io).poll_write(cx, &msg) {
            if let Some(x) = &mut self.stripe {
                x.saved = false
            }
            self.lane.counters().reports.fetch_add(1, Relaxed);
            if written < REPORT {
                self.frame.extend_from_slice(&msg[written..]);
                cx.waker().wake_by_ref();
            }
        }
    }
}
impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for Io<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(x) = &mut s.stripe {
            x.attach();
            x.arm_read(cx);
            if !s.closed
                && !s.writer_waiting
                && s.frame.is_empty()
                && let Some(code) = x.parity()
                && let Poll::Ready(Ok(n @ 1..)) = Pin::new(&mut s.io).poll_write(cx, &code)
            {
                // Never queue a fresh repair behind a blocked writer. After a
                // partial write the rest of this record must be drained.
                s.lane
                    .counters()
                    .repair_tx
                    .fetch_add(code.len() as u64, Relaxed);
                s.frame.extend_from_slice(&code[n..]);
            }
        }
        // Never overwrite the writer's waker, nor gate a read on reverse credit.
        if !s.writer_waiting && !s.frame.is_empty() {
            let _ = s.drain(cx);
        }
        if crate::READER_BLOCKED.try_with(|_| ()).is_ok() {
            s.rx_blocked = true;
        }
        if s.read_ready
            .take()
            .is_some_and(|t| s.tick().saturating_sub(t) > 25_000)
        {
            s.rx_blocked = true;
        }
        for _ in 0..32 {
            if let Some(x) = &mut s.stripe {
                if x.deliver.is_empty() && (s.left == 0 || x.collecting) {
                    x.take_early(s.rx);
                }
                if !x.deliver.is_empty() {
                    let n = x.deliver.len().min(buf.remaining());
                    buf.put_slice(&x.deliver.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                if x.want > 0 {
                    let off = x.control.len() - x.want;
                    let mut part = ReadBuf::new(&mut x.control[off..]);
                    ready!(Pin::new(&mut s.io).poll_read(cx, &mut part))?;
                    let n = part.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    x.want -= n;
                    if x.want == 0 {
                        x.control_done()?;
                    }
                    continue;
                }
                if x.collecting {
                    let off = x.marked.len() - s.left;
                    let mut part = ReadBuf::new(&mut x.marked[off..]);
                    match Pin::new(&mut s.io).poll_read(cx, &mut part) {
                        Poll::Pending => {
                            x.pending();
                            return Poll::Pending;
                        }
                        Poll::Ready(result) => result?,
                    }
                    let n = part.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    s.left -= n;
                    if s.left == 0 {
                        let consumed = x.marked.len();
                        x.finish(s.rx)?;
                        s.rx += consumed as u64;
                        let now = s.tick();
                        s.read_ready = Some(now);
                        s.report(cx, now);
                    }
                    continue;
                }
            }
            if s.left > 0 {
                let count = s.left.min(buf.remaining());
                let mut chunk = ReadBuf::new(buf.initialize_unfilled_to(count));
                ready!(Pin::new(&mut s.io).poll_read(cx, &mut chunk))?;
                let n = chunk.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                buf.advance(n);
                s.left -= n;
                s.rx += n as u64;
                let now = s.tick();
                s.read_ready = Some(now);
                if s.left == 0 {
                    s.report(cx, now);
                }
                return Poll::Ready(Ok(()));
            }
            let len = if s.used >= DATA { REPORT } else { DATA };
            let mut header = ReadBuf::new(&mut s.header[s.used..len]);
            let progress = Pin::new(&mut s.io).poll_read(cx, &mut header);
            if progress.is_pending()
                && let Some(x) = &mut s.stripe
            {
                x.pending()
            }
            ready!(progress)?;
            let n = header.filled().len();
            if n == 0 {
                return Poll::Ready(
                    if s.used == 0 && !s.stripe.as_ref().is_some_and(|x| x.awaiting()) {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    },
                );
            }
            s.used += n;
            if s.used == REPORT {
                s.feedback();
                s.used = 0;
            } else if s.used == DATA {
                let n = u16::from_be_bytes([s.header[0], s.header[1]]) as usize;
                let field = s.field(2);
                if let Some(x) = &mut s.stripe {
                    if matches!(n as u16, HELLO | PARITY) {
                        x.start(n as u16, field)?;
                        s.used = 0;
                        continue;
                    }
                    if !x.have_hello() || n != 0 && x.awaiting() && field & MARK == 0 {
                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                    }
                    if n != 0 && n <= CHUNK && field & MARK != 0 {
                        x.collecting = true;
                        x.marked.resize(n, 0);
                    }
                }
                if n > CHUNK {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                if n != 0 {
                    s.left = n;
                    s.echo = field
                        & (if s.stripe.is_some() {
                            TIME & !MARK
                        } else {
                            TIME
                        });
                    if s.field(2) & PACED != 0 {
                        s.lane.counters().peer_paced.fetch_add(1, Relaxed);
                    }
                    s.rx_blocked |= s.field(2) & BLOCKED != 0;
                    s.used = 0;
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Io<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        s.writer_waiting = true;
        if let Some(x) = &mut s.stripe {
            x.attach();
        }
        ready!(s.drain(cx))?;
        let n = data.len().min(ready!(s.allowance(cx)));
        let stamp = s.tick();
        let limited = stamp.saturating_sub(s.stamp) > 100_000;
        let protect = s.stripe.as_mut().is_some_and(|x| x.select(n, s.tx));
        let flags = (if protect { MARK } else { 0 })
            | (if limited { BLOCKED } else { 0 })
            | (if s.paced { PACED } else { 0 });
        let mut head = [0; DATA];
        head[..2].copy_from_slice(&(n as u16).to_be_bytes());
        head[2..].copy_from_slice(&(stamp | flags).to_be_bytes());
        // Coalesce the capability preface with the first application bytes.
        // In particular this avoids an extra CDN upload POST.
        let hello = s.stripe.as_ref().map_or(&[][..], |x| &x.hello[..]);
        if s.io.is_write_vectored() && hello.is_empty() {
            // Direct H2 can copy the prefix and payload into one owned buffer
            // after credit arrives. Keep only an unaccepted suffix locally.
            let parts = [io::IoSlice::new(&head), io::IoSlice::new(&data[..n])];
            let written = ready!(Pin::new(&mut s.io).poll_write_vectored(cx, &parts))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if written < DATA + n {
                if written < DATA {
                    s.frame.extend_from_slice(&head[written..]);
                }
                s.frame
                    .extend_from_slice(&data[written.saturating_sub(DATA)..n]);
            }
        } else {
            s.frame.reserve(hello.len() + DATA + n);
            s.frame.extend_from_slice(hello);
            s.frame.extend_from_slice(&head);
            s.frame.extend_from_slice(&data[..n]);
            match Pin::new(&mut s.io).poll_write(cx, &s.frame) {
                Poll::Pending => {
                    s.frame.clear();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    s.frame.clear();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    s.frame.clear();
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(written)) => {
                    if written == s.frame.len() {
                        s.frame.clear()
                    } else {
                        s.frame.advance(written)
                    }
                }
            }
        }
        s.writer_waiting = false;
        s.stamp = stamp;
        s.paced = false;
        if let Some(x) = &mut s.stripe {
            x.hello = Default::default();
            if protect {
                x.record(s.tx, &data[..n])
            }
            x.committed(n);
        }
        s.tx += n as u64;
        s.recent = s.recent.saturating_add(n);
        s.slice = s.slice.saturating_add(n);
        s.yielded = false;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer_waiting = true;
        ready!(self.drain(cx))?;
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        self.writer_waiting = false;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(x) = &self.stripe {
            x.close();
        }
        self.closed = true;
        self.writer_waiting = true;
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lead_budget_is_advisory_and_filter_respects_reverse_delay() {
        let lane = Lane::server(false);
        let mut h = History::default();
        let point = |n: u64, extra: u64| Point {
            bytes: n * 100_000,
            tx: n * 20_000,
            rx: n * 20_000,
            ack: n * 20_000 + 50_000 + extra,
        };
        h.sample(&lane, 1, point(1, 0), false, true);
        h.sample(&lane, 1, point(2, 0), false, true);
        assert_eq!(h.spacing(500_000), None);
        assert!(
            h.spacing(700_000)
                .is_some_and(|d| d <= Duration::from_micros(1500))
        );
        h.sample(&lane, 1, point(3, 30_000), false, true);
        assert_eq!(h.spacing(900_000), None);
        assert!(!lane.pressured());
        let before = lane.0.path.0.dir[1].lock().unwrap().samples;
        h.sample(&lane, 1, point(4, 30_000), true, true);
        assert_eq!(lane.0.path.0.dir[1].lock().unwrap().samples, before);
    }

    #[tokio::test]
    async fn short_competitor_yields_without_starving_bulk() {
        let lane = Lane::server(false);
        let (a, mut b) = tokio::io::duplex(256 * 1024);
        let mut big = Io::new(a, lane.clone());
        let (x, _y) = tokio::io::duplex(64);
        let mut short = Io::new(x, lane.clone());
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        big.write_all(&vec![42; CHUNK]).await.unwrap();
        short.write_all(b"hi").await.unwrap();
        big.write_all(&vec![43; CHUNK]).await.unwrap();
        big.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        b.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.len() >= CHUNK * 2 + DATA * 2);
        assert!(lane.counters().priority.load(Relaxed) > 0);
    }
}

#[cfg(test)]
mod cross_tests {
    use super::*;
    use crate::link::{self, Path};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    type Pipe = Io<DuplexStream>;
    fn pair(p: &Path, server: &Lane, scope: u64) -> (Pipe, Pipe) {
        let mut h = http::HeaderMap::new();
        h.insert(link::HEADER, link::VERSION.parse().unwrap());
        assert!(link::offer_repair(&mut h));
        let lane = server.server_repair(&h, scope);
        lane.authorize([0x51; 16]);
        let (a, b) = duplex(1024 * 1024);
        (Io::new(a, p.lane().client_repair(true)), Io::new(b, lane))
    }
    async fn copy(a: &mut Pipe, b: &mut Pipe, n: usize) {
        let data = vec![17; n];
        a.write_all(&data).await.unwrap();
        let mut got = vec![0; n];
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(data, got);
    }
    // Register a waiting reader without manufacturing application data.
    async fn poll_once(p: &mut Pipe) {
        std::future::poll_fn(|cx| {
            let mut scratch = [0; 32];
            let mut out = ReadBuf::new(&mut scratch);
            let got = Pin::new(&mut *p).poll_read(cx, &mut out);
            assert!(got.is_pending(), "unexpected application bytes {got:?}");
            Poll::Ready(())
        })
        .await;
    }
    async fn trial(edge: bool, reverse: bool, parity_first: bool, converged: bool, quiet: bool) {
        let p = Path::client("loop", link::listener_id(), edge, false);
        let scope = link::listener_id();
        let edge_socket = Lane::server(true);
        let mut pairs: Vec<_> = (0..3)
            .map(|_| {
                pair(
                    &p,
                    &if converged {
                        edge_socket.edge_session()
                    } else {
                        Lane::server(edge)
                    },
                    scope,
                )
            })
            .collect();
        for (tx, rx) in &mut pairs {
            copy(tx, rx, 1024).await;
            copy(rx, tx, 1024).await;
            if reverse {
                std::mem::swap(tx, rx);
            }
        }
        let [(a, ra), (b, rb), (c, rc)] = &mut pairs[..] else {
            unreachable!()
        };
        // All lanes have a pending read. C may have no application writes.
        poll_once(c).await;
        poll_once(rc).await;
        copy(b, rb, 65536).await;
        // Genuine byte credit. No injected parity, no forced budget.
        if quiet {
            for _ in 0..8 {
                copy(a, ra, 65536).await;
            }
            assert_eq!(c.lane.counters().repair_tx.load(Relaxed), 0);
            // Allow the previous healthy sample to expire.
            tokio::time::sleep(Duration::from_millis(65)).await;
        }
        {
            let mut signal = a.lane.0.signal[a.lane.0.send].lock().unwrap();
            signal.at = Some(Instant::now());
            signal.pressure = 3;
            signal.queue = 22_000;
        }
        if !quiet {
            for _ in 0..8 {
                copy(a, ra, 65536).await;
            }
        }
        poll_once(ra).await;
        // Hold A's original data outside the receiver. Release after repair.
        let (dummy, mut held) = duplex(65536);
        let mut saved = std::mem::replace(&mut a.io, dummy);
        let content = vec![0x9d; 4096];
        a.write_all(&content).await.unwrap();
        b.write_all(&vec![0x8c; 4401]).await.unwrap();
        poll_once(c).await;
        if parity_first {
            poll_once(rc).await;
        }
        let mut other = vec![0; 4401];
        rb.read_exact(&mut other).await.unwrap();
        assert!(other.iter().all(|&b| b == 0x8c));
        if !parity_first {
            poll_once(rc).await;
        }
        if converged {
            poll_once(ra).await;
            assert_eq!(c.lane.counters().repair_tx.load(Relaxed), 0);
            return;
        }
        assert_eq!(c.lane.counters().repair_tx.load(Relaxed), 4401 + 54);
        let mut recovered = vec![0; content.len()];
        tokio::time::timeout(Duration::from_secs(1), ra.read_exact(&mut recovered))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(content, recovered);
        assert_eq!(ra.lane.counters().recovered.load(Relaxed), 4096);
        poll_once(ra).await;
        tokio::time::sleep(Duration::from_millis(13)).await;
        let mut original = vec![0; content.len() + DATA];
        held.read_exact(&mut original).await.unwrap();
        // Deliver the late original and the next data through the real parser.
        for chunk in original.chunks(211) {
            saved.write_all(chunk).await.unwrap();
        }
        a.io = saved;
        a.write_all(b"tail").await.unwrap();
        a.shutdown().await.unwrap();
        let mut tail = vec![];
        ra.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"tail");
        assert_eq!(ra.lane.counters().useful.load(Relaxed), 1);
        ra.write_all(b"fin").await.unwrap();
        ra.shutdown().await.unwrap();
        let mut reply = vec![];
        a.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"fin");
    }
    #[tokio::test]
    async fn direct_and_cdn_both_directions_late_original_and_fin() {
        for edge in [false, true] {
            for reverse in [false, true] {
                for first in [false, true] {
                    tokio::time::timeout(
                        Duration::from_secs(3),
                        trial(edge, reverse, first, false, false),
                    )
                    .await
                    .unwrap();
                }
            }
        }
    }
    #[tokio::test]
    async fn first_gap_after_healthy_traffic() {
        for edge in [false, true] {
            for reverse in [false, true] {
                tokio::time::timeout(
                    Duration::from_secs(3),
                    trial(edge, reverse, false, false, true),
                )
                .await
                .unwrap();
            }
        }
    }
    #[tokio::test]
    async fn edge_fanin_never_counts_as_three_carriers() {
        trial(true, true, false, true, false).await
    }
    #[tokio::test]
    async fn malformed_control_and_unnegotiated_extension_fail_closed() {
        for enabled in [false, true] {
            let (mut tx, rx) = duplex(256);
            let mut r = Io::new(
                rx,
                Path::client("malformed", 0, false, false)
                    .lane()
                    .client_repair(enabled),
            );
            tx.write_all(&[255; 10]).await.unwrap();
            assert_eq!(
                r.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
