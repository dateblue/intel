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
// Keep the full advertised H2 window. Only competing cold downloads ask the
// origin to meter the first burst until forward delivery can be measured.
// No dependency on a reliable reverse channel. Missing reports fail open.
#[derive(Default)]
struct StartGuard {
    start: Option<u64>,
    next: u64,
    sample: Option<Point>,
    rate: u64,
    min_rtt: u64,
    clear: u8,
    probe_at: Option<u64>,
    waiting: Option<u64>,
    done: bool,
}

impl StartGuard {
    const HEAD: u64 = 128 * 1024;
    const STEP: u64 = CHUNK as u64;
    const FAST: u64 = 4 * 1024 * 1024;
    fn report(&mut self, p: Point, blocked: bool) {
        if self.done { return; }
        let Some(prev) = self.sample.replace(p) else {
            self.min_rtt = p.ack.saturating_sub(p.tx);
            return;
        };
        let rx = p.rx.saturating_sub(prev.rx);
        let tx = p.tx.saturating_sub(prev.tx);
        let bytes = p.bytes.saturating_sub(prev.bytes);
        if blocked || rx == 0 || rx > 600_000 || bytes < Self::STEP || tx > rx + 30_000 {
            return;
        }
        // Compare deltas on the receiving clock. A late report or an idle
        // sender cannot by itself turn a fast downlink into a slow one.
        let rate = bytes.saturating_mul(1_000_000) / rx;
        // Require a second, larger sample. A single coalesced read can
        // look fast on a narrow path. Let it buy just one bounded flight.
        let quick = rate >= 5 * 1024 * 1024 && bytes >= 2 * Self::STEP;
        if quick {
            if bytes >= Self::HEAD && self.probing(p.ack) {
                self.done = true;
            } else {
                self.probe_at = Some(p.ack);
            }
            return;
        }
        if bytes >= Self::HEAD {
            self.probe_at = None;
        }
        if bytes >= 2 * Self::STEP && rx <= tx + 10_000 {
            self.clear = self.clear.saturating_add(1).min(2);
        } else {
            self.clear = 0;
        }
        let rate = rate.min(Self::FAST);
        self.rate = if self.rate == 0 { rate } else { (self.rate * 3 + rate) / 4 };
        self.min_rtt = self.min_rtt.min(p.ack.saturating_sub(p.tx));
    }

    fn probing(&self, now: u64) -> bool {
        self.probe_at.is_some_and(|t| now.saturating_sub(t) < 550_000)
    }

    fn pause(&mut self, now: u64, sent: u64, edge: bool) -> Option<Duration> {
        if self.done || sent < Self::HEAD || sent < self.next { return None; }
        let age = now.saturating_sub(*self.start.get_or_insert(now));
        let timeout = if edge { 900_000 } else { 600_000 };
        let stale = self.sample.map_or(age, |p| now.saturating_sub(p.ack));
        if stale >= timeout || age >= 4_000_000 {
            self.done = true;
            return None;
        }
        let outstanding = sent.saturating_sub(self.sample.map_or(0, |p| p.bytes));
        // Soft limit on bytes ahead of the reader. On a paced high-BDP
        // path permit small probes until a genuinely fast sample arrives.
        // While queued, re-check the peer's byte count on each timer tick.
        // A freshly opened socket often measures the first queue as part
        // of its RTT. Do not feed that queue back into every writer's budget.
        let thin = (1..3 * 1024 * 1024).contains(&self.rate) && !self.probing(now);
        let limit = if self.probing(now) {
            3 * Self::HEAD
        } else if thin {
            let floor = if edge { 3 } else { 2 } * Self::STEP;
            let flight = self.rate * self.min_rtt.min(55_000) / 1_000_000;
            floor.max(flight + Self::STEP / 2).min(floor + Self::STEP)
        } else {
            let flight = self.rate * self.min_rtt.min(120_000) / 1_000_000;
            let margin = if edge { 3 } else { 2 };
            let probe = u64::from(self.clear) * Self::STEP;
            (flight + margin * Self::STEP + probe).max(Self::HEAD)
        };
        if outstanding < limit {
            self.waiting = None;
            return None;
        }
        let waited = now.saturating_sub(*self.waiting.get_or_insert(now));
        // On a narrow path smaller bursts need not mean idle gaps. Pace
        // the next quantum by recent delivery until the outstanding queue
        // exceeds two budgets. Missing feedback still has a hard time cap.
        let interval = if thin && outstanding < 2 * limit {
            (Self::STEP * 1_000_000 / self.rate).clamp(16_000, 72_000)
        } else {
            72_000
        };
        if waited >= interval {
            // Always make progress, even if the peer skipped a REPORT.
            self.waiting = None;
            self.next = sent.saturating_add(Self::STEP);
            return None;
        }
        Some(Duration::from_micros((interval - waited).min(8_000)))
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
    guard: Option<Box<StartGuard>>,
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
            guard: (lane.2 && lane.0.send == 1).then(Box::default),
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
        let blocked = self.field(2) & BLOCKED != 0;
        if let Some(g) = self.guard.as_mut() {
            g.report(p, blocked);
        }
        self.tx_history.sample(
            &self.lane,
            self.lane.0.send,
            p,
            blocked,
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
        let tick = self.tick();
        if let Some(g) = &mut self.guard {
            if let Some(pause) = g.pause(tick, self.tx, self.lane.0.path.0.edge) {
                if !self.paced {
                    self.lane.counters().paced.fetch_add(1, Relaxed);
                    self.paced = true;
                }
                self.slice = 0;
                let mut delay = Box::pin(tokio::time::sleep(pause));
                if delay.as_mut().poll(cx).is_pending() {
                    self.delay = Some(delay);
                    return Poll::Pending;
                }
            }
            if g.done { self.guard = None; }
        }
        let lane = &self.lane.0.fair;
        let idle = tick.saturating_sub(self.stamp);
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
        // Two pairs of reports sample inside each flight. Time between
        // flights includes the network round trip, so do not require the
        // inter-flight sample to be fast. Short replies send no extra probe.
        let early = self.lane.2 && self.lane.0.send == 0 && self.rx_checkpoint < 3 * StartGuard::HEAD;
        if early {
            let mark = match self.rx_checkpoint {
                0 => StartGuard::STEP,
                n if n < StartGuard::HEAD => StartGuard::HEAD,
                n if n < 7 * StartGuard::STEP => 7 * StartGuard::STEP,
                _ => 3 * StartGuard::HEAD,
            };
            if self.rx < mark {
                return;
            }
        } else if n < floor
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
    fn lead_guard_never_waits_for_an_ack_or_blocks_short_data() {
        let mut g = StartGuard::default();
        let head = StartGuard::HEAD;
        assert!(g.pause(1, head - 1, false).is_none());
        assert!(g.pause(1, head, false).is_some());
        assert!(g.pause(8_001, head, false).is_some());
        assert!(g.pause(72_001, head, false).is_none());
        assert!(g.pause(72_002, head + 1, false).is_none());
        assert!(g.pause(601_000, head * 2, false).is_none());
        assert!(g.done);
        let mut edge = StartGuard::default();
        assert!(edge.pause(0, head, true).is_some());
        assert!(edge.pause(72_000, head, true).is_none());
        assert!(edge.pause(899_999, head * 2, true).is_some());
        assert!(edge.pause(900_000, head * 3, true).is_none());
    }

    #[test]
    fn guard_uses_forward_delivery_and_ages_out_weak_samples() {
        let mut g = StartGuard::default();
        let first = Point { bytes: 65_536, tx: 20_000, rx: 40_000, ack: 60_000 };
        let slow = Point { bytes: 131_072, tx: 30_000, rx: 92_000, ack: 112_000 };
        g.report(first, false);
        g.report(slow, false);
        assert!(g.pause(113_000, 170_000, false).is_none());
        let wait = g.pause(120_000, 500_000, false).unwrap();
        assert_eq!(wait, Duration::from_millis(8));
        g.report(Point { bytes: 448_000, tx: 111_000, rx: 320_000, ack: 350_000 }, false);
        assert!(g.pause(350_001, 500_000, false).is_none());
        assert!(g.pause(970_000, 700_000, false).is_none());
        let mut fast = StartGuard::default();
        fast.report(first, false);
        fast.report(Point { bytes: 222_000, rx: 50_000, ack: 280_000, ..slow }, false);
        assert!(!fast.done, "one compressed sample must not remove the guard");
        assert!(fast.pause(281_000, 450_000, false).is_none());
        assert!(fast.pause(282_000, 800_000, false).is_some());
        fast.report(Point { bytes: 420_000, tx: 43_000, rx: 65_000, ack: 320_000 }, false);
        assert!(fast.done, "late reverse delivery did not slow the forward path");
        let mut cold = StartGuard::default();
        cold.report(Point { bytes: StartGuard::STEP, ..first }, false);
        cold.report(Point { bytes: StartGuard::HEAD, rx: 49_000, ack: 121_000, ..slow }, false);
        assert!(cold.probing(122_000));
        assert!(!cold.probing(700_000));
        cold.report(Point { bytes: 7 * StartGuard::STEP, tx: 125_000, rx: 142_000, ack: 199_000 }, false);
        assert!(cold.probing(200_000), "RTT between trains is not delivery speed");
        cold.report(Point { bytes: 3 * StartGuard::HEAD, tx: 135_000, rx: 290_000, ack: 350_000 }, false);
        assert!(!cold.done && !cold.probing(350_001));
        assert!(cold.pause(350_010, 760_000, true).is_some());
        let mut local = StartGuard::default();
        local.report(first, false);
        local.report(slow, true);
        assert_eq!(local.rate, 0);
    }

    #[test]
    fn narrow_link_does_not_budget_for_an_inflated_first_rtt() {
        for edge in [false, true] {
            let mut g = StartGuard {
                rate: 1_024_000,
                min_rtt: 390_000,
                sample: Some(Point { bytes: 200_000, ack: 400_000, ..Point::default() }),
                ..StartGuard::default()
            };
            let sent = 200_000 + 110_000;
            assert!(g.pause(400_000, sent, edge).is_some());
            assert!(g.pause(424_000, sent, edge).is_some());
            assert!(g.pause(432_000, sent, edge).is_none());
            assert!(g.pause(433_000, 700_000, edge).is_some());
            assert!(g.pause(465_000, 700_000, edge).is_some());
            assert!(g.pause(505_000, 700_000, edge).is_none());
        }
    }

    #[test]
    fn guard_is_per_post_and_requires_delivery_mode() {
        let mut headers = http::HeaderMap::new();
        let origin = Lane::server(false);
        crate::link::request_queue_guard(&mut headers);
        assert!(!origin.server_repair(&headers, 1).2);
        headers.insert(crate::link::HEADER, crate::link::VERSION.parse().unwrap());
        assert!(origin.server_repair(&headers, 1).2);
        assert!(!origin.2);
        headers.append(crate::link::GUARD, "1".parse().unwrap());
        assert!(!origin.server_repair(&headers, 1).2);
    }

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
