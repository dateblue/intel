//! A single VLESS byte stream over independently encrypted CDN sessions.
//! No HTTP-visible join secret, no duplicate destination opens, and no second
//! path on short TCP flows. Both senders run the same scheduler independently.
pub(crate) mod edges;
pub(crate) mod metrics;
mod schedule;
mod wire;

use crate::{STALL, Tunnel};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use schedule::Scheduler;
use std::{collections::VecDeque, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, timeout},
};
use wire::{Frame, Reorder, write_frame};

const N: usize = 2;
const BLOCK: usize = 64 * 1024;
const WINDOW: u64 = 16 * 1024 * 1024;
const SLOTS: usize = 512;
const BULK: u64 = 256 * 1024;
type Token = [u8; 32];
pub type OpenLane = Pin<Box<dyn Future<Output = Result<Tunnel>> + Send + 'static>>;
trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}
type Pipe = Box<dyn Stream>;
type Add = (usize, Pipe);
type Links = mpsc::Receiver<Add>;

#[cfg(target_os = "linux")]
mod registry {
    use super::*;
    use std::{collections::HashMap, sync::Mutex};
    #[derive(Default)]
    pub(crate) struct Registry(Mutex<HashMap<Token, Entry>>);
    struct Entry {
        tx: mpsc::Sender<Add>,
        joined: bool,
        paired: bool,
    }
    struct Hold<'a>(&'a Registry, Token);
    impl Drop for Hold<'_> {
        fn drop(&mut self) {
            self.0.0.lock().unwrap().remove(&self.1);
        }
    }
    impl Registry {
        pub(crate) async fn serve<F, Fut>(
            &self,
            mut io: DuplexStream,
            reports: bool,
            paired: bool,
            relay: F,
        ) -> Result<()>
        where
            F: FnOnce(DuplexStream) -> Fut + Send,
            Fut: Future<Output = Result<()>> + Send,
        {
            let mut head = [0u8; 33];
            timeout(Duration::from_secs(12), io.read_exact(&mut head)).await??;
            let id: Token = head[1..].try_into().unwrap();
            let lane = head[0] as usize;
            ensure!(lane < N, "invalid CDN lane");
            if lane != 0 {
                let mut book = self.0.lock().unwrap();
                let entry = book.get_mut(&id).context("expired CDN join")?;
                ensure!(entry.paired == paired, "inconsistent CDN pair capabilities");
                ensure!(!entry.joined, "repeated CDN join");
                entry
                    .tx
                    .try_send((lane, Box::new(io)))
                    .map_err(|_| anyhow::anyhow!("closed CDN join"))?;
                entry.joined = true;
                // ENC pump remains alive until the primary releases this pipe.
                return Ok(());
            }
            let (tx, rx) = mpsc::channel(N - 1);
            {
                let mut entries = self.0.lock().unwrap();
                ensure!(
                    entries.len() < 128 && !entries.contains_key(&id),
                    "CDN primary unavailable"
                );
                entries.insert(
                    id,
                    Entry {
                        tx,
                        joined: false,
                        paired,
                    },
                );
            }
            let _hold = Hold(self, id);
            let (app, link) = tokio::io::duplex(crate::BUFFER);
            tokio::try_join!(
                drive(Box::new(io), link, rx, None, None, reports, paired),
                relay(app)
            )?;
            Ok(())
        }
    }
}
#[cfg(target_os = "linux")]
pub(crate) use registry::Registry;

struct Dial {
    paths: [std::sync::Arc<edges::EdgeHistory>; N],
    samples: [edges::Samples; N],
    last_up: [u64; N],
    id: Token,
    open: Option<OpenLane>,
    add: mpsc::Sender<Add>,
}
impl Dial {
    fn grow(&mut self, paired: bool, jobs: &mut JoinSet<()>, events: &mpsc::Sender<Event>) {
        let Some(open) = self.open.take() else { return };
        let i = 1;
        let tx = self.add.clone();
        let token = self.id;
        let failure = events.clone();
        let edge = self.paths[i].clone();
        jobs.spawn(async move {
            let start = async {
                let mut io = open.await?;
                ensure!(io.paired() == paired, "CDN pair negotiation mismatch");
                hello(&mut io, i, &token).await?;
                ensure!(
                    matches!(Frame::read(&mut io, paired).await?, Frame::Ready),
                    "CDN join not accepted"
                );
                Ok::<_, anyhow::Error>(io)
            };
            match timeout(Duration::from_secs(5), start).await {
                Ok(Ok(io)) => {
                    let _ = tx.send((i, Box::new(io))).await;
                }
                _ => {
                    edge.failed();
                    metrics::failed_open();
                    let _ = failure.send(Event::Lost(i)).await;
                }
            }
        });
    }
}
async fn hello(io: &mut Tunnel, i: usize, id: &Token) -> Result<()> {
    let mut msg = [0u8; 33];
    msg[0] = i as u8;
    msg[1..].copy_from_slice(id);
    io.write_all(&msg).await?;
    Ok(())
}
pub(super) async fn client(
    mut primary: Tunnel,
    io: DuplexStream,
    id: Token,
    extra: OpenLane,
    paths: [std::sync::Arc<edges::EdgeHistory>; N],
    done: oneshot::Sender<()>,
    reports: bool,
    paired: bool,
) -> Result<()> {
    hello(&mut primary, 0, &id).await?;
    let (add, links) = mpsc::channel(N - 1);
    let dial = Dial {
        paths,
        samples: Default::default(),
        last_up: [0; N],
        id,
        open: Some(extra),
        add,
    };
    if paired {
        metrics::paired();
    }
    if reports {
        metrics::enabled();
    }
    drive(
        Box::new(primary),
        io,
        links,
        Some(dial),
        Some(done),
        reports,
        paired,
    )
    .await
}

enum Event {
    Frame(usize, Frame),
    Lost(usize),
}
enum Write {
    Encoded(Bytes),
    Close(oneshot::Sender<()>),
}
type Output = mpsc::Sender<Write>;
fn attach(
    i: usize,
    pipe: Pipe,
    events: &mpsc::Sender<Event>,
    jobs: &mut JoinSet<()>,
    paired: bool,
) -> Output {
    let (mut r, mut w) = tokio::io::split(pipe);
    let (tx, mut rx) = mpsc::channel(40);
    let events_in = events.clone();
    jobs.spawn(async move {
        while let Ok(f) = Frame::read(&mut r, paired).await {
            if events_in.send(Event::Frame(i, f)).await.is_err() {
                return;
            }
        }
        let _ = events_in.send(Event::Lost(i)).await;
    });
    let events_out = events.clone();
    jobs.spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                Write::Encoded(f) => {
                    if !matches!(timeout(STALL, w.write_all(&f)).await, Ok(Ok(()))) {
                        break;
                    }
                }
                Write::Close(done) => {
                    if matches!(timeout(STALL, w.shutdown()).await, Ok(Ok(()))) {
                        let _ = done.send(());
                    }
                    return;
                }
            }
        }
        let _ = events_out.send(Event::Lost(i)).await;
    });
    tx
}
// Each copy is a cumulative statement, never a second application write.
// A blocked or dying sender must not hold up the other one. SBX4/5 peers
// require all control messages on the original channel.
fn control(outputs: &[Option<Output>; N], paired: bool, frame: Frame, reserve: usize) -> bool {
    let packet = frame.packet(paired);
    let mut sent = false;
    for out in outputs.iter().take(if paired { N } else { 1 }).flatten() {
        if out.capacity() > reserve && out.try_send(Write::Encoded(packet.clone())).is_ok() {
            sent = true;
        }
    }
    sent
}
async fn drain(out: Output) -> Result<()> {
    let (tx, rx) = oneshot::channel();
    out.send(Write::Close(tx))
        .await
        .map_err(|_| anyhow::anyhow!("CDN shutdown failed"))?;
    rx.await?;
    Ok(())
}
async fn finish_writers(outputs: [Option<Output>; N], paired: bool) -> Result<()> {
    let [first, second] = outputs;
    match (first, second.filter(|_| paired)) {
        (Some(a), Some(b)) => {
            // Flush both healthy pipes. After the first success a missing
            // HTTP FIN response on a blackholed peer cannot delay EOF.
            let a = drain(a);
            let b = drain(b);
            tokio::pin!(a, b);
            let (result, other) = tokio::select! {
                r=&mut a=>(r,b),
                r=&mut b=>(r,a),
            };
            if result.is_err() {
                return other.await;
            }
            let _ = timeout(Duration::from_millis(160), other).await;
            Ok(())
        }
        (Some(out), None) | (None, Some(out)) => drain(out).await,
        _ => bail!("no live CDN control stream"),
    }
}
struct Sent {
    off: u64,
    wire: Bytes,
    len: usize,
    lane_end: u64,
    lane: usize,
    replayed: bool,
    at: Instant,
}
impl Sent {
    fn end(&self) -> u64 {
        self.off + self.len as u64
    }
}

// Acknowledgments of out-of-order data update only the estimator. Only a
// contiguous delivery ACK can release buffered frames or complete a FIN.
async fn drive(
    primary: Pipe,
    app: DuplexStream,
    mut links: Links,
    mut dial: Option<Dial>,
    mut finish: Option<oneshot::Sender<()>>,
    reports: bool,
    paired: bool,
) -> Result<()> {
    let client = dial.is_some();
    let (mut input, mut output) = tokio::io::split(app);
    let (events, mut incoming) = mpsc::channel(64);
    let mut jobs = JoinSet::new();
    let mut outputs: [Option<Output>; N] = std::array::from_fn(|_| None);
    outputs[0] = Some(attach(0, primary, &events, &mut jobs, paired));
    let clock = Instant::now();
    let mut scheduler = Scheduler::new(clock);
    scheduler.join(0, Instant::now(), 0);
    let mut inflight: VecDeque<Sent> = VecDeque::new();
    let mut reorder = Reorder::default();
    let (mut sent, mut committed) = (0u64, 0u64);
    let (mut ended, mut confirmed, mut received_end) = (false, false, false);
    let mut dirty = false;
    let mut desired = 1;
    let mut timer = tokio::time::interval(Duration::from_millis(24));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut progress = Instant::now();
    let mut send_buf = vec![0; BLOCK];
    let mut joining = true;
    let mut last_report = None;
    let mut last_warning = [None; N];
    let mut closing = None;
    loop {
        if confirmed && received_end {
            break;
        }
        let now = Instant::now();
        if let Some(task) = dial.as_mut() {
            // A slow first edge may never produce two complete bandwidth
            // windows. Do not hold the second dial hostage to that estimate.
            desired = desired.max(scheduler.request);
            if paired
                && (sent.max(reorder.next) >= BULK
                    || (reorder.next >= BLOCK as u64
                        && clock.elapsed() >= Duration::from_millis(450))
                    || (!inflight.is_empty() && progress.elapsed() >= Duration::from_millis(650)))
            {
                desired = N;
            }
            if joining && desired == N {
                task.grow(paired, &mut jobs, &events);
            }
        }
        let can_send = !ended
            && inflight.len() < SLOTS
            && sent - committed <= scheduler.window() - BLOCK as u64;
        let available =
            std::array::from_fn(|i| outputs[i].as_ref().is_some_and(|t| t.capacity() > 4));
        let choice = scheduler.choose(available, now, BLOCK);
        let head = reorder.head().unwrap_or(&[]);
        // Idle tunnels need no periodic wake-up. Retain a tick for timeouts,
        // receipt coalescing, repairs and space returning to a full writer.
        let needs_tick = dirty
            || !inflight.is_empty()
            || ended && !confirmed
            || closing.is_some() && !received_end
            || !ended && choice.is_none();
        tokio::select! {
            Some((i, mut pipe)) = links.recv(), if joining => {
                ensure!(i > 0 && i < N && outputs[i].is_none(), "duplicate CDN lane");
                if !client && write_frame(&mut pipe, Frame::Ready).await.is_err() {
                    continue;
                }
                if client {
                    metrics::joined();
                }
                outputs[i] = Some(attach(i, pipe, &events, &mut jobs, paired));
                if paired {
                    dirty=true;
                    if ended && !confirmed { control(&outputs,true,Frame::End(sent),0); }
                    if received_end { control(&outputs,true,Frame::Accepted(reorder.next),0); }
                }
                scheduler.join(i, Instant::now(), committed);
                if std::env::var_os("SB_TEST_TRACE").is_some() {
                    eprintln!("SB-CDN joined lane {}", i + 1);
                }
            }
            read = input.read(&mut send_buf), if can_send && choice.is_some() => {
                let n = read?;
                if inflight.is_empty() {
                    progress = Instant::now();
                }
                if n == 0 {
                    ended = true;
                    ensure!(control(&outputs,paired,Frame::End(sent),0),"CDN FIN unavailable");
                } else {
                    let at = Instant::now();
                    let i = scheduler.data_lane(available, at, n, sent - committed, choice.unwrap());
                    let wire = Frame::data(sent, &send_buf[..n]);
                    // An auxiliary writer can close between admission and dispatch.
                    // Keep the range for the repair loop instead of killing the stream.
                    if outputs[i]
                        .as_ref()
                        .unwrap()
                        .try_send(Write::Encoded(wire.clone()))
                        .is_err()
                    {
                        // The writer notifies us on exit. Retain the frame
                        // until then so the healthy lane can cover it.
                        ensure!(paired || i != 0, "legacy CDN writer closed");
                    }
                    scheduler.paths[i].push(n, at);
                    inflight.push_back(Sent {
                        off: sent,
                        wire,
                        len: n,
                        lane: i,
                        replayed:false,
                        at,
                        lane_end: scheduler.paths[i].sent,
                    });
                    if client {
                        metrics::up(i, n);
                        if let Some(d)=&dial { edges::assigned(&d.paths[i],n); }
                    }
                    sent = sent.checked_add(n as u64).context("CDN tx limit")?;
                }
            }
            result = output.write(head), if !head.is_empty() => {
                reorder.wrote(result?)?;
                dirty = true;
            }
            Some(event) = incoming.recv() => {
                match event {
                    Event::Lost(i) => {
                        if !scheduler.live(i) {continue;}
                        if let Some(d) = &dial {
                            if !(ended && received_end) {
                                metrics::disconnected();
                                d.paths[i].failed();
                            }
                        }
                        scheduler.lost(i, Instant::now(), committed);
                        outputs[i] = None;
                        ensure!(scheduler.width>0 && (paired || i!=0),"CDN stream lost its last control path");
                        if paired {
                            if client && i==0 {metrics::takeover();}
                            dirty=true;
                            if ended && !confirmed { ensure!(control(&outputs,true,Frame::End(sent),0),"lost CDN FIN"); }
                            if received_end { ensure!(control(&outputs,true,Frame::Accepted(reorder.next),0),"lost CDN FIN ACK"); }
                        }
                    }
                    Event::Frame(i, Frame::Data(off, d)) => {
                        let n = d.len();
                        let fresh = reorder.push(i, off, d)?;
                        if fresh && client {
                            metrics::down(i, n);
                            if let Some(d) = dial.as_mut() {
                                d.samples[i].add(&d.paths[i],0,n as u64,Instant::now());
                            }
                        }
                        dirty = true;
                    }
                    Event::Frame(i, Frame::Receipt(done, totals, want, tick)) if i==0 || paired => {
                        // SBX6 mirrors receipts. Reject impossible offsets and
                        // discard the delayed copy before differencing counters.
                        ensure!(done<=sent, "invalid CDN delivery offset");
                        if paired && (confirmed || last_report.is_some_and(|old|tick<=old)) {continue;}
                        last_report=Some(tick);
                        ensure!(
                            done >= committed && done <= sent,
                            "invalid CDN delivery offset"
                        );
                        if done > committed {
                            ensure!(
                                inflight.iter().any(|f| f.end() == done),
                                "partial block receipt"
                            );
                            while inflight.front().is_some_and(|f| f.end() <= done) {
                                inflight.pop_front();
                            }
                            committed = done;
                            progress = Instant::now();
                        }
                        let old = scheduler.request;
                        scheduler.report(
                            totals,
                            done,
                            Instant::now(),
                            Duration::from_micros(tick),
                        )?;
                        if let Some(d)=dial.as_mut() {
                            let now=Instant::now();
                            for i in 0..d.paths.len() {
                                d.samples[i].add(&d.paths[i],1,totals[i]-d.last_up[i],now);
                            }
                            d.last_up=totals;
                        }
                        if scheduler.request != old {
                            dirty = true;
                        }
                        desired = desired.max(want);
                    }
                    Event::Frame(i, Frame::End(n)) if i==0 || paired => {
                        if paired && reorder.end==Some(n) {
                            if received_end {control(&outputs,true,Frame::Accepted(n),0);}
                            continue;
                        }
                        reorder.finish(n)?;
                        closing = Some(Instant::now());
                    }
                    Event::Frame(i, Frame::Accepted(n)) if i==0 || paired => {
                        if paired && confirmed && n==sent {continue;}
                        ensure!(
                            ended && !confirmed && n == sent,
                            "invalid CDN FIN acknowledgement"
                        );
                        confirmed = true;
                        committed = sent;
                        inflight.clear();
                        if !received_end && let Some(done) = finish.take() {
                            let _ = done.send(());
                        }
                    }
                    Event::Frame(i, Frame::Status(c)) if reports && client && (i==0 || paired) => c.record(true),
                    Event::Frame(_, Frame::Lagging(slot)) if paired && client => {
                        if let Some(d)=&dial {d.paths[slot].congested();}
                    }
                    Event::Frame(..) => bail!("unexpected CDN control frame"),
                }
            }
            _ = timer.tick(), if needs_tick => {
                let now = Instant::now();
                if (!inflight.is_empty() || ended && !confirmed) && now - progress > STALL {
                    bail!("CDN delivery stalled");
                }
                if closing.is_some_and(|at| now - at > STALL) && !received_end {
                    bail!("incomplete CDN FIN");
                }
                if dirty {
                    let tick=clock.elapsed().as_micros() as u64;
                    dirty=!control(&outputs,paired,Frame::Receipt(reorder.next,reorder.counts,scheduler.request,tick),2);
                }
                scheduler.wake(now, committed);
                repair(&mut inflight, &mut scheduler, &outputs, available, committed, now)?;
            }
        }
        // Status is incremental. Send it once, unlike cumulative receipts.
        if let Some(i) = scheduler.lagging.take() {
            if client {
                if let Some(d) = &dial {
                    d.paths[i].congested();
                }
            } else if paired
                && last_warning[i].is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(2))
            {
                control(&outputs, true, Frame::Lagging(i), 4);
                last_warning[i] = Some(Instant::now());
            }
        }
        if scheduler.changes != metrics::Changes::default() {
            if client {
                std::mem::take(&mut scheduler.changes).record(false);
            } else if !reports {
                scheduler.changes = metrics::Changes::default();
            } else if let Some(out) = outputs
                .iter()
                .take(if paired { N } else { 1 })
                .flatten()
                .find(|out| out.capacity() > 4)
            {
                let _ = out.try_send(Write::Encoded(
                    Frame::Status(std::mem::take(&mut scheduler.changes)).encode(),
                ));
            }
        }
        if !received_end && reorder.end == Some(reorder.next) {
            received_end = true;
            ensure!(
                control(&outputs, paired, Frame::Accepted(reorder.next), 0),
                "CDN FIN ACK unavailable"
            );
            if !confirmed {
                output.shutdown().await?;
            }
        }
        if ended && received_end {
            joining = false;
        }
    }
    timeout(STALL, finish_writers(outputs, paired)).await??;
    if let Some(done) = finish {
        let _ = done.send(());
    }
    output.shutdown().await?;
    Ok(())
}

// A slow lane can have a full flight of missing blocks. Repair a bounded
// batch on evidence of a gap instead of waiting an ACK round trip per block.
// Replays use the same offsets, never repeat the application request and
// reserve four entries on the control writer for ACK and FIN.
fn repair(
    inflight: &mut VecDeque<Sent>,
    scheduler: &mut Scheduler,
    outputs: &[Option<Output>; N],
    available: [bool; N],
    committed: u64,
    now: Instant,
) -> Result<()> {
    let Some(front) = inflight.front() else {
        return Ok(());
    };
    let from = front.lane;
    let p = &scheduler.paths[from];
    let target = if front.off != committed || front.replayed || p.acknowledged(front.lane_end) {
        None
    } else if from == 0 {
        scheduler.rescue(available, now, front.at)
    } else if !scheduler.live(from)
        || (p.stalled(now) && !scheduler.paths[0].queued(now))
        || (now - front.at > Duration::from_secs(2) && !scheduler.paths[0].queued(now))
        || (p.needs_repair(now, front.at) && scheduler.paths[0].advanced_since(front.at, now))
    {
        Some(0)
    } else {
        None
    };
    let probe = target.is_none()
        && front.off == committed
        && !front.replayed
        && !p.acknowledged(front.lane_end);
    let target = target.or_else(|| {
        if probe {
            scheduler.idle_reserve(from, available, now, front.at)
        } else {
            None
        }
    });
    // When the original is still draining, cover the head only. In
    // particular do not bulk replay on top of a shared edge bottleneck.
    let single = probe || p.draining(now, front.at);
    let mut budget = 8 * BLOCK;
    let head = front.off;
    for f in inflight {
        if budget < f.len {
            break;
        }
        let lane = f.lane;
        let dead = !scheduler.live(lane);
        if f.replayed || scheduler.paths[lane].acknowledged(f.lane_end) {
            continue;
        }
        let dst = if dead {
            1 - lane
        } else if lane == from
            && (!single || f.off == head)
            && let Some(i) = target
        {
            i
        } else {
            continue;
        };
        let Some(out) = outputs[dst].as_ref().filter(|out| out.capacity() > 4) else {
            continue;
        };
        if out.try_send(Write::Encoded(f.wire.clone())).is_err() {
            // Loss is reported independently by the writer.
            break;
        }
        if !dead && !probe {
            scheduler.avoid(lane, dst, now);
        }
        scheduler.paths[dst].push(f.len, now);
        scheduler.changes.rescue += f.len as u64;
        budget -= f.len;
        f.replayed = true;
    }
    Ok(())
}

#[cfg(test)]
mod repair_tests {
    use super::*;

    #[test]
    fn a_stuck_auxiliary_can_be_repaired_in_bounded_batches() -> Result<()> {
        let start = Instant::now();
        let now = start + Duration::from_millis(600);
        let mut scheduler = Scheduler::new(start);
        let (tx, mut rx) = mpsc::channel(40);
        let outputs = [Some(tx), None];
        scheduler.join(0, start, 0);
        scheduler.join(1, start, 0);
        let mut frames = VecDeque::new();
        for i in 0..10 {
            scheduler.paths[1].push(BLOCK, start);
            frames.push_back(Sent {
                off: i * BLOCK as u64,
                wire: Bytes::from_static(b"x"),
                len: BLOCK,
                lane_end: scheduler.paths[1].sent,
                lane: 1,
                replayed: false,
                at: start,
            });
        }
        repair(&mut frames, &mut scheduler, &outputs, [true, false], 0, now)?;
        assert_eq!(rx.len(), 8);
        assert_eq!(scheduler.changes.rescue, 8 * BLOCK as u64);
        repair(&mut frames, &mut scheduler, &outputs, [true, false], 0, now)?;
        assert_eq!(rx.len(), 8);
        for _ in 0..8 {
            frames.pop_front();
            rx.try_recv().unwrap();
        }
        repair(
            &mut frames,
            &mut scheduler,
            &outputs,
            [true, false],
            8 * BLOCK as u64,
            now,
        )?;
        assert_eq!(rx.len(), 2);
        Ok(())
    }
}
