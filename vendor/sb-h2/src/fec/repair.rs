//! Optional duplex repair stream, bound to the authenticated three-lane ticket.
//! No data-lane parser changes: a late XOR must never queue behind a newer
//! stripe in the ordered lane reader. Dropping this stream leaves ordinary FEC.
use super::{HEADER, Piece, STALL, STRIPE, encode_lane, expired, invalid};
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, SemaphorePermit, mpsc},
    time::{Duration, Instant, timeout},
};

const WINDOW: usize = 128;
const MAX_BURST: usize = 256 * 1024;
pub(super) const TTL: Duration = Duration::from_millis(1500);
const BACKOFF: Duration = Duration::from_millis(900);
const BOOST: Duration = Duration::from_millis(500);
pub(super) const GRACE: Duration = Duration::from_millis(18);
const ASK: u8 = 1;
const COOL: u8 = 2;
const SAVED: u8 = 3;
const XOR: u8 = 4;
const STEADY: u8 = 5;
const PROFILE: u8 = 6;
const DELIVERED: u8 = 7;
// Fixed extension negotiated only on the primary elastic POST. Older peers
// receive the exact 12-byte v1 report. A valid report never requests data.
const ARRIVAL: u8 = 8;
const TIMED: usize = HEADER + 8;
fn bytes_of(h: &[u8; TIMED]) -> &[u8] {
    if h[1] == ARRIVAL { h } else { &h[..HEADER] }
}
const PROBE_LIMIT: usize = 2;
const AHEAD: usize = 192 * 1024;
const FAILED_PROBE: Duration = Duration::from_millis(350);
// Includes payload and header allocations in a reply while it is being sent.
static BUDGET: Semaphore = Semaphore::const_new(32 * 1024 * 1024);
struct Saved {
    seq: u64,
    at: Instant,
    bytes: Vec<u8>,
    _permit: SemaphorePermit<'static>,
    _group: Option<tokio::sync::OwnedSemaphorePermit>,
}
#[derive(Default)]
struct History {
    memory: Option<Arc<Semaphore>>,
    last_saved: Option<u64>,
    proven: Option<Instant>,
    quiet: Option<Instant>,
    frames: VecDeque<Saved>,
    highest: Option<u64>,
    boost: Option<Instant>,
    // Sample only sparse probes after recovery. Credit from confirmed
    // early deliveries expires even if the peer becomes silent.
    credit: u8,
    scored_at: Option<Instant>,
    cool: Option<Instant>,
    last_ask: Option<(u64, Instant)>,
    sent_until: Option<u64>,
    budget: Option<(Instant, usize)>,
}
fn live(at: Option<Instant>, now: Instant) -> bool {
    at.is_some_and(|t| t > now)
}
impl History {
    fn prune(&mut self, now: Instant) {
        while self
            .frames
            .front()
            .is_some_and(|p| now.saturating_duration_since(p.at) > TTL)
        {
            self.frames.pop_front();
        }
    }
    fn record(&mut self, seq: u64, data: &[u8], now: Instant) {
        self.highest = Some(seq);
        self.prune(now);
        if self.frames.len() >= WINDOW {
            self.frames.pop_front();
        }
        let n = HEADER + data.len().div_ceil(2);
        if let Ok(permit) = BUDGET.try_acquire_many(n as u32) {
            let Some(group) = reserve(self.memory.as_ref(), n) else {
                return;
            };
            let mut bytes = encode_lane(seq, data, 2);
            bytes[..2].copy_from_slice(&[b'G', XOR]);
            self.frames.push_back(Saved {
                seq,
                at: now,
                bytes,
                _permit: permit,
                _group: group,
            });
        }
    }
    fn request(&mut self, kind: u8, seq: u64, now: Instant) -> Vec<Saved> {
        if kind == COOL {
            self.quiet = None;
            self.credit = 0;
            self.scored_at = Some(now);
            self.cool = Some(now + BACKOFF);
            self.proven = None;
            self.boost = None;
            return Vec::new();
        }
        if kind == STEADY {
            self.credit = self.credit.saturating_sub(1);
            self.proven = None;
            self.quiet = Some(now + FAILED_PROBE);
            self.scored_at = Some(now);
            // Clear the temporary boost only. A simultaneous multi-lane
            // slowdown remains authoritative until its own cooldown ends.
            self.boost = None;
            return Vec::new();
        }
        if live(self.cool, now) || self.highest.is_none_or(|n| seq > n || n - seq > 512) {
            return Vec::new();
        }
        if kind == SAVED {
            if self.last_saved.is_some_and(|last| seq <= last) {
                return Vec::new();
            }
            self.last_saved = Some(seq);
            self.proven = Some(now + BOOST);
            self.quiet = None;
            if self
                .scored_at
                .is_none_or(|t| now.saturating_duration_since(t) > Duration::from_secs(4))
            {
                self.credit = 1;
            }
            self.credit = (self.credit + 2).min(4);
            self.scored_at = Some(now);
            self.boost = Some(now + BOOST);
            return Vec::new();
        }
        if self.last_ask.is_some_and(|(last, t)| {
            seq < last || now.saturating_duration_since(t) < Duration::from_millis(12)
        }) || self.sent_until.is_some_and(|last| seq <= last)
        {
            return Vec::new();
        }
        self.last_ask = Some((seq, now));
        self.prune(now);
        // Never amplify arbitrary/future requests. Only a cached exact hit
        // unlocks a bounded set of following holes. Each XOR is sent once.
        if !self.frames.iter().any(|f| f.seq == seq) {
            return Vec::new();
        }
        self.frames.retain(|p| p.seq >= seq);
        // A sender far ahead of its consumer often sees *shared* queuing,
        // not an isolated loss. Send a small probe first. A confirmed repair
        // can still request a normal burst, but a stale ask cannot flood
        // the same queue with a whole window of redundant data.
        let far = live(self.quiet, now)
            || self.frames.iter().map(|p| p.bytes.len()).sum::<usize>() > AHEAD
            || now.saturating_duration_since(self.frames[0].at) > Duration::from_millis(180);
        let limit = if far && !live(self.proven, now) {
            PROBE_LIMIT
        } else {
            self.boost = Some(now + BOOST);
            32
        };
        let budget = self.budget.get_or_insert((now, 0));
        if now.saturating_duration_since(budget.0) >= Duration::from_secs(1) {
            *budget = (now, 0);
        }
        let mut sent = 0;
        let mut frames = Vec::new();
        while let Some(f) = self.frames.front() {
            let n = f.bytes.len();
            if frames.len() >= limit || sent + n > MAX_BURST || budget.1 + n > 4 * MAX_BURST {
                break;
            }
            self.sent_until = Some(f.seq);
            sent += n;
            budget.1 += n;
            frames.push(self.frames.pop_front().unwrap());
        }
        frames
    }
}

// First activation only. A bounded suffix of the solo stream allows a
// receiver stalled *before* promotion to fill the hole over lanes 1 and 2.
// This is distinct from the systematic-pair repair buffer.
pub(super) struct Solo {
    pub(super) seq: u64,
    pub(super) data: bytes::Bytes,
    at: Instant,
    _permit: SemaphorePermit<'static>,
    _group: Option<tokio::sync::OwnedSemaphorePermit>,
}
static SOLO_BUDGET: Semaphore = Semaphore::const_new(16 * 1024 * 1024);
#[derive(Default)]
struct Suffix {
    frames: VecDeque<Solo>,
    bytes: usize,
}
// None means the local pool is full. Keep global limits even without XMUX.
fn reserve(
    pool: Option<&Arc<Semaphore>>,
    n: usize,
) -> Option<Option<tokio::sync::OwnedSemaphorePermit>> {
    match pool {
        None => Some(None),
        Some(pool) => match pool.clone().try_acquire_many_owned(n as u32) {
            Ok(p) => Some(Some(p)),
            Err(_) => {
                super::stats::cache_full();
                None
            }
        },
    }
}
struct Shared {
    flow: Option<super::budget::Flow>,
    connected: std::sync::atomic::AtomicBool,
    suffix: Mutex<Suffix>,
    history: Mutex<History>,
    local: Option<Arc<AtomicU8>>,
    // Ignore repairs outside a range that this receiver actually asked for.
    requested: AtomicU64,
    floor: AtomicU64,
}
#[derive(Clone)]
pub(super) struct Handle(Arc<Shared>);
impl Handle {
    pub(super) fn flow(&self) -> Option<&super::budget::Flow> {
        self.0.flow.as_ref()
    }
    pub(super) fn floor(&self) -> u64 {
        self.0.floor.load(Ordering::Acquire)
    }
    pub(super) fn remember(&self, seq: u64, data: bytes::Bytes) {
        let now = Instant::now();
        let mut s = self.0.suffix.lock().unwrap();
        while s.frames.len() >= 32
            || s.bytes + data.len() > MAX_BURST
            || s.frames
                .front()
                .is_some_and(|f| now.saturating_duration_since(f.at) > TTL)
        {
            let old = s.frames.pop_front().unwrap();
            s.bytes -= old.data.len();
        }
        if let Ok(permit) = SOLO_BUDGET.try_acquire_many(data.len() as u32) {
            let memory = self.flow().map(|flow| flow.memory());
            let Some(group) = reserve(memory.as_ref(), data.len()) else {
                return;
            };
            s.bytes += data.len();
            s.frames.push_back(Solo {
                seq,
                data,
                at: now,
                _permit: permit,
                _group: group,
            });
        }
    }
    pub(super) fn suffix(&self, first: u64) -> Vec<Solo> {
        let now = Instant::now();
        let s = std::mem::take(&mut *self.0.suffix.lock().unwrap());
        let mut next = first;
        s.frames
            .into_iter()
            .skip_while(|f| f.seq < first)
            .take_while(|f| {
                if f.seq != next || now.saturating_duration_since(f.at) > TTL {
                    return false;
                }
                next = next.saturating_add(1);
                true
            })
            .collect()
    }
    pub(super) fn interval(&self, now: Instant) -> u64 {
        let h = self.0.history.lock().unwrap();
        if live(h.quiet, now) && h.credit == 0 {
            return 64;
        }
        if h.scored_at
            .is_none_or(|t| now.saturating_duration_since(t) > Duration::from_secs(4))
        {
            return 16;
        }
        [32, 16, 8, 4, 2][usize::from(h.credit)]
    }
    pub(super) fn mode(&self, now: Instant) -> u8 {
        let h = self.0.history.lock().unwrap();
        if live(h.cool, now) {
            2
        } else if live(h.boost, now) {
            1
        } else {
            0
        }
    }
    // Only a verified early arrival can lift the ordinary group credit cap.
    // A slow ping, another stream's recovery and a mere ASK are not proof.
    pub(super) fn proven(&self, now: Instant) -> bool {
        let h = self.0.history.lock().unwrap();
        live(h.proven, now) && !live(h.cool, now)
    }
    pub(super) fn sent(&self, seq: u64) {
        self.0.history.lock().unwrap().highest = Some(seq);
    }
    pub(super) fn save(&self, seq: u64, data: &[u8]) {
        self.0
            .history
            .lock()
            .unwrap()
            .record(seq, data, Instant::now());
    }
    pub(super) fn backoff(&self) {
        self.0.history.lock().unwrap().cool = Some(Instant::now() + BACKOFF);
    }
    fn conservative(&self) -> bool {
        self.0
            .local
            .as_ref()
            .is_some_and(|m| m.load(Ordering::Relaxed) & 3 == 2)
    }
}
pub(super) struct Receiver {
    delivered: u64,
    last_report: Option<Instant>,
    origin: Instant,
    handle: Handle,
    send: mpsc::Sender<[u8; TIMED]>,
    incoming: mpsc::Receiver<Piece>,
    pending: Option<Piece>,
    last: Option<Instant>,
    last_cool: Option<Instant>,
    asked: Option<u64>,
    retries: u8,
    confirmed: Option<Instant>,
    settling: Option<u8>,
    originals: [Option<u64>; 2],
}
pub(super) struct Pump {
    handle: Handle,
    outgoing: mpsc::Receiver<[u8; TIMED]>,
    incoming: mpsc::Sender<Piece>,
}
#[cfg(test)]
pub(super) fn channel(mode: Option<Arc<AtomicU8>>) -> (Handle, Receiver, Pump) {
    channel_for(mode, None)
}
pub(super) fn channel_for(
    mode: Option<Arc<AtomicU8>>,
    budget: Option<Arc<super::Budget>>,
) -> (Handle, Receiver, Pump) {
    let flow = budget.map(super::budget::Flow::new);
    let memory = flow.as_ref().map(|f| f.memory());
    let handle = Handle(Arc::new(Shared {
        flow,
        connected: Default::default(),
        history: Mutex::new(History {
            memory,
            ..Default::default()
        }),
        suffix: Mutex::default(),
        local: mode,
        requested: AtomicU64::new(u64::MAX),
        floor: AtomicU64::new(0),
    }));
    let (send, outgoing) = mpsc::channel(4);
    let (incoming, rx) = mpsc::channel(32);
    (
        handle.clone(),
        Receiver {
            delivered: 0,
            last_report: None,
            origin: Instant::now(),
            handle: handle.clone(),
            send,
            incoming: rx,
            pending: None,
            last: None,
            asked: None,
            retries: 0,
            last_cool: None,
            confirmed: None,
            settling: None,
            originals: [None; 2],
        },
        Pump {
            handle,
            outgoing,
            incoming,
        },
    )
}
fn command(kind: u8, seq: u64) -> [u8; TIMED] {
    let mut h = [0; TIMED];
    h[..2].copy_from_slice(&[b'G', kind]);
    h[2..10].copy_from_slice(&seq.to_be_bytes());
    h
}
impl Receiver {
    // Only in-order, de-duplicated data written to the consumer counts.
    // Reserve queue space for urgent repairs; a later cumulative report
    // subsumes every skipped sample. No timers run on idle flows.
    pub(super) fn delivery(&mut self, n: usize, arrived: Option<Instant>) {
        let Some(flow) = self.handle.flow() else {
            return;
        };
        self.delivered = self.delivered.saturating_add(n as u64);
        if !self.handle.0.connected.load(Ordering::Acquire) || self.send.capacity() < 3 {
            return;
        }
        let now = Instant::now();
        if self
            .last_report
            .is_some_and(|t| now.saturating_duration_since(t) < flow.report_interval())
        {
            return;
        }
        let mut report = command(DELIVERED, self.delivered);
        if let Some(at) = arrived.filter(|_| flow.timed()) {
            let held = now
                .saturating_duration_since(at)
                .as_millis()
                .min(u16::MAX as u128) as u16;
            let stamp = at.saturating_duration_since(self.origin).as_micros() as u64;
            report[1] = ARRIVAL;
            report[10..HEADER].copy_from_slice(&held.to_be_bytes());
            report[HEADER..].copy_from_slice(&stamp.to_be_bytes());
        }
        if self.send.try_send(report).is_ok() {
            self.last_report = Some(now);
            super::stats::reported();
        }
    }
    pub(super) fn active(&self) -> bool {
        !self.send.is_closed()
    }
    pub(super) fn original(&mut self, lane: usize, seq: u64) {
        if let Some(latest) = self.originals.get_mut(lane) {
            *latest = Some(seq);
        }
    }
    pub(super) fn progress(&mut self, seq: u64, both_originals: bool) {
        self.handle.0.floor.store(seq, Ordering::Relaxed);
        if self.asked == seq.checked_sub(1) {
            // A retry backoff belongs only to its gap, not the next sequence.
            self.last = Some(Instant::now() + GRACE);
        }
        let original_won = both_originals && self.asked == seq.checked_sub(1);
        if original_won {
            super::stats::redundant();
            // The regular byte streams beat our on-demand XOR. Hold off
            // briefly, including when the application sends another burst.
            self.last = Some(Instant::now() + FAILED_PROBE);
            // Tell the sender even if no earlier probe ever earned credit.
            // Otherwise a losing initial probe cannot cool subsequent bursts.
            let _ = self.send.try_send(command(STEADY, seq));
            self.settling = None;
        }
        if let Some(n) = &mut self.settling {
            // Parity can repeatedly beat a perfectly healthy original by
            // microseconds. Count the original even if it arrived after its
            // stripe was delivered. Require both lanes to stay within one
            // stripe of the delivery head across four decisions.
            let caught_up = both_originals
                || self
                    .originals
                    .iter()
                    .all(|last| last.is_some_and(|n| n >= seq.saturating_sub(2)));
            *n = if caught_up { *n + 1 } else { 0 };
            if *n >= 4 {
                let _ = self.send.try_send(command(STEADY, seq));
                self.settling = None;
            }
        }
        if self.handle.conservative() {
            let now = Instant::now();
            if !live(self.last_cool, now) {
                let _ = self.send.try_send(command(COOL, seq));
                self.last_cool = Some(now + BACKOFF / 2);
            }
        }
    }
    pub(super) fn verified(&mut self, seq: u64) {
        let now = Instant::now();
        if !self.handle.conservative() && !live(self.confirmed, now) {
            let _ = self.send.try_send(command(SAVED, seq));
            self.settling = Some(0);
            self.confirmed = Some(now + BOOST / 2);
        }
    }
    // Cancellation-safe. The first WAIT starts only after one original has
    // arrived. ACK-like requests are rate-limited, never on idle sockets.
    pub(super) async fn recover(&mut self, seq: u64, due: Instant) -> Piece {
        loop {
            if let Some(p) = self.pending.take() {
                if p.seq == seq {
                    return p;
                }
                if p.seq > seq {
                    self.pending = Some(p);
                    return std::future::pending().await;
                }
            }
            let when = self.last.map_or(due, |t| due.max(t));
            tokio::select! {
                item=self.incoming.recv()=>match item{
                    Some(p)=>self.pending=Some(p),
                    None=>return std::future::pending().await,
                },
                // A request can race the producer's cache insertion, a
                // full control queue, or a transient cooldown. Retry only
                // the same live gap. sent_until prevents repeated payload.
                _=tokio::time::sleep_until(when), if self.asked!=Some(seq) || self.retries < 5 =>{
                    if self.asked!=Some(seq){self.retries=0;}
                    self.asked=Some(seq);
                    if !self.handle.conservative() {
                        self.handle.0.requested.store(seq,Ordering::Release);
                        let _=self.send.try_send(command(ASK,seq));
                        self.settling=Some(0);
                    }
                    self.last=Some(Instant::now()+Duration::from_millis([40,100,240,640,18][usize::from(self.retries)]));
                    self.retries+=1;
                }
            }
        }
    }
}
impl Pump {
    pub(super) async fn run<S: AsyncRead + AsyncWrite + Unpin>(self, wire: S) -> io::Result<()> {
        self.run_inner(wire, None).await
    }
    pub(super) async fn run_inner<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        wire: S,
        profile: Option<(bool, Arc<AtomicU8>)>,
    ) -> io::Result<()> {
        let Self {
            handle,
            mut outgoing,
            incoming,
        } = self;
        handle.0.connected.store(true, Ordering::Release);
        if handle.flow().is_some() && std::env::var_os("SB_TEST_TRACE").is_some() {
            eprintln!("SB-CC delivery-v1 attached");
            if handle.flow().is_some_and(|f| f.timed()) {
                eprintln!("SB-CC arrival-v1 attached");
            }
        }
        let (mut rx, mut tx) = tokio::io::split(wire);
        let (send, mut reply) = mpsc::channel::<Vec<Saved>>(1);
        let read = async {
            let mut h = [0; HEADER];
            loop {
                if rx.read(&mut h[..1]).await? == 0 {
                    return Ok(());
                }
                timeout(STALL, rx.read_exact(&mut h[1..]))
                    .await
                    .map_err(expired)??;
                let seq = u64::from_be_bytes(h[2..10].try_into().unwrap());
                let n = u16::from_be_bytes([h[10], h[11]]) as usize;
                if h[0] != b'G' {
                    return Err(invalid("SB-FEC invalid feedback header"));
                }
                match h[1] {
                    PROFILE if n == 0 && matches!(seq, 0 | 2 | 8 | 9) => {
                        let Some((true, mode)) = &profile else {
                            return Err(invalid("unexpected SB-FEC profile"));
                        };
                        let _ = mode.try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                            Some((old & !11) | seq as u8)
                        });
                    }
                    ARRIVAL if handle.flow().is_some_and(|f| f.timed()) => {
                        let remote = timeout(STALL, rx.read_u64()).await.map_err(expired)??;
                        handle
                            .flow()
                            .unwrap()
                            .delivery(seq, Some((remote, n as u16)));
                    }
                    DELIVERED if n == 0 && handle.flow().is_some() => {
                        handle.flow().unwrap().delivered(seq);
                    }
                    ASK | COOL | SAVED | STEADY if n == 0 => {
                        if h[1] == COOL
                            && let Some(flow) = handle.flow()
                        {
                            flow.hinted_pressure();
                        }
                        if h[1] == ASK && (handle.conservative() || send.capacity() == 0) {
                            continue;
                        }
                        let frames =
                            handle
                                .0
                                .history
                                .lock()
                                .unwrap()
                                .request(h[1], seq, Instant::now());
                        if !frames.is_empty() {
                            let _ = send.try_send(frames);
                        }
                    }
                    XOR if n > 0 && n <= STRIPE => {
                        let mut data = vec![0; n.div_ceil(2)];
                        timeout(STALL, rx.read_exact(&mut data))
                            .await
                            .map_err(expired)??;
                        let first = handle.0.requested.load(Ordering::Acquire);
                        if first != u64::MAX
                            && seq >= first
                            && seq - first < WINDOW as u64 + 32
                            && seq >= handle.0.floor.load(Ordering::Relaxed)
                        {
                            let _ = incoming.try_send(Piece {
                                whole: false,
                                catchup: false,
                                seq,
                                len: n,
                                data,
                                arrived: Some(Instant::now()),
                            });
                        }
                    }
                    _ => return Err(invalid("SB-FEC invalid feedback frame")),
                }
            }
        };
        let write = async {
            // Local application EOF can precede the entire reverse transfer.
            // Keep answering remote requests after our receive half finishes.
            let mut requests_open = true;
            let mut tick = tokio::time::interval(Duration::from_millis(125));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut previous = None;
            let mut queue = VecDeque::new();
            loop {
                tokio::select! {
                    biased;
                    _=tick.tick(), if matches!(profile,Some((false,_)))=>{
                        let bits=profile.as_ref().unwrap().1.load(Ordering::Acquire) & 11;
                        if previous==Some(bits){continue;}
                        previous=Some(bits);
                        timeout(STALL,tx.write_all(bytes_of(&command(PROFILE,bits.into())))).await.map_err(expired)??;
                    }
                    msg=outgoing.recv(), if requests_open=>match msg{
                        Some(h)=>{
                            let msg=bytes_of(&h);
                            timeout(STALL,tx.write_all(msg)).await.map_err(expired)??;
                            if matches!(h[1],DELIVERED | ARRIVAL) {
                                super::stats::report_bytes(msg.len());
                                if let Some(flow)=handle.flow(){flow.overhead(msg.len());}
                            }
                        }
                        None=>{requests_open=false;continue;},
                    },
                    frames=reply.recv(), if queue.is_empty()=>match frames{
                        Some(fs)=>{queue=fs.into();continue;}
                        None=>return Ok::<_,io::Error>(()),
                    },
                    _=std::future::ready(()), if !queue.is_empty()=>{
                        let frame:Saved=queue.pop_front().unwrap();
                        timeout(STALL,tx.write_all(&frame.bytes)).await.map_err(expired)??;
                        if let Some(flow)=handle.flow(){flow.overhead(frame.bytes.len());}
                        super::stats::reply(frame.bytes.len());
                    }
                }
                timeout(STALL, tx.flush()).await.map_err(expired)??;
            }
        };
        tokio::select! {v=read=>v,v=write=>v}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn feedback_width_and_evidence_are_bounded() {
        let mut msg = [0; TIMED];
        for cmd in [ASK, COOL, SAVED, STEADY, PROFILE, DELIVERED] {
            msg[1] = cmd;
            assert_eq!(bytes_of(&msg).len(), 12);
        }
        msg[1] = ARRIVAL;
        assert_eq!(bytes_of(&msg).len(), 20);
        let t = Instant::now();
        let mut h = History {
            highest: Some(123),
            ..Default::default()
        };
        h.request(SAVED, 124, t);
        assert_eq!(h.credit, 0);
        h.request(SAVED, 122, t);
        let previous = (h.credit, h.proven);
        assert!(previous.0 > 0);
        h.request(SAVED, 122, t + BOOST);
        h.request(SAVED, 121, t + BOOST);
        assert_eq!((h.credit, h.proven), previous);
        h.request(STEADY, 123, t + BOOST);
        assert!(h.proven.is_none() && h.boost.is_none());
        assert!(live(h.quiet, t + BOOST));
    }

    #[test]
    fn unproductive_first_probe_notifies_sender_once() {
        let (_, mut rx, mut pump) = channel(None);
        rx.asked = Some(2);
        rx.progress(3, true);
        assert_eq!(pump.outgoing.try_recv().unwrap()[1], STEADY);
        rx.progress(4, true);
        assert!(pump.outgoing.try_recv().is_err());
    }

    #[test]
    fn cache_reservations_are_shared_and_released() {
        let shared = Arc::new(Semaphore::new(32));
        let lease = reserve(Some(&shared), 24).unwrap().unwrap();
        assert!(reserve(Some(&shared.clone()), 9).is_none());
        assert!(reserve(Some(&shared), 8).is_some());
        assert_eq!(shared.available_permits(), 8);
        drop(lease);
        assert_eq!(shared.available_permits(), 32);
        assert!(reserve(None, 33).unwrap().is_none());
    }

    #[test]
    fn suffix_is_contiguous_once_and_byte_bounded() {
        let (handle, _rx, _pump) = channel(None);
        for seq in 0..12 {
            handle.remember(seq, bytes::Bytes::from(vec![0; STRIPE]));
        }
        let mut suffix = handle.suffix(4);
        assert_eq!(suffix.len(), 8);
        assert_eq!(suffix.pop().unwrap().seq, 11);
        assert!(handle.suffix(5).is_empty());
        handle.remember(50, bytes::Bytes::from_static(b"gap"));
        assert!(handle.suffix(49).is_empty());
        handle.remember(51, bytes::Bytes::from_static(b"too late"));
        handle
            .0
            .suffix
            .lock()
            .unwrap()
            .frames
            .front_mut()
            .unwrap()
            .at -= TTL + Duration::from_secs(1);
        assert!(handle.suffix(51).is_empty());
    }

    #[test]
    fn probe_spacing_tracks_confirmed_delivery_and_cools() {
        let (h, _rx, _pump) = channel(None);
        let now = Instant::now();
        assert_eq!(h.interval(now), 16);
        h.save(4, b"pair");
        let score = |kind| {
            h.0.history.lock().unwrap().request(kind, 4, now);
        };
        score(SAVED);
        assert_eq!(h.interval(now), 4);
        score(STEADY);
        assert_eq!(h.interval(now), 8);
        score(COOL);
        assert_eq!(h.interval(now), 32);
        assert_eq!(h.interval(now + Duration::from_secs(5)), 16);
    }

    #[test]
    fn exact_hit_only_bounded_stale_and_nonrepeating() {
        let mut h = History::default();
        let start = Instant::now();
        let data = vec![17u8; STRIPE - 1];
        for i in 0..200 {
            h.record(i, &data, start);
        }
        assert_eq!(h.frames.len(), WINDOW);
        assert!(h.request(ASK, 201, start).is_empty());
        assert!(h.request(ASK, 20, start).is_empty());
        let now = start + GRACE;
        let a = h.request(ASK, 80, now);
        assert_eq!(a.first().unwrap().seq, 80);
        assert!(a.iter().map(|f| f.bytes.len()).sum::<usize>() <= MAX_BURST);
        let mut expected = encode_lane(80, &data, 2);
        expected[..2].copy_from_slice(&[b'G', XOR]);
        assert_eq!(a[0].bytes, expected);
        assert!(h.request(ASK, 80, now + GRACE).is_empty());
        assert!(h.request(ASK, 102, now + TTL).is_empty());
    }

    #[tokio::test]
    async fn a_missed_request_can_retry_but_never_replays_an_xor() {
        let (h, mut rx, mut pump) = channel(None);
        let now = Instant::now();
        let missing = rx.recover(7, now);
        tokio::pin!(missing);
        for _ in 0..2 {
            tokio::select! {
                biased;
                _=&mut missing=>panic!("no data yet"),
                command_bytes=pump.outgoing.recv()=>assert_eq!(command_bytes,Some(command(ASK,7))),
                _=tokio::time::sleep(Duration::from_secs(1))=>panic!("missing ASK")
            }
        }
        let mut history = h.0.history.lock().unwrap();
        history.record(8, b"eight", now);
        assert!(history.request(ASK, 7, now).is_empty());
        let mut cache = History::default();
        cache.record(7, b"seven", now);
        assert_eq!(cache.request(ASK, 7, now + GRACE).len(), 1);
        assert!(cache.request(ASK, 7, now + GRACE * 4).is_empty());
    }

    #[test]
    fn old_ask_probes_and_original_winner_deescalates() {
        let (handle, mut rx, mut pump) = channel(None);
        let now = Instant::now();
        let mut h = handle.0.history.lock().unwrap();
        for i in 0..16 {
            h.record(i, &[3; STRIPE], now);
        }
        assert_eq!(h.request(ASK, 0, now).len(), PROBE_LIMIT);
        assert!(!live(h.boost, now));
        h.request(SAVED, 0, now);
        assert!(live(h.boost, now));
        rx.asked = Some(0);
        rx.settling = Some(0);
        rx.progress(1, true);
        assert!(rx.last.is_some_and(|t| t >= now + FAILED_PROBE));
        assert_eq!(pump.outgoing.try_recv().unwrap(), command(STEADY, 1));
        h.request(STEADY, 1, now);
        assert!(!live(h.boost, now));
        rx.settling = Some(0);
        for n in 2..6 {
            rx.progress(n, true);
        }
        assert_eq!(pump.outgoing.try_recv().unwrap(), command(STEADY, 5));
    }

    #[test]
    fn parity_can_win_while_both_data_lanes_catch_up() {
        let (_, mut rx, mut pump) = channel(None);
        rx.settling = Some(0);
        rx.original(0, 0);
        for seq in 1..20 {
            rx.original(1, seq);
            rx.original(2, seq);
            rx.progress(seq + 1, false);
        }
        assert!(
            pump.outgoing.try_recv().is_err(),
            "parity cannot stand in for lane zero"
        );
        for seq in 20..24 {
            rx.original(0, seq - 1);
            rx.original(1, seq);
            rx.progress(seq + 1, false);
        }
        assert_eq!(pump.outgoing.try_recv().unwrap(), command(STEADY, 24));
        assert!(rx.settling.is_none());
    }

    #[test]
    fn common_pressure_wins_then_expires() {
        let (handle, _, _) = channel(None);
        let now = Instant::now();
        {
            let mut h = handle.0.history.lock().unwrap();
            h.record(0, b"012345", now);
            h.request(SAVED, 0, now);
        }
        assert_eq!(handle.mode(now), 1);
        {
            let mut h = handle.0.history.lock().unwrap();
            h.request(COOL, 0, now);
            assert!(h.request(ASK, 0, now).is_empty());
        }
        assert_eq!(handle.mode(now), 2);
        assert_eq!(handle.mode(now + BACKOFF), 0);
    }

    #[tokio::test]
    async fn half_closed_receiver_can_still_supply_exact_missing_xor() {
        let (a, mut downstream, pump_a) = channel(None);
        let (b, upstream, pump_b) = channel(None);
        let data = b"uneven packet";
        b.save(123, data);
        drop(upstream);
        let (x, y) = duplex(1024);
        let job_a = tokio::spawn(pump_a.run(x));
        let job_b = tokio::spawn(pump_b.run(y));
        let piece = timeout(
            Duration::from_secs(2),
            downstream.recover(123, Instant::now()),
        )
        .await
        .unwrap();
        assert_eq!(piece.seq, 123);
        assert_eq!(piece.len, data.len());
        assert_eq!(piece.data, &encode_lane(123, data, 2)[HEADER..]);
        assert_eq!(a.mode(Instant::now()), 0);
        job_a.abort();
        job_b.abort();
    }

    #[tokio::test]
    async fn malformed_control_rejected_before_payload_allocation() {
        for (kind, len) in [(0, 0), (ASK, 9), (XOR, 0), (XOR, u16::MAX)] {
            let (_, _rx, pump) = channel(None);
            let (mut tx, wire) = duplex(128);
            let mut h = command(kind, 9);
            h[10..HEADER].copy_from_slice(&len.to_be_bytes());
            tx.write_all(bytes_of(&h)).await.unwrap();
            let e = timeout(Duration::from_secs(1), pump.run(wire))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        }
    }
}
