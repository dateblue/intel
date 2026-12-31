//! Adaptive policy for an already established three-lane flow. Independent
//! directions need not make the same choice for a given sequence number.
//! Optional negotiated feedback runs separately from the data frames.
use super::{Piece, STALL, STRIPE, advance, encode_lane, expired, lost_writer, publish};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc::{Sender, error::TrySendError},
    time::{Instant, timeout},
};

/// A reconstructed stripe reached the application at least 40 ms before
/// the original data piece was read. Never a packet-loss counter.
pub const LATE_REPAIR: u8 = 4;
const PROTECT: u8 = 1;
const CONSERVE: u8 = 2;
const BURST: usize = 192 * 1024;
const REST: Duration = Duration::from_millis(80);
const TAIL: Duration = Duration::from_millis(12);
const BUSY: Duration = Duration::from_millis(8);
const HOLD: Duration = Duration::from_millis(500);
const LATE: Duration = Duration::from_millis(40);
const PROBE_INTERVAL: u64 = 16;

type Writers = [Sender<bytes::Bytes>; 3];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Protection {
    Full,
    Pair,
    PairWithTail,
}

#[derive(Default)]
pub(super) struct Policy {
    pub(super) attached: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub(super) repairs: Option<super::repair::Handle>,
    mode: Option<Arc<AtomicU8>>,
    last: Option<Instant>,
    head: usize,
    full_since: [Option<Instant>; 3],
    isolate_until: Option<Instant>,
    conserve_until: Option<Instant>,
    notified_conserve: bool,
}

impl Policy {
    pub(super) fn new(mode: Option<Arc<AtomicU8>>) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    fn hint(&self) -> u8 {
        let local = self
            .mode
            .as_ref()
            .map_or(0, |mode| mode.load(Ordering::Acquire) & 3);
        let remote = self.repairs.as_ref().map_or(0, |r| r.mode(Instant::now()));
        local.max(remote)
    }

    fn conserve(&self, now: Instant) -> bool {
        self.repairs
            .as_ref()
            .and_then(|r| r.flow())
            .is_some_and(|f| f.congested())
            || self.hint() == CONSERVE
            || self.conserve_until.is_some_and(|until| now < until)
    }

    fn protection(&mut self, now: Instant, full: [bool; 3], seq: u64, n: usize) -> Protection {
        // Avoid interpreting a single runtime scheduling turn as congestion.
        // A sustained queue on exactly one writer favours redundant delivery.
        // Simultaneous pressure on two writers takes priority over that hint.
        let mut blocked = 0;
        for (slot, busy) in self.full_since.iter_mut().zip(full) {
            if !busy {
                *slot = None;
            } else if now.duration_since(*slot.get_or_insert(now)) >= BUSY {
                blocked += 1;
            }
        }
        if blocked >= 2 {
            self.conserve_until = Some(now + HOLD);
            if let Some(r) = &self.repairs {
                r.backoff();
                if let Some(flow) = r.flow() {
                    flow.pressure()
                }
            }
        } else if blocked == 1 {
            self.isolate_until = Some(now + HOLD);
        }
        if self
            .last
            .is_none_or(|last| now.duration_since(last) >= REST)
        {
            self.head = BURST;
        }
        self.last = Some(now);
        let short = self.head > 0;
        self.head = self.head.saturating_sub(n);
        if self.conserve(now) {
            Protection::Pair
        } else if short
            || self.hint() == PROTECT
            || self.isolate_until.is_some_and(|until| now < until)
            || seq.is_multiple_of(
                self.repairs
                    .as_ref()
                    .map_or(PROBE_INTERVAL, |r| r.interval(now)),
            )
        {
            Protection::Full
        } else {
            Protection::PairWithTail
        }
    }

    pub(super) async fn send<R: AsyncRead + Unpin>(
        mut self,
        mut app: R,
        tx: Writers,
    ) -> io::Result<()> {
        let mut data = vec![0; STRIPE];
        let mut spare = Vec::new();
        let mut tail = None;
        let mut seq = 0;
        let mut wide = false;
        loop {
            // Hold only the most recent unprotected pair. A pause, or EOF,
            // is the last chance to add parity before the lane sequence
            // advances. The first two pieces never wait for this timer.
            let n = if let Some((previous, len)) = tail.take() {
                let read = timeout(TAIL, app.read(&mut data)).await;
                if matches!(read, Err(_) | Ok(Ok(0)))
                    && !self.conserve(Instant::now())
                    && let Ok(slot) = tx[2].try_reserve()
                {
                    if self
                        .repairs
                        .as_ref()
                        .and_then(|r| r.flow())
                        .is_none_or(|flow| flow.tail(len))
                    {
                        slot.send(encode_lane(previous, &spare[..len], 2).into());
                    }
                }
                match read {
                    Ok(n) => n?,
                    Err(_) => app.read(&mut data).await?,
                }
            } else {
                let limit = if seq == 0 {
                    self.repairs
                        .as_ref()
                        .and_then(|r| r.flow())
                        .map_or(STRIPE, |f| f.first_limit())
                } else {
                    STRIPE
                };
                app.read(&mut data[..limit]).await?
            };
            // A persistent profile hint can suppress parity for a long
            // time. Arm the pacing hold once per transition. Only fresh
            // delivery/queue evidence may renew it.
            if n != 0
                && let Some(flow) = self.repairs.as_ref().and_then(|r| r.flow())
            {
                let conserve = self.hint() == CONSERVE;
                if conserve && !self.notified_conserve {
                    flow.hinted_pressure();
                }
                self.notified_conserve = conserve;
            }
            if let Some(link) = &self.attached {
                let now_wide =
                    n != 0
                        && link.load(Ordering::Acquire)
                        && self.mode.as_ref().is_some_and(|m| {
                            let bits = m.load(Ordering::Acquire);
                            // PROFILE carries round-trip evidence. A delayed feedback
                            // path alone cannot invalidate two healthy data lanes.
                            // Never attach or promote on this exception. A local
                            // bottleneck still wins, and CONSERVE still cuts parity.
                            super::elastic::wide(bits)
                                || (wide
                                    && bits & 3 == CONSERVE
                                    && self.repairs.as_ref().and_then(|r| r.flow()).is_some_and(
                                        |flow| flow.reverse_only() && !flow.congested(),
                                    )
                                    && self
                                        .conserve_until
                                        .is_none_or(|until| Instant::now() >= until))
                        });
                if wide != now_wide && n != 0 {
                    wide = now_wide;
                    self.last = None;
                    self.full_since = [None; 3];
                    super::stats::shift(wide);
                    if std::env::var_os("SB_TEST_TRACE").is_some() {
                        eprintln!("SB-FEC live wide={wide}");
                    }
                }
                if !now_wide {
                    if n > 0
                        && let Some(flow) = self.repairs.as_ref().and_then(|r| r.flow())
                    {
                        flow.admit(n, false, false, false).await;
                    }
                    let mut frame = Vec::with_capacity(super::HEADER + n);
                    frame.extend_from_slice(&[b'S', 0x10]);
                    frame.extend_from_slice(&u64::to_be_bytes(seq));
                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                    frame.extend_from_slice(&data[..n]);
                    // Keep a slice of the exact queued frame. The first
                    // upgrade cache adds no second payload copy.
                    let frame = bytes::Bytes::from(frame);
                    if n > 0
                        && !link.load(Ordering::Acquire)
                        && let Some(r) = &self.repairs
                    {
                        r.remember(seq, frame.slice(super::HEADER..));
                    }
                    timeout(STALL, tx[0].send(frame))
                        .await
                        .map_err(expired)?
                        .map_err(|_| lost_writer())?;
                    if n == 0 {
                        return Ok(());
                    }
                    super::stats::submitted(n);
                    seq = advance(seq)?;
                    continue;
                }
            }
            if n == 0 {
                return timeout(STALL, publish(&tx, seq, &[]))
                    .await
                    .map_err(expired)?;
            }
            let now = Instant::now();
            let full = std::array::from_fn(|i| tx[i].capacity() == 0);
            let mut plan = self.protection(now, full, seq, n);
            if let Some(flow) = self.repairs.as_ref().and_then(|r| r.flow()) {
                let protect = self.repairs.as_ref().is_some_and(|r| r.proven(now));
                let wants = plan == Protection::Full;
                if !flow.admit(n, true, protect, wants).await && wants {
                    plan = Protection::Pair;
                }
            }
            // Count time waiting on the carriers only, never our own pacing.
            let queued_at = Instant::now();
            let systematic = timeout(STALL, dispatch(&tx, seq, &data[..n], plan))
                .await
                .map_err(expired)??;
            // We wait only when at least two lanes are unavailable. Do not
            // reset the short-burst budget when the network itself stalled.
            let sent = Instant::now();
            if sent.duration_since(queued_at) >= BUSY
                && full.into_iter().filter(|b| *b).count() >= 2
            {
                self.conserve_until = Some(sent + HOLD);
                if let Some(r) = &self.repairs {
                    r.backoff();
                    if let Some(flow) = r.flow() {
                        flow.pressure()
                    }
                }
            }
            self.last = Some(sent);
            if let Some(r) = &self.repairs {
                if systematic {
                    r.save(seq, &data[..n]);
                } else {
                    r.sent(seq);
                }
            }
            if systematic && plan == Protection::PairWithTail && !self.conserve(sent) {
                if spare.is_empty() {
                    spare.resize(STRIPE, 0);
                }
                std::mem::swap(&mut data, &mut spare);
                tail = Some((seq, n));
            }
            super::stats::submitted(n);
            seq = advance(seq)?;
        }
    }
}

// Return true only for the systematic pair (0,1) without a third frame.
// Reserve before coding. If a data lane is blocked, XOR replaces it even
// in the low-overhead mode. Never send fewer than two different pieces.
async fn dispatch(tx: &Writers, seq: u64, data: &[u8], plan: Protection) -> io::Result<bool> {
    let mut sent = 0u8;
    for (i, lane) in tx.iter().enumerate() {
        match lane.try_reserve() {
            Ok(slot) => {
                slot.send(encode_lane(seq, data, i).into());
                sent |= 1 << i;
                if sent == 3 && plan != Protection::Full {
                    return Ok(true);
                }
            }
            Err(TrySendError::Full(_)) => {}
            Err(TrySendError::Closed(_)) => return Err(lost_writer()),
        }
    }
    while sent.count_ones() < 2 {
        let (i, permit) = tokio::select! {
            biased;
            r = tx[0].reserve(), if sent & 1 == 0 => (0, r),
            r = tx[1].reserve(), if sent & 2 == 0 => (1, r),
            r = tx[2].reserve(), if sent & 4 == 0 => (2, r),
        };
        permit
            .map_err(|_| lost_writer())?
            .send(encode_lane(seq, data, i).into());
        sent |= 1 << i;
    }
    Ok(sent == 3)
}

pub(super) struct Feedback {
    pub(super) elastic: bool,
    pub(super) confirmed: Option<u64>,
    recurring: bool,
    mode: Option<Arc<AtomicU8>>,
    // Wait for a matching original on each data lane. A later sequence
    // proves the frame was skipped, and provides no evidence of a repair.
    pending: [Option<(u64, usize, Instant)>; 2],
}

impl Feedback {
    pub(super) fn new(policy: Option<&Policy>) -> Self {
        Self {
            elastic: policy.is_some_and(|p| p.attached.is_some()),
            confirmed: None,
            recurring: policy.is_some_and(|p| p.repairs.is_some()),
            mode: policy.and_then(|p| p.mode.clone()),
            pending: [None, None],
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.mode.is_some()
    }

    pub(super) fn delivered(&mut self, missing: usize, seq: u64, len: usize) {
        if self.enabled() && missing < 2 && self.pending[missing].is_none() {
            self.pending[missing] = Some((seq, len, Instant::now()));
        }
    }

    pub(super) fn received(&mut self, lane: usize, piece: &Piece) {
        let Some(mode) = &self.mode else {
            return;
        };
        let Some(Some((seq, len, delivered))) = self.pending.get(lane).copied() else {
            return;
        };
        if piece.seq < seq {
            return;
        }
        self.pending[lane] = None;
        if piece.seq == seq
            && piece.len == len
            && piece
                .arrived
                .is_some_and(|at| at.saturating_duration_since(delivered) >= LATE)
        {
            mode.fetch_or(LATE_REPAIR, Ordering::AcqRel);
            self.confirmed = Some(seq);
            super::stats::early(len);
            if std::env::var_os("SB_TEST_TRACE").is_some() {
                eprintln!("SB-FEC auto verified late piece");
            }
            if !self.recurring {
                self.mode = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fec::{HEADER, QUEUED, run_auto};
    use tokio::{
        io::{AsyncWriteExt, duplex},
        sync::mpsc,
    };

    #[test]
    fn queue_feedback_and_hints_have_finite_holds() {
        use Protection::*;
        let signal = Arc::new(AtomicU8::new(0));
        let mut ctrl = Policy::new(Some(signal.clone()));
        let t = Instant::now();
        let blocked = [true, false, false];
        let crowded = [true, true, false];
        let clear = [false; 3];
        assert_eq!(ctrl.protection(t, clear, 0, BURST), Full);
        assert_eq!(ctrl.protection(t, blocked, 1, 10), PairWithTail);
        assert_eq!(ctrl.protection(t + BUSY, blocked, 2, 10), Full);
        assert_eq!(ctrl.protection(t + BUSY, crowded, 3, 10), Full);
        assert_eq!(ctrl.protection(t + BUSY * 2, crowded, 4, 10), Pair);
        signal.store(PROTECT | LATE_REPAIR, Ordering::Release);
        assert_eq!(ctrl.protection(t + BUSY * 3, clear, 5, 10), Pair);
        let t = t + HOLD + BUSY * 4;
        assert_eq!(ctrl.protection(t, clear, 6, BURST), Full);
        assert_eq!(ctrl.protection(t, clear, 7, 10), Full);
        signal.store(CONSERVE | LATE_REPAIR, Ordering::Release);
        assert_eq!(ctrl.protection(t, clear, 16, 10), Pair);
        signal.store(LATE_REPAIR, Ordering::Release);
        assert_eq!(ctrl.protection(t, clear, 17, 10), PairWithTail);
        assert_eq!(ctrl.protection(t + REST, clear, 18, 10), Full);
    }

    #[tokio::test]
    async fn bulk_thins_parity_but_protects_the_tail_and_all_fins() {
        let data = vec![7; STRIPE * 64 - 1];
        for (mode, expected) in [(0, 10), (PROTECT, 64), (CONSERVE, 0)] {
            let [(t0, a), (t1, b), (t2, c)] = std::array::from_fn(|_| mpsc::channel(66));
            let ctrl = Policy::new(Some(Arc::new(AtomicU8::new(mode))));
            ctrl.send(data.as_slice(), [t0, t1, t2]).await.unwrap();
            for (i, mut queue) in [a, b, c].into_iter().enumerate() {
                let mut seqs = Vec::new();
                while let Some(piece) = queue.recv().await {
                    let seq = u64::from_be_bytes(piece[2..10].try_into().unwrap());
                    if piece.len() == HEADER {
                        assert_eq!(seq, 64);
                        assert!(queue.recv().await.is_none());
                        break;
                    }
                    assert_eq!(piece[1], 0x10 + i as u8);
                    seqs.push(seq);
                }
                if i == 2 {
                    assert_eq!(seqs.len(), expected);
                    if mode == 0 {
                        assert_eq!(seqs, [0, 1, 2, 3, 4, 5, 16, 32, 48, 63]);
                    }
                } else {
                    assert!(seqs.into_iter().eq(0..64));
                }
            }
        }
    }

    #[tokio::test]
    async fn sparse_pair_can_still_bypass_a_full_data_lane() {
        let [(a, _qa), (b, mut qb), (c, mut qc)] = std::array::from_fn(|_| mpsc::channel(1));
        a.try_send(bytes::Bytes::from_static(&[0])).unwrap();
        assert!(
            !dispatch(&[a, b, c], 5, b"abc", Protection::Pair)
                .await
                .unwrap()
        );
        assert_eq!(qb.try_recv().unwrap(), encode_lane(5, b"abc", 1));
        assert_eq!(qc.try_recv().unwrap(), encode_lane(5, b"abc", 2));
    }

    #[test]
    fn skips_fast_arrivals_and_slow_consumers_do_not_report_loss() {
        let signal = Arc::new(AtomicU8::new(CONSERVE));
        let policy = Policy::new(Some(signal.clone()));
        let mut fb = Feedback::new(Some(&policy));
        let mut piece = Piece {
            whole: false,
            catchup: false,
            seq: 3,
            len: 3,
            data: vec![],
            arrived: Some(Instant::now()),
        };
        fb.delivered(0, 3, 3);
        fb.received(0, &piece); // arrived before the consumer drained
        fb.delivered(1, 4, 3);
        piece.seq = 5; // stripe 4 was never sent here
        piece.arrived = Some(Instant::now() + LATE * 2);
        fb.received(1, &piece);
        fb.delivered(0, 6, 3);
        piece.seq = 6;
        piece.arrived = Some(Instant::now() + LATE / 2);
        fb.received(0, &piece);
        assert_eq!(signal.load(Ordering::Acquire), CONSERVE);
        fb.delivered(1, 7, 3);
        piece.seq = 7;
        piece.arrived = Some(Instant::now() + LATE * 2);
        fb.received(1, &piece);
        assert_eq!(
            signal.load(Ordering::Acquire),
            CONSERVE | crate::fec::LATE_REPAIR
        );
    }

    #[tokio::test]
    async fn blocked_download_is_recovered_before_resume_and_confirmed_afterwards() {
        let [(mut c0, s0), (c1, s1), (c2, s2)] = std::array::from_fn(|_| duplex(16384));
        let (mut relay, s0out) = duplex(16384);
        let (mut user, client) = duplex(STRIPE);
        let (mut site, server) = duplex(STRIPE);
        let signal = Arc::new(AtomicU8::new(0));
        let (resume, ready) = tokio::sync::oneshot::channel();
        let gate = async {
            ready.await.unwrap();
            tokio::time::sleep(LATE * 2).await;
            tokio::io::copy_bidirectional(&mut c0, &mut relay)
                .await
                .unwrap();
        };
        let traffic = async {
            for i in 0..8 {
                let chunk = vec![i; 16385];
                site.write_all(&chunk).await.unwrap();
                let mut got = vec![0; chunk.len()];
                user.read_exact(&mut got).await.unwrap();
                assert_eq!(chunk, got);
            }
            assert_eq!(signal.load(Ordering::Acquire), 0);
            resume.send(()).unwrap();
            user.shutdown().await.unwrap();
            site.shutdown().await.unwrap();
        };
        let client = run_auto([s0out, c1, c2], client, false, Some(signal.clone()));
        let server = run_auto([s0, s1, s2], server, true, None);
        let (a, b, _, _) = timeout(Duration::from_secs(5), async {
            tokio::join!(client, server, gate, traffic)
        })
        .await
        .unwrap();
        a.unwrap();
        b.unwrap();
        assert_eq!(signal.load(Ordering::Acquire), LATE_REPAIR);
    }

    #[tokio::test]
    async fn changing_both_directions_never_loses_a_stripe_or_fin() {
        let [(a, x), (b, y), (c, z)] = std::array::from_fn(|_| duplex(4096));
        let (mut user, client) = duplex(16384);
        let (mut site, server) = duplex(16384);
        let signal = Arc::new(AtomicU8::new(0));
        let response = vec![17; 2 * STRIPE * QUEUED + 37];
        let traffic = async {
            let (mut ar, mut aw) = tokio::io::split(&mut user);
            let (mut br, mut bw) = tokio::io::split(&mut site);
            let upload = async {
                for i in 0..75 {
                    signal.store(i % 3, Ordering::Release);
                    aw.write_all(&vec![i; 16199]).await.unwrap();
                }
                aw.shutdown().await.unwrap();
            };
            let receive = async {
                let mut got = Vec::new();
                br.read_to_end(&mut got).await.unwrap();
                assert_eq!(got.len(), 75 * 16199);
                for (i, chunk) in got.chunks(16199).enumerate() {
                    assert!(chunk.iter().all(|&b| b == i as u8));
                }
            };
            let send = async {
                bw.write_all(&response).await.unwrap();
                bw.shutdown().await.unwrap();
            };
            let download = async {
                let mut got = Vec::new();
                ar.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, response);
            };
            tokio::join!(upload, receive, send, download);
        };
        let client = run_auto([a, b, c], client, false, Some(signal.clone()));
        let server = run_auto([x, y, z], server, true, Some(signal.clone()));
        let (a, b, _) = timeout(Duration::from_secs(10), async {
            tokio::join!(client, server, traffic)
        })
        .await
        .unwrap();
        a.unwrap();
        b.unwrap();
    }
}
