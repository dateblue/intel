//! Opt-in, three independent authenticated byte streams. Each direction has
//! its own sequence space. A frame is 'F', version/lane, u64 sequence,
//! u16 original length (big endian), then ceil(length/2) bytes. Zero length
//! is an explicit FIN. Lanes 0/1 carry the two halves (zero pad on the right)
//! and lane 2 their XOR. After both FINs the server sends a two-byte
//! receipt ('F', 0x20 | lane) on each lane. Private to SB-XHTTP.
use std::{
    io,
    sync::{Arc, atomic::AtomicU8},
    time::Duration,
};
mod adaptive;
mod budget;
mod timing;
pub use budget::Budget;
mod elastic;
pub mod stats;
pub use elastic::{WIDE, run_elastic};
mod repair;
pub use adaptive::LATE_REPAIR;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc::{self, Receiver, Sender},
    time::timeout,
};

const HEADER: usize = 12;
const STRIPE: usize = 32 * 1024;
const QUEUED: usize = 8;
const STALL: Duration = Duration::from_secs(90);

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn lost_reader() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "SB-FEC lane ended before FIN")
}

fn lost_writer() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "SB-FEC lane closed")
}

fn expired(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SB-FEC stalled")
}

fn advance(seq: u64) -> io::Result<u64> {
    seq.checked_add(1)
        .ok_or_else(|| invalid("SB-FEC sequence exhausted"))
}

fn xor(dst: &mut [u8], rhs: &[u8]) {
    for (d, x) in dst.iter_mut().zip(rhs) {
        *d ^= x;
    }
}

fn encode(seq: u64, data: &[u8]) -> [Vec<u8>; 3] {
    std::array::from_fn(|lane| encode_lane(seq, data, lane))
}

// A systematic pair is sufficient on a healthy path. Do not allocate or
// calculate the third piece unless a writer can actually take that piece.
fn encode_lane(seq: u64, data: &[u8], lane: usize) -> Vec<u8> {
    let width = data.len().div_ceil(2);
    let (left, right) = data.split_at(width);
    let mut out = Vec::with_capacity(HEADER + width);
    out.extend_from_slice(&[b'F', 0x10 | lane as u8]);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    match lane {
        0 => out.extend_from_slice(left),
        1 => {
            out.extend_from_slice(right);
            out.resize(HEADER + width, 0);
        }
        _ => {
            out.extend_from_slice(left);
            xor(&mut out[HEADER..], right);
        }
    }
    out
}

// Offer every frame to all three writers. A full lane may miss this
// stripe, but *two* distinct lanes must take it before we read more.
// FIN goes to all three, even if one is temporarily lagging behind.
async fn publish(tx: &[Sender<bytes::Bytes>; 3], seq: u64, data: &[u8]) -> io::Result<()> {
    let mut pending = [None, None, None];
    let mut accepted = 0;
    for (i, frame) in encode(seq, data).into_iter().enumerate() {
        match tx[i].try_send(frame.into()) {
            Ok(()) => accepted += 1,
            Err(mpsc::error::TrySendError::Full(f)) => pending[i] = Some(f),
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(lost_writer()),
        }
    }
    let required = if data.is_empty() { 3 } else { 2 };
    while accepted < required {
        let (i, slot) = tokio::select! {
            r = tx[0].reserve(), if pending[0].is_some() => (0, r),
            r = tx[1].reserve(), if pending[1].is_some() => (1, r),
            r = tx[2].reserve(), if pending[2].is_some() => (2, r),
        };
        slot.map_err(|_| lost_writer())?
            .send(pending[i].take().expect("pending lane"));
        accepted += 1;
    }
    Ok(())
}

async fn split_input<R: AsyncRead + Unpin>(
    mut app: R,
    tx: [Sender<bytes::Bytes>; 3],
    policy: Option<adaptive::Policy>,
) -> io::Result<()> {
    if let Some(policy) = policy {
        return policy.send(app, tx).await;
    }
    let mut data = vec![0; STRIPE];
    let mut seq = 0;
    loop {
        let n = app.read(&mut data).await?;
        publish(&tx, seq, &data[..n]).await?;
        stats::submitted(n);
        if n == 0 {
            return Ok(());
        }
        seq = advance(seq)?;
    }
}

async fn write_lane<W: AsyncWrite + Unpin>(
    mut wire: W,
    mut rx: Receiver<bytes::Bytes>,
    server: bool,
) -> io::Result<()> {
    while let Some(frame) = rx.recv().await {
        timeout(STALL, async {
            wire.write_all(&frame).await?;
            wire.flush().await
        })
        .await
        .map_err(expired)??;
        stats::wire(&frame);
    }
    // The server's write half must outlive its FIN to send the final
    // receipt, including when its application was the first to close.
    if !server {
        timeout(STALL, wire.shutdown()).await.map_err(expired)??;
    }
    Ok(())
}

struct Piece {
    whole: bool,
    catchup: bool,
    arrived: Option<tokio::time::Instant>,
    seq: u64,
    len: usize,
    data: Vec<u8>,
}

async fn read_lane<R: AsyncRead + Unpin>(
    mut wire: R,
    lane: u8,
    tx: Sender<Piece>,
    observe: bool,
    elastic: bool,
) -> io::Result<()> {
    let mut header = [0; HEADER];
    let mut previous = None;
    loop {
        // A lane may legitimately be idle (including while the other two
        // make progress). Once a frame starts, bound its completion time.
        if wire.read(&mut header[..1]).await? == 0 {
            return Err(lost_reader());
        }
        let piece = timeout(STALL, async {
            wire.read_exact(&mut header[1..]).await?;
            let whole = elastic && lane == 0 && header[..2] == [b'S', 0x10];
            let catchup = elastic && lane != 0 && header[..2] == [b'R', 0x10 | lane];
            if !whole && !catchup && header[..2] != [b'F', 0x10 | lane] {
                return Err(invalid("SB-FEC wrong lane or version"));
            }
            let seq = u64::from_be_bytes(header[2..10].try_into().unwrap());
            let len = u16::from_be_bytes([header[10], header[11]]) as usize;
            if (elastic && !whole && len == 0) || len > STRIPE || previous.is_some_and(|p| p >= seq)
            {
                return Err(invalid("SB-FEC invalid length or lane order"));
            }
            let mut data = vec![0; if whole { len } else { len.div_ceil(2) }];
            wire.read_exact(&mut data).await?;
            Ok(Piece {
                whole,
                catchup,
                seq,
                len,
                data,
                arrived: observe.then(tokio::time::Instant::now),
            })
        })
        .await
        .map_err(expired)??;
        previous = Some(piece.seq);
        let fin = piece.len == 0;
        if tx.send(piece).await.is_err() {
            // A late redundant frame may outlive the primary FIN.
            if elastic && lane != 0 {
                return Ok(());
            }
            return Err(lost_writer());
        }
        if fin {
            return Ok(());
        }
    }
}

// The last lane may still carry old pieces. Consume them so that its peer
// can flush normally. A premature wire EOF is never a successful FIN.
async fn drain_fin(
    rx: &mut Receiver<Piece>,
    end: u64,
    lane: usize,
    feedback: &mut adaptive::Feedback,
) -> io::Result<()> {
    while let Some(p) = rx.recv().await {
        feedback.received(lane, &p);
        if p.seq == end && p.len == 0 {
            return Ok(());
        }
        if p.seq >= end || p.len == 0 {
            return Err(invalid("SB-FEC inconsistent FIN"));
        }
    }
    Err(lost_reader())
}

async fn assemble<W: AsyncWrite + Unpin>(
    mut app: W,
    mut rx: [Receiver<Piece>; 3],
    automatic: bool,
    mut feedback: adaptive::Feedback,
    mut rescue: Option<repair::Receiver>,
) -> io::Result<()> {
    // Hold one head per lane. In elastic mode BOTH secondary lanes may
    // overtake a whole primary frame at a mode boundary. Never read past
    // an occupied head, and never emit a frame across a sequence gap.
    let mut head: [Option<Piece>; 3] = [None, None, None];
    let mut next = 0;
    let mut stripe_deadline = None;
    let mut gap_at = None;
    let mut trace = std::env::var_os("SB_TEST_TRACE").is_some();
    let mut gap_trace = trace;
    loop {
        let ready = if head[0].as_ref().is_some_and(|p| p.whole && p.seq == next) {
            head[0].take()
        } else {
            None
        };
        if head.iter().all(Option::is_some) {
            return Err(invalid("SB-FEC impossible sequence"));
        }
        let [a, b, c] = &mut rx;
        let receive = async {
            if ready.is_some() {
                return (0, ready);
            }
            tokio::select! {
                x = a.recv(), if head[0].is_none() => (0, x),
                x = b.recv(), if head[1].is_none() => (1, x),
                x = c.recv(), if head[2].is_none() => (2, x),
            }
        };
        // Never inject side-band data into an ordered lane. Consume it only
        // alongside one present original for the *current* stripe. A newer
        // parity piece may already be waiting in head[2].
        let one_original = head[..2]
            .iter()
            .flatten()
            .any(|p| p.seq == next && p.len > 0);
        let receive = async {
            if one_original && let Some(ctrl) = rescue.as_mut().filter(|c| c.active()) {
                let due =
                    *gap_at.get_or_insert_with(|| tokio::time::Instant::now() + repair::GRACE);
                tokio::select! {
                    biased;
                    received = receive => received,
                    p = ctrl.recover(next, due) => {
                        stats::gap();
                        if gap_trace {
                            eprintln!("SB-FEC gap filled seq={next}");
                            gap_trace = false;
                        }
                        (2, Some(p))
                    }
                }
            } else {
                receive.await
            }
        };
        // A sparse stripe can have exactly two pieces on the wire. If one
        // never starts arriving, the lane's own partial-frame timer cannot
        // help. Bound the whole gap, without imposing a timeout on idle flows.
        let (i, p) = if automatic && head.iter().any(Option::is_some) {
            let limit = *stripe_deadline.get_or_insert_with(|| tokio::time::Instant::now() + STALL);
            tokio::time::timeout_at(limit, receive)
                .await
                .map_err(expired)?
        } else {
            receive.await
        };
        let p = p.ok_or_else(lost_reader)?;
        feedback.received(i, &p);
        if p.len != 0
            && let Some(ctrl) = rescue.as_mut()
        {
            ctrl.original(i, p.seq);
        }
        if let (Some(seq), Some(ctrl)) = (feedback.confirmed.take(), rescue.as_mut()) {
            ctrl.verified(seq);
        }
        if p.seq < next {
            if p.len == 0 {
                return Err(invalid("SB-FEC early FIN"));
            }
            continue; // redundant or late, already delivered
        }
        if p.seq > next {
            if !feedback.elastic && head.iter().flatten().any(|x| x.seq > next) {
                return Err(invalid("SB-FEC missing stripe"));
            }
            head[i] = Some(p);
            continue;
        }
        if p.whole {
            // The original can win with just one rescue piece pending.
            for h in &mut head[1..] {
                if h.as_ref()
                    .is_some_and(|x| x.seq == next && x.catchup && x.len == p.len)
                {
                    *h = None;
                }
            }
            if head.iter().flatten().any(|x| x.seq == next || p.len == 0) {
                return Err(invalid("SB-FEC mixed whole frame or data past FIN"));
            }
            if p.len == 0 {
                return timeout(STALL, app.shutdown()).await.map_err(expired)?;
            }
            timeout(STALL, async {
                app.write_all(&p.data).await?;
                app.flush().await
            })
            .await
            .map_err(expired)??;
            stripe_deadline = None;
            gap_at = None;
            next = advance(next)?;
            if let Some(c) = rescue.as_mut() {
                c.progress(next, true);
                stats::received(p.len);
                c.delivery(p.len, p.arrived);
            }
            continue;
        }
        let Some(j) = head
            .iter()
            .position(|x| x.as_ref().is_some_and(|x| x.seq == next))
        else {
            head[i] = Some(p);
            continue;
        };
        let other = head[j].take().unwrap();
        if p.len != other.len || p.catchup != other.catchup {
            return Err(invalid("SB-FEC inconsistent lengths"));
        }
        let missing = 3 - i - j;
        if p.len == 0 {
            if head[missing].is_some() {
                return Err(invalid("SB-FEC data past FIN"));
            }
            // Signal EOF promptly, without waiting for the late copy or
            // closing the opposite direction.
            timeout(STALL, app.shutdown()).await.map_err(expired)??;
            return timeout(
                STALL,
                drain_fin(&mut rx[missing], next, missing, &mut feedback),
            )
            .await
            .map_err(expired)?;
        }
        let len = p.len;
        let (mut left, mut right) = if i < j {
            (p.data, other.data)
        } else {
            (other.data, p.data)
        };
        if missing != 2 {
            xor(&mut right, &left);
            if missing == 0 {
                std::mem::swap(&mut left, &mut right);
            }
            if trace {
                eprintln!("SB-FEC recovered");
                trace = false;
            }
        }
        timeout(STALL, async {
            app.write_all(&left).await?;
            app.write_all(&right[..len / 2]).await?;
            app.flush().await
        })
        .await
        .map_err(expired)??;
        if p.catchup {
            stats::rescued(len);
            if trace || std::env::var_os("SB_TEST_TRACE").is_some() {
                eprintln!("SB-FEC solo rescued seq={next} bytes={len}");
            }
        }
        if missing != 2 {
            stats::reconstructed(len);
        }
        stats::received(len);
        feedback.delivered(missing, next, len);
        stripe_deadline = None;
        gap_at = None;
        next = advance(next)?;
        if let Some(ctrl) = rescue.as_mut() {
            ctrl.progress(next, missing == 2);
            ctrl.delivery(len, p.arrived.max(other.arrived));
        }
    }
}

async fn transfer<S, A>(
    lanes: &mut [S; 3],
    app: A,
    server: bool,
    policy: Option<adaptive::Policy>,
    rescue: Option<repair::Receiver>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: AsyncRead + AsyncWrite + Unpin + Send,
{
    let [a, b, c] = lanes;
    let [(r0, w0), (r1, w1), (r2, w2)] = [a, b, c].map(tokio::io::split);
    let (input, output) = tokio::io::split(app);
    let (t0, q0) = mpsc::channel(QUEUED);
    let (t1, q1) = mpsc::channel(QUEUED);
    let (t2, q2) = mpsc::channel(QUEUED);
    let (u0, p0) = mpsc::channel(2);
    let (u1, p1) = mpsc::channel(2);
    let (u2, p2) = mpsc::channel(2);
    let automatic = policy.is_some();
    let feedback = adaptive::Feedback::new(policy.as_ref());
    let observe = feedback.enabled();
    tokio::try_join!(
        split_input(input, [t0, t1, t2], policy),
        write_lane(w0, q0, server),
        write_lane(w1, q1, server),
        write_lane(w2, q2, server),
        read_lane(r0, 0, u0, observe, false),
        read_lane(r1, 1, u1, observe, false),
        read_lane(r2, 2, u2, observe, false),
        assemble(output, [p0, p1, p2], automatic, feedback, rescue)
    )?;
    Ok(())
}

async fn receipt<S: AsyncRead + AsyncWrite + Unpin>(
    wire: &mut S,
    lane: u8,
    server: bool,
) -> io::Result<()> {
    let expected = [b'F', 0x20 | lane];
    if server {
        wire.write_all(&expected).await?;
        wire.flush().await?;
        wire.shutdown().await
    } else {
        let mut message = [0; 2];
        wire.read_exact(&mut message).await?;
        if message != expected {
            return Err(invalid("SB-FEC invalid completion receipt"));
        }
        Ok(())
    }
}

async fn session<S, A>(
    mut lanes: [S; 3],
    app: A,
    server: bool,
    policy: Option<adaptive::Policy>,
    rescue: Option<repair::Receiver>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: AsyncRead + AsyncWrite + Unpin + Send,
{
    transfer(&mut lanes, app, server, policy, rescue).await?;
    // A successful H2 write may only have queued DATA. Dropping the client
    // drivers now could cut off the upload tail. The server acknowledges
    // only after receiving all upload FINs and writing to the target.
    // Keep all three drivers alive while the server finishes each lane.
    // This barrier is after the application half-closes in both directions.
    let [a, b, c] = &mut lanes;
    timeout(STALL, async {
        tokio::try_join!(
            receipt(a, 0, server),
            receipt(b, 1, server),
            receipt(c, 2, server)
        )
    })
    .await
    .map_err(expired)??;
    Ok(())
}

/// Client endpoint. Both endpoints must supply the same authenticated
/// session's lanes in index order. No spawned tasks: error or cancellation
/// drops every half, queue and in-flight operation together.
pub async fn run<S, A>(lanes: [S; 3], app: A) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: AsyncRead + AsyncWrite + Unpin + Send,
{
    session(lanes, app, false, None, None).await
}

/// Server endpoint for [run]. Application EOF only closes one direction.
pub async fn run_server<S, A>(lanes: [S; 3], app: A) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: AsyncRead + AsyncWrite + Unpin + Send,
{
    session(lanes, app, true, None, None).await
}

/// Adaptive sending, with identical lane framing and completion receipts.
/// For a shared signal, low bits 0 = local decisions, 1 = prefer protection,
/// 2 = reduce overhead. The receiver ORs in [LATE_REPAIR] for a verified
/// early delivery. Use one independent signal per flow.
pub async fn run_auto<S, A>(
    lanes: [S; 3],
    app: A,
    server: bool,
    mode: Option<Arc<AtomicU8>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: AsyncRead + AsyncWrite + Unpin + Send,
{
    session(lanes, app, server, Some(adaptive::Policy::new(mode)), None).await
}

/// A negotiated side stream shares the parity TCP, but not its DATA sequence
/// or flow-control window. No detached worker may outlive the FEC session.
pub async fn run_feedback<S, A>(
    lanes: [S; 3],
    control: S,
    app: A,
    server: bool,
    mode: Option<Arc<AtomicU8>>,
    budget: Option<Arc<Budget>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (handle, rx, pump) = repair::channel_for(mode.clone(),budget);
    let mut policy =
        adaptive::Policy::new(Some(mode.unwrap_or_else(|| Arc::new(AtomicU8::new(0)))));
    policy.repairs = Some(handle);
    let core = session(lanes, app, server, Some(policy), Some(rx));
    tokio::pin!(core);
    if std::env::var_os("SB_TEST_TRACE").is_some() {
        eprintln!("SB-FEC feedback active");
    }
    let control = pump.run(control);
    tokio::pin!(control);
    tokio::select! {
        r = &mut core => {
            // A local FIN and a queued receipt do not prove that the client
            // has filled its last sparse hole. Keep servicing late ASK until
            // the client closes the side stream, at most one cache lifetime.
            if server && r.is_ok(){
                let _=timeout(repair::TTL,&mut control).await;
            }
            r
        },
        done = &mut control => {
            if done.is_err() && std::env::var_os("SB_TEST_TRACE").is_some() {
                eprintln!("SB-FEC feedback unavailable");
            }
            core.await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, duplex};

    fn wires(capacity: usize) -> ([DuplexStream; 3], [DuplexStream; 3]) {
        let (a, x) = duplex(capacity);
        let (b, y) = duplex(capacity);
        let (c, z) = duplex(capacity);
        ([a, b, c], [x, y, z])
    }

    #[tokio::test]
    async fn each_lane_can_pause_before_half_close_and_reply() {
        for slow in 0..3 {
            let (mut from_client, to_server) = wires(4096);
            let (mut near, other) = duplex(4096);
            let mut far = std::mem::replace(&mut from_client[slow], other);
            let (mut user, client) = duplex(STRIPE);
            let (mut site, server) = duplex(STRIPE);
            let bulk: Vec<_> = (0..STRIPE * (QUEUED + 6) + 1)
                .map(|i| (i.wrapping_mul(17) % 251) as u8)
                .collect();
            let (resume, resumed) = tokio::sync::oneshot::channel();
            let relay = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                // Hold the lane even longer if necessary, until both
                // directions have demonstrably progressed without it.
                resumed.await.unwrap();
                tokio::io::copy_bidirectional(&mut near, &mut far)
                    .await
                    .unwrap();
            };
            let exchange = async {
                timeout(Duration::from_millis(100), async {
                    user.write_all(b"very short request").await.unwrap();
                    let mut first = [0; 18];
                    site.read_exact(&mut first).await.unwrap();
                    assert_eq!(&first, b"very short request");
                })
                .await
                .expect("first bytes waited for the stalled lane");
                let send = async {
                    user.write_all(&bulk).await.unwrap();
                    user.shutdown().await.unwrap();
                    let mut response = Vec::new();
                    user.read_to_end(&mut response).await.unwrap();
                    assert_eq!(response, b"!");
                };
                let answer = async {
                    let mut received = Vec::new();
                    site.read_to_end(&mut received).await.unwrap();
                    assert_eq!(received, bulk);
                    site.write_all(b"!").await.unwrap();
                    site.shutdown().await.unwrap();
                };
                tokio::join!(send, answer);
                resume.send(()).unwrap();
            };
            let (client, server, _, _) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    run(from_client, client),
                    run_server(to_server, server),
                    relay,
                    exchange
                )
            })
            .await
            .expect("delayed lane blocked exchange or FIN");
            client.unwrap();
            server.unwrap();
        }
    }

    #[tokio::test]
    async fn early_future_frame_and_late_copy_are_not_delivered_twice() {
        let (local, mut peer) = wires(256);
        let (app, mut consumer) = duplex(128);
        consumer.shutdown().await.unwrap();
        let send = async {
            // Lane 0 missed stripe 0. Lane 2 contributes to stripe 0, then
            // trails for stripe 1. The last FIN also trails a late copy.
            let s0 = encode(0, b"odd");
            let s1 = encode(1, b"even");
            let fin = encode(2, &[]);
            peer[0].write_all(&s1[0]).await.unwrap();
            peer[0].write_all(&fin[0]).await.unwrap();
            peer[0].shutdown().await.unwrap();
            tokio::task::yield_now().await;
            peer[1].write_all(&s0[1]).await.unwrap();
            peer[1].write_all(&s1[1]).await.unwrap();
            peer[2].write_all(&s0[2]).await.unwrap();
            peer[1].write_all(&fin[1]).await.unwrap();
            let mut got = Vec::new();
            consumer.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"oddeven");
            peer[2].write_all(&s1[2]).await.unwrap();
            peer[2].write_all(&fin[2]).await.unwrap();
        };
        let (ret, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(run_server(local, app), send)
        })
        .await
        .unwrap();
        ret.unwrap();
    }

    #[tokio::test]
    async fn client_keeps_drivers_until_receipts_even_when_server_closes_first() {
        let (local, mut peer) = wires(256);
        let (app, mut user) = duplex(128);
        let client = run(local, app);
        tokio::pin!(client);
        let finish = async {
            let fin = encode(0, &[]);
            peer[0].write_all(&fin[0]).await.unwrap();
            peer[1].write_all(&fin[1]).await.unwrap();
            // The target has finished its response but may still need
            // our upload. The third lane must not delay application EOF.
            assert_eq!(user.read(&mut [0]).await.unwrap(), 0);
            user.write_all(b"tail").await.unwrap();
            user.shutdown().await.unwrap();
            peer[2].write_all(&fin[2]).await.unwrap();
            let tail = encode(0, b"tail");
            let end = encode(1, &[]);
            for (i, lane) in peer.iter_mut().enumerate() {
                let mut got = Vec::new();
                lane.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, [&tail[i][..], &end[i]].concat());
                if i != 2 {
                    lane.write_all(&[b'F', 0x20 | i as u8]).await.unwrap();
                }
            }
            tokio::task::yield_now().await;
        };
        timeout(Duration::from_secs(2), async {
            tokio::select! {
                biased;
                r = &mut client => panic!("premature client completion {r:?}"),
                _ = finish => {}
            }
        })
        .await
        .unwrap();
        peer[2].write_all(&[b'F', 0x22]).await.unwrap();
        timeout(Duration::from_secs(2), client)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn missing_or_invalid_receipt_is_an_error() {
        for (receipt, kind) in [
            (&[b'F'][..], io::ErrorKind::UnexpectedEof),
            (&[b'F', 0x21][..], io::ErrorKind::InvalidData),
        ] {
            let (local, mut peer) = wires(128);
            let (app, mut user) = duplex(128);
            user.shutdown().await.unwrap();
            let fin = encode(0, &[]);
            for (lane, f) in peer.iter_mut().zip(fin) {
                lane.write_all(&f).await.unwrap();
            }
            peer[0].write_all(receipt).await.unwrap();
            peer[0].shutdown().await.unwrap();
            let err = timeout(Duration::from_secs(2), run(local, app))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.kind(), kind);
        }
    }

    #[tokio::test]
    async fn malformed_and_truncated_lanes_are_not_fin() {
        let stripe = encode(0, b"abcdef");
        let cases = [
            (&[][..], io::ErrorKind::UnexpectedEof),
            (&stripe[0][..3], io::ErrorKind::UnexpectedEof),
            (&stripe[0][..HEADER + 1], io::ErrorKind::UnexpectedEof),
            (&stripe[2][..], io::ErrorKind::InvalidData),
        ];
        for (frame, expected) in cases {
            let (local, mut peer) = wires(128);
            let (mut app, mut consumer) = duplex(64);
            peer[0].write_all(frame).await.unwrap();
            peer[0].shutdown().await.unwrap();
            let err = timeout(Duration::from_secs(2), run(local, &mut app))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.kind(), expected);
            // Caller still owns the borrowed app and can publish an error.
            app.write_all(b"x").await.unwrap();
            assert_eq!(consumer.read_u8().await.unwrap(), b'x');
        }
    }

    #[tokio::test]
    async fn missing_stripe_or_conflicting_length_fails() {
        for (a, b) in [
            (encode(1, b"gap"), encode(2, b"gap")),
            (encode(0, b"data"), encode(0, b"bad")),
            (encode(0, b""), encode(0, b"late")),
        ] {
            let (local, mut peer) = wires(128);
            let (app, _consumer) = duplex(64);
            peer[0].write_all(&a[0]).await.unwrap();
            peer[1].write_all(&b[1]).await.unwrap();
            let err = timeout(Duration::from_secs(2), run(local, app))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn cancellation_drops_every_lane() {
        let (local, mut peer) = wires(128);
        let (app, _consumer) = duplex(64);
        {
            let session = run(local, app);
            tokio::pin!(session);
            tokio::select! {
                biased;
                _ = &mut session => panic!("idle session ended"),
                _ = tokio::task::yield_now() => {}
            }
        }
        for lane in &mut peer {
            assert_eq!(
                timeout(Duration::from_secs(1), lane.read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
    }
}
