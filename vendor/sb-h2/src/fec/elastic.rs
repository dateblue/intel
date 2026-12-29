//! Negotiated elastic-v1. Frame kind, not a shared clock, decides how each
//! sequence is decoded. Side streams may lag across any number of changes.
use super::*;
use std::{
    future::{Future, pending},
    sync::atomic::{AtomicBool, Ordering},
};

pub const WIDE: u8 = 8;
pub(super) fn wide(bits: u8) -> bool {
    bits & WIDE != 0 && bits & 3 != 2
}

/// The primary is already registered. Attach only succeeds after both peers
/// agree on this primary's ticket. An uncommitted attempt never owns app data.
pub async fn run_elastic<S, A, F>(
    mut primary: S,
    app: A,
    server: bool,
    mode: Arc<AtomicU8>,
    budget: Option<Arc<Budget>>,
    attach: F,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    A: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = io::Result<[S; 3]>> + Send,
{
    stats::opened();
    let (handle, rx, pump) = repair::channel_for(Some(mode.clone()), budget);
    let attached = Arc::new(AtomicBool::new(false));
    let mut policy = adaptive::Policy::new(Some(mode.clone()));
    policy.attached = Some(attached.clone());
    policy.repairs = Some(handle.clone());
    let feedback = adaptive::Feedback::new(Some(&policy));
    let (t0, q0) = mpsc::channel(QUEUED);
    let (t1, q1) = mpsc::channel(QUEUED);
    let (t2, q2) = mpsc::channel(QUEUED);
    let (u0, p0) = mpsc::channel(2);
    let (u1, p1) = mpsc::channel(2);
    let (u2, p2) = mpsc::channel(2);
    let finished = AtomicBool::new(false);
    let core = async {
        let (r0, w0) = tokio::io::split(&mut primary);
        let (input, output) = tokio::io::split(app);
        tokio::try_join!(
            split_input(input, [t0, t1, t2], Some(policy)),
            write_lane(w0, q0, true),
            read_lane(r0, 0, u0, true, true),
            assemble(output, [p0, p1, p2], true, feedback, Some(rx))
        )?;
        // Both directions are delivered. Keep every side writer alive until
        // the peer also confirms delivery, including a partially queued tail.
        finished.store(true, Ordering::Release);
        timeout(STALL, async {
            if !server {
                primary.write_u8(0x6b).await?;
                primary.flush().await?;
            }
            if primary.read_u8().await? != 0x6b {
                return Err(invalid("SB-FEC missing completion"));
            }
            if server {
                primary.write_u8(0x6b).await?;
                primary.flush().await?;
            }
            primary.shutdown().await
        })
        .await
        .map_err(expired)?
    };
    let side = async {
        let [b, c, mut control] = match attach.await {
            Ok(lanes) => lanes,
            Err(_) => {
                stats::failed();
                // Keep idle channel endpoints alive for the remaining solo
                // traffic. No replay and no second target connection.
                return pending::<io::Result<()>>().await;
            }
        };
        // Exchange the next undelivered sequence on the independent
        // control stream. Neither side waits for the blocked primary.
        let start = timeout(Duration::from_secs(10), async {
            control.write_u64(handle.floor()).await?;
            control.flush().await?;
            control.read_u64().await
        })
        .await
        .map_err(expired)??;
        let history = Arc::new(handle.suffix(start));
        if let Some(flow) = handle.flow() {
            flow.overhead(
                history
                    .iter()
                    .map(|s| 2 * (s.data.len().div_ceil(2) + HEADER))
                    .sum(),
            );
        }
        let (r1, w1) = tokio::io::split(b);
        let (r2, w2) = tokio::io::split(c);
        if std::env::var_os("SB_TEST_TRACE").is_some() {
            eprintln!("SB-FEC elastic feedback attached");
        }
        attached.store(true, Ordering::Release);
        let data = async {
            tokio::try_join!(
                prefill(w1, q1, 1, history.clone()),
                prefill(w2, q2, 2, history),
                read_lane(r1, 1, u1, true, true),
                read_lane(r2, 2, u2, true, true)
            )?;
            pending::<io::Result<()>>().await
        };
        let control = pump.run_inner(control, Some((server, mode)));
        let result = tokio::select! {v=data=>v,v=control=>v.and(Err(lost_reader()))};
        if finished.load(Ordering::Acquire) {
            pending().await
        } else {
            result
        }
    };
    tokio::select! {biased;v=core=>v,v=side=>v}
}

async fn prefill<W: AsyncWrite + Unpin>(
    mut w: W,
    queue: Receiver<bytes::Bytes>,
    lane: usize,
    history: Arc<Vec<repair::Solo>>,
) -> io::Result<()> {
    for old in history.iter() {
        let mut frame = encode_lane(old.seq, &old.data, lane);
        frame[0] = b'R';
        timeout(STALL, async {
            w.write_all(&frame).await?;
            w.flush().await
        })
        .await
        .map_err(expired)??;
        stats::wire(&frame);
    }
    drop(history);
    write_lane(w, queue, true).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn switch_twice_both_directions_and_half_close() {
        let (mut client, local) = duplex(4096);
        let (mut target, remote) = duplex(4096);
        let (a, b) = duplex(8192);
        let [(a1, b1), (a2, b2), (a3, b3)] = std::array::from_fn(|_| duplex(4096));
        let state = Arc::new(AtomicU8::new(0));
        let mirror = Arc::new(AtomicU8::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let wait = gate.clone();
        let left = tokio::spawn(run_elastic(
            a,
            local,
            false,
            state.clone(),
            None,
            async move {
                wait.notified().await;
                Ok([a1, a2, a3])
            },
        ));
        let right = tokio::spawn(run_elastic(b, remote, true, mirror.clone(), None, async {
            Ok([b1, b2, b3])
        }));
        timeout(Duration::from_secs(7), async {
            for (i, bits) in [0, WIDE, 2, WIDE | 1, 0].into_iter().enumerate() {
                state.store(bits, Ordering::Release);
                if i == 1 {
                    gate.notify_one();
                }
                while mirror.load(Ordering::Acquire) & 11 != bits {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let data: Vec<u8> = (0..65539).map(|n| (n + i) as u8).collect();
                let mut out = vec![0; data.len()];
                tokio::try_join!(client.write_all(&data), target.read_exact(&mut out)).unwrap();
                assert_eq!(out, data);
                out.fill(0);
                tokio::try_join!(target.write_all(&data), client.read_exact(&mut out)).unwrap();
                assert_eq!(out, data);
            }
            client.shutdown().await.unwrap();
            assert_eq!(target.read(&mut [0; 1]).await.unwrap(), 0);
            target.write_all(b"tail").await.unwrap();
            target.shutdown().await.unwrap();
            let mut end = vec![];
            client.read_to_end(&mut end).await.unwrap();
            assert_eq!(end, b"tail");
            left.await.unwrap().unwrap();
            right.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_attach_keeps_primary_and_half_closes() {
        let (mut client, local) = duplex(128);
        let (mut target, remote) = duplex(128);
        let (a, b) = duplex(128);
        let state = Arc::new(AtomicU8::new(WIDE));
        let left = tokio::spawn(run_elastic(a, local, false, state.clone(), None, async {
            Err(lost_reader())
        }));
        let right = tokio::spawn(run_elastic(b, remote, true, state, None, pending()));
        timeout(Duration::from_secs(2), async {
            client.write_all(b"once").await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = vec![];
            target.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"once");
            target.shutdown().await.unwrap();
            assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
            left.await.unwrap().unwrap();
            right.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
