use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

fn round(data: &[(u64, u64, bool)]) -> Round {
    Round {
        start: None,
        lanes: data
            .iter()
            .map(|&(id, bytes, rising)| {
                (
                    id,
                    Part {
                        samples: 4,
                        span_us: 250_000,
                        bytes,
                        rising,
                    },
                )
            })
            .collect(),
    }
}

#[test]
fn added_capacity_and_shared_bottlenecks_have_opposite_decisions() {
    let t = Instant::now();
    for (bytes, expected) in [(2_000_000, 3), (1_000_000, 1)] {
        let mut m = Model::default();
        m.close(t, round(&[(1, 2_000_000, false)]), 250_000);
        let t = t + EPOCH;
        m.close(t, round(&[(1, 2_000_000, false)]), 250_000);
        assert!(m.hot(t));
        let common = bytes == 1_000_000;
        let trial = || round(&[(1, bytes, common), (2, bytes, common)]);
        m.close(t + EPOCH, trial(), 250_000);
        assert_eq!(m.limit(t + EPOCH), None);
        m.close(t + 2 * EPOCH, trial(), 250_000);
        assert_eq!(m.limit(t + 2 * EPOCH), Some(expected));
        assert_eq!(m.shared, if common { 2 } else { 0 });
        assert_eq!(m.limit(t + Duration::from_secs(10)), None);
        assert!(!m.hot(t + MEMORY * 2));
    }
}

#[test]
fn demand_ending_is_not_an_expansion_gain() {
    let mut m = Model::default();
    let t = Instant::now();
    m.close(t, round(&[(1, 1_000_000, false)]), 250_000);
    m.close(
        t + EPOCH,
        round(&[(2, 1_000_000, false), (3, 2_000_000, false)]),
        250_000,
    );
    m.close(
        t + EPOCH * 2,
        round(&[
            (2, 1_000_000, false),
            (3, 2_000_000, false),
            (4, 700, false),
        ]),
        250_000,
    );
    assert_eq!(m.compared, 0);
    assert_eq!(m.limit(t + 2 * EPOCH), None);
}

#[test]
fn separate_directions_and_scope_lifetime() {
    let p = Path::client("test", 8821, false, false);
    let lane = p.lane();
    for _ in 0..5 {
        lane.sample(0, 256 * 1024, 32000, 32000, Some(29000));
        lane.sample(1, 256 * 1024, 32000, 44000, None);
    }
    assert!(!lane.pressured());
    assert!(lane.cost(2) > lane.cost(1));
    let s = snapshot(8821);
    assert!(s.is_empty());
    lane.counters().flows.fetch_add(1, Relaxed);
    let s = snapshot(8821);
    assert_eq!(s[0].directions[0]["pressure"], 0);
    assert!(s[0].directions[1]["pressure"] > 0);
    assert!(snapshot(8822).is_empty());
    drop(lane);
    drop(p);
    assert!(snapshot(8821).is_empty());
}

#[test]
fn backoff_expires_and_queue_drain_reopens() {
    let mut s = Signal::default();
    let t = Instant::now();
    assert!(!s.observe(t, 5000, 10000));
    assert!(!s.observe(t, 4900, 10000));
    assert!(s.observe(t, 4500, 10000));
    assert!(!s.observe(t, 5100, -17000));
    assert!(!s.observe(t + LIVE * 2, 4500, 12000));
    assert_eq!(s.pressure, 0);
}

#[tokio::test]
async fn vectored_prefix_and_payload_split_at_every_header_byte() {
    use tokio::io::AsyncWrite;
    timeout(Duration::from_secs(4), async {
        for capacity in 1..=24 {
            let (a, b) = duplex(capacity);
            assert!(a.is_write_vectored());
            let mut a = Io::new(a, Lane::server(false));
            let mut b = Io::new(b, Lane::server(false));
            let transfer = async {
                a.write_all(b"first").await.unwrap();
                a.write_all(b"second").await.unwrap();
                a.shutdown().await.unwrap();
            };
            let receiver = async {
                let mut buf = Vec::new();
                b.read_to_end(&mut buf).await.unwrap();
                assert_eq!(&buf, b"firstsecond");
            };
            tokio::join!(transfer, receiver);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fragmented_both_directions_and_reply_after_fin() {
    timeout(Duration::from_secs(8), async {
        let (a, b) = duplex(137);
        let mut a = Io::new(a, Lane::server(false));
        let mut b = Io::new(b, Lane::server(false));
        let up = vec![5; 256 * 1024 + 17];
        let down = vec![3; 512 * 1024 + 23];
        let client = async {
            a.write_all(&up).await.unwrap();
            a.shutdown().await.unwrap();
            let mut buf = vec![];
            a.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, down);
        };
        let server = async {
            let mut buf = vec![];
            b.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, up);
            b.write_all(&down).await.unwrap();
            b.shutdown().await.unwrap();
        };
        tokio::join!(client, server);
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn control_is_invisible_and_truncated_data_fails() {
    for msg in [
        vec![0],
        vec![0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        vec![0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 4],
    ] {
        let (mut tx, rx) = duplex(128);
        tx.write_all(&msg).await.unwrap();
        tx.shutdown().await.unwrap();
        let mut s = Io::new(rx, Lane::server(false));
        assert_eq!(
            s.read_to_end(&mut Vec::new()).await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
    let (mut tx, rx) = duplex(128);
    let mut invalid = [0; 26];
    invalid[17] = 99;
    tx.write_all(&invalid).await.unwrap();
    tx.shutdown().await.unwrap();
    let lane = Lane::server(false);
    let mut s = Io::new(rx, lane.clone());
    assert_eq!(s.read_to_end(&mut Vec::new()).await.unwrap(), 0);
    assert_eq!(lane.counters().feedback.load(Relaxed), 0);
    assert_eq!(lane.counters().skips.load(Relaxed), 1);
}

#[tokio::test]
async fn coalesced_reports_reach_sender_and_never_echo() {
    let path = Path::client("feedback", 1101, false, true);
    let lane = path.lane();
    let peer = Lane::server(false);
    let (a, b) = duplex(262144);
    let mut a = Io::new(a, lane.clone());
    let mut b = Io::new(b, peer.clone());
    let tx = async {
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(49)).await;
            a.write_all(&vec![7; 65536]).await.unwrap();
        }
    };
    let rx = async {
        b.read_exact(&mut vec![0; 65536 * 6]).await.unwrap();
        b.shutdown().await.unwrap();
    };
    tokio::join!(tx, rx);
    let mut none = vec![];
    a.read_to_end(&mut none).await.unwrap();
    assert!(none.is_empty());
    assert!(lane.counters().feedback.load(Relaxed) > 1);
    assert_eq!(lane.counters().reports.load(Relaxed), 0);
    assert!(path.0.dir[0].lock().unwrap().samples > 0);
}

#[test]
fn rebound_after_dial_dip_is_not_added_capacity() {
    let t = Instant::now();
    let mut m = Model::default();
    for (i, volume) in [1_400_000, 1_370_000, 800_000].into_iter().enumerate() {
        m.close(t + EPOCH * i as u32, round(&[(4, volume, false)]), 250_000);
    }
    assert_eq!(m.base.rate, 1_370_000 * 4);
    for i in 3..5 {
        m.close(
            t + EPOCH * i,
            round(&[(4, 690_000, false), (7, 710_000, false)]),
            250_000,
        );
    }
    assert_eq!(m.limit(t + EPOCH * 5), Some(1));
    assert!(m.gain < 0);
}

#[test]
fn cpu_gaps_and_unstable_baselines_cannot_grow_the_pool() {
    let t = Instant::now();
    let mut m = Model::default();
    let mut incomplete = round(&[(1, 550_000, false)]);
    incomplete.lanes.get_mut(&1).unwrap().span_us = 102_000;
    m.close(t, incomplete, 250_000);
    assert!(m.base.at.is_none());
    for (i, n) in [550_000, 1_100_000].into_iter().enumerate() {
        m.close(t + EPOCH * (i as u32 + 1), round(&[(1, n, false)]), 250_000);
    }
    assert!(!m.base.stable);
    for i in 3..5 {
        m.close(
            t + EPOCH * i,
            round(&[(1, 1_400_000, false), (2, 1_400_000, false)]),
            250_000,
        );
    }
    assert_eq!(m.limit(t + EPOCH * 5), None);
    assert_eq!(m.compared, 0);
}
