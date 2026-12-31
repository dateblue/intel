//! Rendezvous for authenticated SB-XHTTP data and optional feedback streams. Each Direct
//! listener owns its registry. No background tasks own a connection or group.
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Notify, watch},
    time::{Instant, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const MAX_PENDING: usize = 64;
const JOIN_TIMEOUT: Duration = Duration::from_secs(10);

trait Wire: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Wire for T {}
type Lane = Box<dyn Wire>;
type Key = (Uuid, [u8; 32]);

use sb_h2::fec::Budget;
#[derive(Clone, Default)]
pub(super) struct Budgets(Arc<Mutex<HashMap<(Uuid, bool), std::sync::Weak<Budget>>>>, bool);
impl Budgets {
    pub(super) fn for_post(&self, timed: bool) -> Self {
        Self(self.0.clone(), timed)
    }
    fn acquire(&self, user: Uuid) -> Arc<Budget> {
        let user = (user, self.1);
        let mut map = self.0.lock().unwrap();
        if let Some(old) = map.get(&user).and_then(std::sync::Weak::upgrade) {
            return old;
        }
        map.retain(|_, v| v.strong_count() != 0);
        let new = Budget::default().for_post(self.1);
        map.insert(user, Arc::downgrade(&new));
        new
    }
}

struct Group {
    budget: Option<Arc<Budget>>,
    host: String,
    port: u16,
    deadline: Instant,
    // None keeps the token occupied while the leader is relaying.
    lanes: Option<[Option<Lane>; 4]>,
    ready: Arc<Notify>,
    cancel: CancellationToken,
    finished: watch::Receiver<()>,
}

#[derive(Default)]
pub(super) struct Groups(
    Mutex<HashMap<Key, Group>>,
    bool,
    bool,
    Option<Mutex<HashMap<Key, Elastic>>>,
);

// Only the first arrival removes the entry, including when the surrounding
// HTTP/2 connection task is cancelled while awaiting a lane or the target.
struct Registration<'a>(&'a Groups, Key);

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let removed = self.0.0.lock().unwrap().remove(&self.1);
        drop(removed);
    }
}

enum Role {
    Lead(Arc<Notify>, watch::Sender<()>, CancellationToken),
    Follow(watch::Receiver<()>, CancellationToken),
}

impl Groups {
    pub(super) fn adaptive() -> Self {
        Self(Mutex::default(), true, false, None)
    }
    pub(super) fn feedback() -> Self {
        Self(Mutex::default(), true, true, None)
    }
    pub(super) fn elastic() -> Self {
        Self(Mutex::default(), true, true, Some(Mutex::default()))
    }
    fn count(&self) -> usize {
        if self.2 { 4 } else { 3 }
    }
    #[cfg(test)]
    async fn join<S>(&self, user: Uuid, host: String, port: u16, io: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.join_with(user, host, port, io, None, false).await
    }
    pub(super) async fn join_with<S>(
        &self,
        user: Uuid,
        host: String,
        port: u16,
        mut io: S,
        budgets: Option<Budgets>,
        standby: bool,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut header = [0; 33];
        timeout(JOIN_TIMEOUT, io.read_exact(&mut header))
            .await
            .context("SB-FEC lane header timeout")??;
        let token = header[..32].try_into().unwrap();
        ensure!(
            standby || header[32] != sb_h2::STANDBY_LANE,
            "standby not negotiated"
        );
        self.join_lane(
            (user, token),
            host,
            port,
            usize::from(header[32]),
            Box::new(io),
            if header[32] == 0 {
                budgets.map(|b| b.acquire(user))
            } else {
                None
            },
            Instant::now() + JOIN_TIMEOUT,
        )
        .await
    }

    async fn join_lane(
        &self,
        key: Key,
        host: String,
        port: u16,
        index: usize,
        io: Lane,
        budget: Option<Arc<Budget>>,
        deadline: Instant,
    ) -> Result<()> {
        ensure!(!host.is_empty() && port != 0, "invalid SB-FEC destination");
        if index == usize::from(sb_h2::STANDBY_LANE) {
            let entries = self.3.as_ref().context("standby requires elastic")?;
            {
                let guard = entries.lock().unwrap();
                let g = guard.get(&key).context("unknown standby ticket")?;
                ensure!(
                    g.host == host && g.port == port && g.ready.is_some(),
                    "invalid standby target or completed attachment"
                );
            }
            // No target dial, payload, feedback slot or modification of the
            // active group. Both sides close just this short-lived H2 POST.
            let mut io = io;
            timeout_at(deadline, async {
                ack(&mut io).await?;
                // Keep the receive side alive until the initiator has seen
                // the ACK. Dropping it earlier can schedule an H2 reset.
                if io.read(&mut [0; 1]).await? != 0 {
                    return Err(std::io::Error::other("unexpected standby payload"));
                }
                io.shutdown().await
            })
            .await??;
            return Ok(());
        }
        ensure!(index < self.count(), "invalid SB-FEC lane");
        if let Some(entries) = &self.3 {
            return elastic_join(entries, key, host, port, index, io, budget).await;
        }
        let role = {
            let mut groups = self.0.lock().unwrap();
            if let Some(group) = groups.get_mut(&key) {
                ensure!(
                    group.host == host && group.port == port,
                    "SB-FEC target mismatch"
                );
                ensure!(!group.cancel.is_cancelled(), "SB-FEC group cancelled");
                let lanes = group
                    .lanes
                    .as_mut()
                    .context("SB-FEC group already active")?;
                ensure!(Instant::now() < group.deadline, "SB-FEC group expired");
                ensure!(lanes[index].is_none(), "duplicate SB-FEC lane");
                if index == 0 {
                    group.budget = budget;
                }
                lanes[index] = Some(io);
                if lanes[..self.count()].iter().all(Option::is_some) {
                    group.ready.notify_one();
                }
                Role::Follow(group.finished.clone(), group.cancel.clone())
            } else {
                let pending = groups.values().filter(|g| g.lanes.is_some()).count();
                ensure!(pending < MAX_PENDING, "too many pending SB-FEC groups");
                let ready = Arc::new(Notify::new());
                let cancel = CancellationToken::new();
                let (done, finished) = watch::channel(());
                let mut lanes = [None, None, None, None];
                lanes[index] = Some(io);
                groups.insert(
                    key,
                    Group {
                        budget,
                        host: host.clone(),
                        port,
                        deadline,
                        lanes: Some(lanes),
                        ready: ready.clone(),
                        cancel: cancel.clone(),
                        finished,
                    },
                );
                Role::Lead(ready, done, cancel)
            }
        };
        let (ready, done, cancel) = match role {
            Role::Follow(mut finished, cancel) => {
                // Keep this lane's enclosing H2 pump alive. If the pump dies
                // first, stop the entire transfer, including any pending dial.
                let _abort_on_drop = cancel.drop_guard();
                return finished.changed().await.context("SB-FEC leader stopped");
            }
            Role::Lead(ready, done, cancel) => (ready, done, cancel),
        };
        let _registration = Registration(self, key);
        let serve = async {
            timeout_at(deadline, ready.notified())
                .await
                .context("SB-FEC group timeout")?;
            let ([a, b, c, mut control], budget) = self
                .0
                .lock()
                .unwrap()
                .get_mut(&key)
                .and_then(|group| group.lanes.take().map(|lanes| (lanes, group.budget.take())))
                .context("missing SB-FEC group")?;
            let mut lanes = [
                a.context("missing SB-FEC lane 0")?,
                b.context("missing SB-FEC lane 1")?,
                c.context("missing SB-FEC lane 2")?,
            ];
            let remote = timeout(sb_h2::DIAL, async {
                let remote = super::egress::tcp(&host, port).await?;
                remote.set_nodelay(true)?;
                let [a, b, c] = &mut lanes;
                if let Some(ctrl) = control.as_mut() {
                    tokio::try_join!(ack(a), ack(b), ack(c), ack(ctrl))?;
                } else {
                    tokio::try_join!(ack(a), ack(b), ack(c))?;
                }
                Ok::<_, std::io::Error>(remote)
            })
            .await
            .context("SB-FEC target or acknowledgement timeout")??;
            // The codec owns both half-closes. Do not cancel the reverse
            // direction when the request has ended but a reply is pending.
            if let Some(ctrl) = control {
                sb_h2::fec::run_feedback(lanes, ctrl, remote, true, None, budget).await
            } else if self.1 {
                sb_h2::fec::run_auto(lanes, remote, true, None).await
            } else {
                sb_h2::fec::run_server(lanes, remote).await
            }
            .context("SB-FEC relay")
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => bail!("SB-FEC companion disconnected"),
            result = serve => result?,
        }
        // Failed or cancelled leaders drop the sender without publishing.
        let _ = done.send(());
        Ok(())
    }
}

struct Elastic {
    host: String,
    port: u16,
    lanes: [Option<Lane>; 3],
    ready: Option<tokio::sync::oneshot::Sender<[Lane; 3]>>,
    finished: watch::Receiver<()>,
}
struct LiveGuard<'a>(&'a Mutex<HashMap<Key, Elastic>>, Key);
impl Drop for LiveGuard<'_> {
    fn drop(&mut self) {
        let entry = self.0.lock().unwrap().remove(&self.1);
        drop(entry);
    }
}
// Only a registered primary may dial a target. Every secondary must match
// its listener, user, ticket, exact target and one unused lane number.
async fn elastic_join(
    entries: &Mutex<HashMap<Key, Elastic>>,
    key: Key,
    host: String,
    port: u16,
    index: usize,
    mut io: Lane,
    budget: Option<Arc<Budget>>,
) -> Result<()> {
    if index != 0 {
        let mut finished = {
            let mut entries = entries.lock().unwrap();
            let g = entries.get_mut(&key).context("unknown live ticket")?;
            ensure!(
                host == g.host
                    && port == g.port
                    && g.ready.is_some()
                    && g.lanes[index - 1].is_none(),
                "invalid live attachment"
            );
            g.lanes[index - 1] = Some(io);
            if g.lanes.iter().all(Option::is_some) {
                let lanes = std::mem::take(&mut g.lanes).map(Option::unwrap);
                ensure!(
                    g.ready.take().unwrap().send(lanes).is_ok(),
                    "live primary closed"
                );
            }
            g.finished.clone()
        };
        return finished.changed().await.context("live primary stopped");
    }
    let (done, finished) = watch::channel(());
    let (ready, rx) = tokio::sync::oneshot::channel();
    {
        let mut map = entries.lock().unwrap();
        ensure!(
            map.len() < 1024 && !map.contains_key(&key),
            "duplicate ticket or live session limit"
        );
        map.insert(
            key,
            Elastic {
                host: host.clone(),
                port,
                ready: Some(ready),
                finished,
                lanes: Default::default(),
            },
        );
    }
    let _guard = LiveGuard(entries, key);
    let remote = timeout(sb_h2::DIAL, async {
        let stream = super::egress::tcp(&host, port).await?;
        stream.set_nodelay(true)?;
        ack(&mut io).await?;
        Ok::<_, std::io::Error>(stream)
    })
    .await??;
    let attach = async move {
        let mut lanes = rx
            .await
            .map_err(|_| std::io::Error::other("live primary closed"))?;
        timeout(JOIN_TIMEOUT, async {
            let [b, c, control] = &mut lanes;
            tokio::try_join!(ack(b), ack(c), ack(control))?;
            if control.read_u8().await? != 0x73 {
                return Err(std::io::Error::other("missing live commit"));
            }
            Ok::<_, std::io::Error>(())
        })
        .await??;
        Ok(lanes)
    };
    let bits = Arc::new(std::sync::atomic::AtomicU8::new(sb_h2::fec::WIDE));
    sb_h2::fec::run_elastic(io, remote, true, bits, budget, attach).await?;
    let _ = done.send(());
    Ok(())
}

async fn ack(wire: &mut Lane) -> std::io::Result<()> {
    wire.write_all(&[0xa7]).await?;
    wire.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, pin::Pin, task::Poll};
    use tokio::{
        io::{DuplexStream, duplex},
        net::TcpListener,
    };

    #[test]
    fn shared_only_with_same_authenticated_user_and_carrier() {
        let a = Budgets::default();
        let b = Budgets::default();
        let pool = a.acquire(USER);
        assert!(Arc::ptr_eq(&pool, &a.clone().acquire(USER)));
        assert!(!Arc::ptr_eq(&pool, &a.acquire(Uuid::from_u128(2))));
        assert!(!Arc::ptr_eq(&pool, &b.acquire(USER)));
        let gone = Arc::downgrade(&pool);
        drop(pool);
        assert!(gone.upgrade().is_none());
    }

    const USER: Uuid = Uuid::from_u128(1);
    const HOST: &str = "127.0.0.1";

    #[tokio::test]
    async fn standby_checks_the_live_ticket_and_reserves_no_attachment_slot() {
        let groups = Groups::elastic();
        let target = TcpListener::bind((HOST, 0)).await.unwrap();
        let port = target.local_addr().unwrap().port();
        let (mut client, primary) = pair(0).await;
        let mut live = Box::pin(groups.join_with(USER, HOST.into(), port, primary, None, true));
        timeout(Duration::from_secs(2), async {
            tokio::select! {
                r = &mut live => panic!("early end {r:?}"),
                r = client.read_u8() => assert_eq!(r.unwrap(), 0xa7),
            }
        })
        .await
        .unwrap();
        let (_target, _) = target.accept().await.unwrap();
        for (user, name, negotiated) in [
            (USER, HOST, false),
            (Uuid::from_u128(2), HOST, true),
            (USER, "other.test", true),
        ] {
            let (_c, io) = pair(sb_h2::STANDBY_LANE).await;
            assert!(
                groups
                    .join_with(user, name.into(), port, io, None, negotiated)
                    .await
                    .is_err()
            );
        }
        for _ in 0..2 {
            let (mut c, io) = pair(sb_h2::STANDBY_LANE).await;
            let server = groups.join_with(USER, HOST.into(), port, io, None, true);
            let peer = async {
                assert_eq!(c.read_u8().await.unwrap(), 0xa7);
                c.shutdown().await.unwrap();
                assert_eq!(c.read(&mut [0; 1]).await.unwrap(), 0);
            };
            let (result, ()) = tokio::join!(server, peer);
            result.unwrap();
        }
        {
            let map = groups.3.as_ref().unwrap().lock().unwrap();
            let pending = map.get(&(USER, [42; 32])).unwrap();
            assert!(pending.ready.is_some() && pending.lanes.iter().all(Option::is_none));
        }
        assert!(
            timeout(Duration::from_millis(20), target.accept())
                .await
                .is_err()
        );
        drop(live);
        let (_c, io) = pair(sb_h2::STANDBY_LANE).await;
        assert!(
            groups
                .join_with(USER, HOST.into(), port, io, None, true)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn elastic_unknown_ticket_or_bad_lane_cannot_dial() {
        let groups = Groups::elastic();
        let target = TcpListener::bind((HOST, 0)).await.unwrap();
        for i in [1, 2, 3, 4] {
            let (_c, s) = pair(i).await;
            assert!(
                groups
                    .join(
                        USER,
                        HOST.to_owned(),
                        target.local_addr().unwrap().port(),
                        s
                    )
                    .await
                    .is_err()
            );
        }
        assert!(
            timeout(Duration::from_millis(25), target.accept())
                .await
                .is_err()
        );
        assert!(groups.3.as_ref().unwrap().lock().unwrap().is_empty());
    }

    async fn pair(index: u8) -> (DuplexStream, DuplexStream) {
        let (mut client, server) = duplex(1024);
        client.write_all(&[42; 32]).await.unwrap();
        client.write_u8(index).await.unwrap();
        (client, server)
    }

    // Poll once in the current task to choose a deterministic arrival order.
    async fn waiting<F: Future>(mut future: Pin<&mut F>) {
        poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await
    }

    #[tokio::test]
    async fn invalid_mismatched_or_duplicate_lane_cannot_displace_another() {
        let groups = Groups::default();
        let (_client, first) = pair(2).await;
        let mut leader = Box::pin(groups.join(USER, HOST.into(), 80, first));
        waiting(leader.as_mut()).await;
        for (idx, host, port) in [
            (3, HOST, 80),
            (2, HOST, 80),
            (1, HOST, 81),
            (0, "localhost", 80),
        ] {
            let (_peer, io) = pair(idx).await;
            assert!(groups.join(USER, host.into(), port, io).await.is_err());
        }
        let (_peer, io) = pair(2).await;
        let mut other = Box::pin(groups.join(Uuid::from_u128(2), HOST.into(), 80, io));
        waiting(other.as_mut()).await;
        assert_eq!(groups.0.lock().unwrap().len(), 2);
        drop(other);
        let (_peer, io) = pair(1).await;
        let mut follower = Box::pin(groups.join(USER, HOST.into(), 80, io));
        waiting(follower.as_mut()).await;
        drop(leader);
        assert!(follower.await.is_err());
        assert!(groups.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn feedback_ticket_requires_four_matching_lanes_before_target_dial() {
        let listener = TcpListener::bind((HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let groups = Groups::feedback();
        let (_a, a) = pair(0).await;
        let (_b, b) = pair(1).await;
        let (_c, c) = pair(2).await;
        let mut first = Box::pin(groups.join(USER, HOST.into(), port, a));
        let mut second = Box::pin(groups.join(USER, HOST.into(), port, b));
        let mut third = Box::pin(groups.join(USER, HOST.into(), port, c));
        waiting(first.as_mut()).await;
        waiting(second.as_mut()).await;
        waiting(third.as_mut()).await;
        for (idx, host) in [(4, HOST), (3, "localhost"), (1, HOST)] {
            let (_peer, io) = pair(idx).await;
            assert!(groups.join(USER, host.into(), port, io).await.is_err());
        }
        let (_client, io) = pair(3).await;
        let mut other = Box::pin(groups.join(Uuid::from_u128(2), HOST.into(), port, io));
        waiting(other.as_mut()).await;
        assert_eq!(groups.0.lock().unwrap().len(), 2);
        drop(other);
        drop(first);
        assert!(second.await.is_err());
        assert!(third.await.is_err());
        assert!(groups.0.lock().unwrap().is_empty());
        assert!(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn incomplete_group_never_dials_and_cancel_releases_token() {
        let listener = TcpListener::bind((HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let groups = Groups::default();
        let (_a, a) = pair(0).await;
        let (_b, b) = pair(1).await;
        let mut lead = Box::pin(groups.join(USER, HOST.into(), port, a));
        let mut follow = Box::pin(groups.join(USER, HOST.into(), port, b));
        waiting(lead.as_mut()).await;
        waiting(follow.as_mut()).await;
        drop(follow);
        assert!(
            timeout(Duration::from_secs(1), lead)
                .await
                .unwrap()
                .is_err()
        );
        let (_client, io) = duplex(128);
        let err = groups
            .join_lane(
                (USER, [42; 32]),
                HOST.into(),
                port,
                0,
                Box::new(io),
                None,
                Instant::now(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("group timeout"));
        assert!(groups.0.lock().unwrap().is_empty());
        assert!(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn pending_groups_are_bounded_and_cancelled_without_sweep() {
        let groups = Groups::default();
        let mut held = Vec::new();
        for n in 0..=MAX_PENDING {
            let (_client, io) = duplex(128);
            let mut g = Box::pin(groups.join_lane(
                (USER, [n as u8; 32]),
                HOST.into(),
                80,
                0,
                Box::new(io),
                None,
                Instant::now() + JOIN_TIMEOUT,
            ));
            if n < MAX_PENDING {
                waiting(g.as_mut()).await;
                held.push(g);
            } else {
                assert!(
                    g.await
                        .unwrap_err()
                        .to_string()
                        .contains("too many pending")
                );
            }
        }
        drop(held);
        assert!(groups.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn reordered_lanes_share_one_target_and_preserve_half_close() {
        let groups = Groups::default();
        let listener = TcpListener::bind((HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (mut c0, s0) = pair(0).await;
        let (mut c1, s1) = pair(1).await;
        let (mut c2, s2) = pair(2).await;
        let mut lead = Box::pin(groups.join(USER, HOST.into(), port, s2));
        let mut follow = Box::pin(groups.join(USER, HOST.into(), port, s0));
        waiting(lead.as_mut()).await;
        waiting(follow.as_mut()).await;
        let (mut app, bridge) = duplex(1024);
        let client = async {
            for lane in [&mut c0, &mut c1, &mut c2] {
                assert_eq!(lane.read_u8().await.unwrap(), 0xa7);
            }
            let (_extra, extra) = pair(0).await;
            assert!(groups.join(USER, HOST.into(), port, extra).await.is_err());
            sb_h2::fec::run([c0, c1, c2], bridge).await.unwrap();
        };
        let target = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"odd");
            stream.write_all(b"reply after FIN").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let request = async {
            app.write_all(b"odd").await.unwrap();
            app.shutdown().await.unwrap();
            let mut reply = Vec::new();
            app.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply after FIN");
        };
        timeout(Duration::from_secs(5), async {
            let (x, y, z, (), (), ()) = tokio::join!(
                lead,
                follow,
                groups.join(USER, HOST.into(), port, s1),
                client,
                target,
                request,
            );
            x.unwrap();
            y.unwrap();
            z.unwrap();
        })
        .await
        .unwrap();
        assert!(groups.0.lock().unwrap().is_empty());
        assert!(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}
