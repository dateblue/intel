//! A carrier owns exactly one H2 or H3 driver. A separate Session guard
//! follows each GET, its numbered POSTs and the independent ENC handshake.
use super::{JoinHandle, Sender};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{Instant, sleep_until},
};

static H2: AtomicU64 = AtomicU64::new(0);
static WS: AtomicU64 = AtomicU64::new(0);
static H3: AtomicU64 = AtomicU64::new(0);
static REUSE: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicU64 = AtomicU64::new(0);
static SESSIONS: AtomicU64 = AtomicU64::new(0);
static TX: AtomicU64 = AtomicU64::new(0);
static RX: AtomicU64 = AtomicU64::new(0);

pub fn snapshot() -> Vec<(&'static str, u64)> {
    [
        ("h2_opened", &H2),
        ("h3_opened", &H3),
        ("ws_opened", &WS),
        ("reused", &REUSE),
        ("active", &ACTIVE),
        ("sessions", &SESSIONS),
        ("tx", &TX),
        ("rx", &RX),
    ]
    .into_iter()
    .map(|(name, v)| (name, v.load(Relaxed)))
    .collect()
}

struct Lifecycle {
    users: usize,
    total: usize,
    idle: Instant,
    draining: bool,
}
struct State {
    born: Instant,
    life: Mutex<Lifecycle>,
    changed: Notify,
    busy: [AtomicUsize; 2],
}
impl State {
    fn expire(&self, l: &mut Lifecycle) {
        if l.total >= 256
            || self.born.elapsed() >= Duration::from_secs(540)
            || (l.users == 0 && l.idle.elapsed() >= Duration::from_secs(45))
        {
            l.draining = true;
        }
    }
    async fn idle(&self) {
        loop {
            let deadline = {
                let mut l = self.life.lock().unwrap();
                self.expire(&mut l);
                if l.users == 0 && l.draining {
                    return;
                }
                (l.users == 0).then(|| {
                    (l.idle + Duration::from_secs(45)).min(self.born + Duration::from_secs(540))
                })
            };
            match deadline {
                Some(t) => tokio::select! { _=sleep_until(t)=>{}, _=self.changed.notified()=>{} },
                None => self.changed.notified().await,
            }
        }
    }
    fn tick(&self) -> usize {
        (self.born.elapsed().as_millis() as usize).wrapping_add(1)
    }
}

struct Wire {
    tx: Sender,
    driver: JoinHandle<()>,
    state: Arc<State>,
    pooled: bool,
}
impl Drop for Wire {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[derive(Clone)]
pub struct Carrier(Arc<Wire>);
impl Carrier {
    pub(super) fn new(
        tx: Sender,
        run: impl Future<Output = ()> + Send + 'static,
        pooled: bool,
    ) -> Self {
        if pooled {
            match &tx {
                Sender::H2(_, edge) if edge.duplex => &WS,
                Sender::H2(..) => &H2,
                Sender::H3(..) => &H3,
            }
            .fetch_add(1, Relaxed);
        }
        let state = Arc::new(State {
            born: Instant::now(),
            life: Mutex::new(Lifecycle {
                users: 0,
                total: 0,
                idle: Instant::now(),
                draining: false,
            }),
            changed: Notify::new(),
            busy: Default::default(),
        });
        let timer = state.clone();
        let driver = tokio::spawn(async move {
            tokio::select! { _=run=>{}, _=timer.idle()=>{} }
        });
        Self(Arc::new(Wire {
            tx,
            driver,
            state,
            pooled,
        }))
    }
    // Reserve room for one long GET and up to eight upload POSTs per user.
    // Some edges advertise very small SETTINGS_MAX_CONCURRENT_STREAMS.
    fn capacity(&self) -> usize {
        match &self.0.tx {
            Sender::H2(tx, edge) => {
                let per_user = if edge.duplex { 1 } else { 9 };
                (tx.current_max_send_streams() / per_user).clamp(1, 4)
            }
            Sender::H3(..) => 4,
        }
    }
    pub fn ws(&self) -> bool {
        matches!(&self.0.tx, Sender::H2(_, e) if e.duplex)
    }
    pub fn h3(&self) -> bool {
        matches!(&self.0.tx, Sender::H3(..))
    }
    pub fn reusable(&self) -> bool {
        let state = &self.0.state;
        let mut l = state.life.lock().unwrap();
        state.expire(&mut l);
        !self.0.driver.is_finished() && !l.draining && l.users < self.capacity()
    }
    pub fn retire(&self) {
        self.0.state.life.lock().unwrap().draining = true;
        self.0.state.changed.notify_one();
    }
    pub fn bulk_mask(&self) -> u8 {
        let s = &self.0.state;
        let now = s.tick();
        let busy = |i: usize| {
            let t = s.busy[i].load(Relaxed);
            u8::from(t != 0 && now.wrapping_sub(t) < 750)
        };
        busy(0) | (busy(1) << 1)
    }
    pub(super) fn begin(&self) -> anyhow::Result<(Sender, Session)> {
        let s = &self.0.state;
        let mut l = s.life.lock().unwrap();
        s.expire(&mut l);
        anyhow::ensure!(
            !self.0.driver.is_finished() && !l.draining && l.users < self.capacity(),
            "CDN carrier unavailable"
        );
        let reused = l.total != 0;
        l.total += 1;
        l.users += 1;
        if self.0.pooled {
            ACTIVE.fetch_add(1, Relaxed);
        }
        if l.users == 1 {
            s.changed.notify_one();
        }
        Ok((
            self.0.tx.clone(),
            Session {
                wire: self.clone(),
                bytes: [0; 2],
                reused,
            },
        ))
    }
}

pub(super) struct Session {
    wire: Carrier,
    bytes: [usize; 2],
    reused: bool,
}
impl Session {
    pub(super) fn ready(&self) {
        if self.wire.0.pooled {
            SESSIONS.fetch_add(1, Relaxed);
            if self.reused {
                REUSE.fetch_add(1, Relaxed);
            }
        }
    }
    pub(super) fn account(&mut self, dir: usize, n: usize) {
        if n == 0 || !self.wire.0.pooled {
            return;
        }
        (if dir == 0 { &TX } else { &RX }).fetch_add(n as u64, Relaxed);
        let old = self.bytes[dir];
        let new = old.saturating_add(n);
        self.bytes[dir] = new;
        if new >= 64 * 1024 && old >> 16 != new >> 16 {
            let state = &self.wire.0.state;
            state.busy[dir].store(state.tick(), Relaxed);
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if self.wire.0.pooled {
            ACTIVE.fetch_sub(1, Relaxed);
        }
        let s = &self.wire.0.state;
        let mut l = s.life.lock().unwrap();
        l.users -= 1;
        if l.users == 0 {
            for b in &s.busy {
                b.store(0, Relaxed);
            }
            l.idle = Instant::now();
            s.changed.notify_one();
        }
    }
}
