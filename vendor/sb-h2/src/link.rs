//! Opt-in delivery measurements for ordered XMUX streams. No peer timestamp is
//! used as a local clock. No report grants flow-control credit or triggers a retry.
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
mod stripe;
mod wire;
pub use stripe::{REPAIR, listener_id, offer_repair, repair_offered};
pub use wire::Io;

// Optional, request-local scheduling hint. It never changes framing.
pub(super) const GUARD: &str = "x-sbxhttp-queue";
pub fn request_queue_guard(h: &mut http::HeaderMap) {
    h.insert(GUARD, http::HeaderValue::from_static("1"));
}
pub const HEADER: &str = "x-sbxhttp-link";
pub const VERSION: &str = "1";
pub fn offered(headers: &http::HeaderMap) -> bool {
    super::matches_mode(headers, HEADER, VERSION, true)
}

const MEMORY: Duration = Duration::from_secs(180);
const LIVE: Duration = Duration::from_secs(2);
const EPOCH: Duration = Duration::from_millis(240);
static SERIAL: AtomicU64 = AtomicU64::new(1);
static PATHS: Mutex<Vec<Weak<Scope>>> = Mutex::new(Vec::new());

/// A pool owns this memory. Registry entries are weak, only for the dashboard.
/// Direction zero means client upload, one means client download.
#[derive(Clone)]
pub struct Path(Arc<Scope>);
struct Scope {
    token: Option<[u8; 16]>,
    tag: String,
    epoch: u64,
    edge: bool,
    v6: bool,
    ws: std::sync::atomic::AtomicBool,
    h3: std::sync::atomic::AtomicBool,
    dir: [Mutex<Model>; 2],
    counters: Counters,
}
#[derive(Default)]
struct Counters {
    flows: AtomicU64,
    feedback: AtomicU64,
    reports: AtomicU64,
    skips: AtomicU64,
    early: AtomicU64,
    priority: AtomicU64,
    paced: AtomicU64,
    bursts: AtomicU64,
    peer_paced: AtomicU64,
    repair_sessions: AtomicU64,
    repair_tx: AtomicU64,
    repair_rx: AtomicU64,
    recovered: AtomicU64,
    useful: AtomicU64,
    veto: AtomicU64,
    kernel: AtomicU64,
}
#[derive(Clone, Copy, Default)]
struct Part {
    bytes: u64,
    span_us: u64,
    rising: bool,
    samples: u32,
}
#[derive(Clone, Default)]
struct Round {
    start: Option<Instant>,
    lanes: BTreeMap<u64, Part>,
}
#[derive(Default)]
struct Base {
    ids: Vec<u64>,
    recent: [u64; 2],
    stable: bool,
    rate: u64,
    at: Option<Instant>,
}
#[derive(Default)]
struct Model {
    now: Option<Instant>,
    round: Round,
    base: Base,
    samples: u64,
    rate: u64,
    peak: u64,
    peak_at: Option<Instant>,
    trend: i64,
    reverse: i64,
    total: u64,
    busy: u64,
    votes: i8,
    trial: Option<(u64, usize)>,
    compared: u64,
    shared: u64,
    gain: i64,
    target: Option<(usize, Instant)>,
    last_vote: Option<Instant>,
}
impl Model {
    fn limit(&self, now: Instant) -> Option<usize> {
        self.target.filter(|&(_, t)| now < t).map(|(n, _)| n)
    }
    fn hot(&self, now: Instant) -> bool {
        self.peak >= 4 * 1024 * 1024
            && self
                .peak_at
                .is_some_and(|t| now.saturating_duration_since(t) < MEMORY)
            && self.limit(now).is_none_or(|n| n > 1)
            && (self.trend < 8_000
                || self
                    .now
                    .is_none_or(|t| now.saturating_duration_since(t) > LIVE))
    }
    fn add(
        &mut self,
        now: Instant,
        id: u64,
        n: u64,
        span_us: u64,
        trend: i64,
        reverse: Option<i64>,
        busy: bool,
    ) {
        self.now = Some(now);
        self.samples += 1;
        self.total = self.total.saturating_add(n);
        self.trend = trend;
        if let Some(r) = reverse {
            self.reverse = r;
        }
        if busy {
            self.busy += 1;
        }
        let start = *self.round.start.get_or_insert(now);
        let part = self.round.lanes.entry(id).or_default();
        part.bytes = part.bytes.saturating_add(n);
        part.span_us = part.span_us.saturating_add(span_us);
        part.samples += 1;
        part.rising |= trend >= 6_000;
        let dt = now.saturating_duration_since(start);
        if dt >= EPOCH {
            let round = std::mem::take(&mut self.round);
            self.round.start = Some(now);
            if dt <= Duration::from_millis(800) {
                self.close(now, round, dt.as_micros() as u64);
            } else {
                self.rate = 0;
                self.base = Base::default();
                self.trial = None;
                self.votes = 0;
            }
        }
    }
    // Only compare adjacent, sustained, overlapping sets of physical carriers.
    // A change of many lanes, a finished incumbent or an app-limited burst
    // cannot be evidence for or against a newly opened connection.
    fn close(&mut self, now: Instant, r: Round, us: u64) {
        let rate = |bytes: u64| bytes.saturating_mul(1_000_000) / us.max(1);
        self.rate = rate(r.lanes.values().map(|p| p.bytes).sum());
        // Lost samples during CPU or downstream stalls are not zero-rate
        // data. Do not use a partial window as an expansion baseline.
        if r.lanes.is_empty()
            || r.lanes
                .values()
                .any(|p| p.samples < 2 || p.bytes < 65536 || p.span_us * 3 < us * 2)
        {
            return;
        }
        let rising = r.lanes.values().filter(|p| p.rising).count();
        if rising == 0
            && (self.rate >= self.peak
                || self
                    .peak_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= MEMORY))
        {
            self.peak = self.rate;
            self.peak_at = Some(now);
        }
        let ids: Vec<_> = r.lanes.keys().copied().collect();
        let width = ids.len();
        if self
            .base
            .at
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(2))
            && self.base.stable
            && self.base.ids.len() + 1 == width
            && self.base.ids.iter().all(|i| r.lanes.contains_key(i))
        {
            let Some(&extra) = ids.iter().find(|id| !self.base.ids.contains(id)) else {
                return;
            };
            let lane = rate(r.lanes[&extra].bytes);
            if lane < self.rate / 12 {
                return;
            }
            let delta = self.rate as i64 - self.base.rate as i64;
            // A new socket can borrow bytes from the existing sockets. Discount
            // half of its share and reserve a 5% dead zone for scheduler noise.
            let gain = delta - lane as i64 / 2;
            self.gain = gain;
            self.compared += 1;
            let common = rising >= 2 && delta <= self.base.rate as i64 / 10;
            if common {
                self.shared += 1;
            }
            if self.trial != Some((extra, width))
                || self
                    .last_vote
                    .is_none_or(|t| now.saturating_duration_since(t) > LIVE)
            {
                self.votes = 0;
                self.trial = Some((extra, width));
            }
            self.last_vote = Some(now);
            let noise = (self.base.rate / 20) as i64;
            // Be more conservative about *adding* another lane than about
            // staying undecided. A high share financed by shrinking the
            // original flows is not independent capacity.
            let incumbent = self.rate.saturating_sub(lane);
            let additive = incumbent >= self.base.rate * 3 / 4 && delta * 3 >= lane as i64 * 2;
            let vote = if gain > noise && additive {
                1
            } else if gain < -noise || common {
                -1
            } else {
                0
            };
            self.votes = if self.votes * vote > 0 {
                self.votes + vote
            } else {
                vote
            };
            if self.votes.abs() >= 2 {
                let n = if self.votes > 0 {
                    (width + 1).min(8)
                } else {
                    width - 1
                };
                self.target = Some((
                    n,
                    now + Duration::from_secs(if self.votes > 0 { 6 } else { 4 }),
                ));

                self.votes = 0;
            } else {
                return;
            }
        } else {
            self.trial = None;
            self.votes = 0;
        }
        // A dial concurrent with the last pre-expansion sample can depress
        // that one window. Use three adjacent observations of the same set.
        // Never mix an old network, a different lane set or an idle period.
        let old = if self.base.ids == ids
            && self
                .base
                .at
                .is_some_and(|t| now.saturating_duration_since(t) < LIVE)
        {
            self.base.recent
        } else {
            [0, 0]
        };
        let mut sorted = [self.rate, old[0], old[1]];
        sorted.sort_unstable();
        // At least two nonzero, mutually consistent reference windows.
        let stable = sorted
            .windows(2)
            .any(|pair| pair[0] != 0 && pair[0] * 4 >= pair[1] * 3);
        self.base = Base {
            ids,
            stable,
            recent: [self.rate, old[0]],
            rate: if old[1] == 0 {
                self.rate.max(old[0])
            } else {
                sorted[1]
            },
            at: Some(now),
        };
    }
}
impl Path {
    pub fn client(tag: &str, epoch: u64, edge: bool, v6: bool) -> Self {
        let p = Self::new(tag, epoch, edge, v6);
        let mut paths = PATHS.lock().unwrap();
        paths.retain(|p| p.strong_count() > 0);
        if paths.len() < 256 {
            paths.push(Arc::downgrade(&p.0));
        }
        p
    }
    fn new(tag: &str, epoch: u64, edge: bool, v6: bool) -> Self {
        Self(Arc::new(Scope {
            token: stripe::nonce(),
            tag: tag.into(),
            epoch,
            edge,
            v6,
            ws: Default::default(),
            h3: Default::default(),
            dir: Default::default(),
            counters: Default::default(),
        }))
    }
    pub fn mark_ws(&self) {
        self.0.ws.store(true, Relaxed);
    }
    pub fn mark_h3(&self) {
        self.0.h3.store(true, Relaxed);
    }
    pub fn hot(&self, dir: usize) -> bool {
        self.0.dir[dir].lock().unwrap().hot(Instant::now())
    }
    pub fn width(&self, mask: u8, normal: usize) -> usize {
        let now = Instant::now();
        // Keep one interactive slot in addition to proven bulk capacity.
        let mut width = None;
        for d in 0..2 {
            if mask & (1 << d) == 0 {
                continue;
            }
            let decision = self.0.dir[d].lock().unwrap().limit(now);
            let Some(n) = decision else { return normal };
            width = Some(n.max(width.unwrap_or(0)));
        }
        width.map_or(normal, |n| (n + 1).min(8))
    }
    pub fn lane(&self) -> Lane {
        Lane::new(self.clone(), 0)
    }
}

#[derive(Default)]
struct Signal {
    at: Option<Instant>,
    rate: u64,
    pressure: u8,
    queue: i64,
}
impl Signal {
    fn observe(&mut self, now: Instant, rate: u64, trend: i64) -> bool {
        if self
            .at
            .is_none_or(|t| now.saturating_duration_since(t) > LIVE)
        {
            *self = Self::default()
        }
        let slow = self.rate > 0 && rate <= self.rate + self.rate / 12;
        self.rate = if self.rate == 0 {
            rate
        } else {
            (self.rate * 3 + rate) / 4
        };
        self.queue = (self.queue + trend).clamp(0, 250_000);
        if trend >= 4500 && slow {
            self.pressure = (self.pressure + 1).min(6)
        } else if trend < 1000 || !slow {
            self.pressure = self.pressure.saturating_sub(if trend < 0 { 2 } else { 1 });
        }
        self.at = Some(now);
        self.pressure >= 2 && self.queue >= 10_000
    }
}
#[derive(Clone)]
pub struct Lane(Arc<Carrier>, Option<Arc<stripe::Arm>>, bool);
struct Carrier {
    kernel: stripe::Kernel,
    path: Path,
    id: u64,
    send: usize,
    signal: [Mutex<Signal>; 2],
    fair: Arc<Fair>,
}
struct Fair {
    birth: Instant,
    small: AtomicU64,
    owner: AtomicU64,
    active: AtomicU64,
}
impl Lane {
    fn new(path: Path, send: usize) -> Self {
        Self(
            Arc::new(Carrier {
                kernel: Default::default(),
                path,
                id: SERIAL.fetch_add(1, Relaxed),
                send,
                signal: Default::default(),
                fair: Arc::new(Fair {
                    birth: Instant::now(),
                    small: AtomicU64::new(0),
                    owner: AtomicU64::new(0),
                    active: AtomicU64::new(0),
                }),
            }),
            None,
            false,
        )
    }
    /// The origin never keys bandwidth state by an edge IP or a remote header.
    pub fn server(edge: bool) -> Self {
        Self::new(Path::new("", 0, edge, false), 1)
    }
    /// Keep the request's startup policy local to this stream.
    pub fn client_guard(mut self, on: bool) -> Self {
        self.2 = on;
        self
    }
    // An edge may fan in unrelated users. Share only short-write contention
    // on this particular origin connection, never the rate model or history.
    pub fn edge_session(&self) -> Self {
        let mut fresh = Self::server(true);
        Arc::get_mut(&mut fresh.0).unwrap().fair = self.0.fair.clone();
        fresh
    }
    fn counters(&self) -> &Counters {
        &self.0.path.0.counters
    }
    pub fn early(&self) {
        self.counters().early.fetch_add(1, Relaxed);
    }
    pub fn cost(&self, mask: u8) -> u64 {
        let now = Instant::now();
        let mut cost = 0;
        for d in 0..2 {
            if mask != 0 && mask & (1 << d) == 0 {
                continue;
            }
            let s = self.0.signal[d].lock().unwrap();
            if s.at
                .is_some_and(|t| now.saturating_duration_since(t) < LIVE)
            {
                cost = cost.max(
                    (s.queue as u64 / 4000).min(32)
                        + u64::from(s.pressure) * 4
                        + (65536 * 1000 / s.rate.max(1)).min(32),
                );
            }
        }
        cost
    }
    fn sample(&self, dir: usize, n: u64, tx: u64, rx: u64, reverse: Option<i64>) {
        let now = Instant::now();
        let rate = n.saturating_mul(1_000_000) / rx.max(tx).max(1);
        let trend = rx as i64 - tx as i64;
        let busy = self.0.signal[dir].lock().unwrap().observe(now, rate, trend);
        self.0.path.0.dir[dir]
            .lock()
            .unwrap()
            .add(now, self.0.id, n, rx, trend, reverse, busy);
    }
    fn pressured(&self) -> bool {
        let s = self.0.signal[self.0.send].lock().unwrap();
        s.pressure >= 2
            && s.queue >= 10_000
            && s.at
                .is_some_and(|t| t.elapsed() < Duration::from_millis(350))
    }
}
pub struct Snapshot {
    pub node: String,
    pub edge: bool,
    pub v6: bool,
    pub transport: &'static str,
    pub counters: BTreeMap<&'static str, u64>,
    pub directions: [BTreeMap<&'static str, i64>; 2],
}
pub fn snapshot(epoch: u64) -> Vec<Snapshot> {
    let scopes: Vec<_> = PATHS
        .lock()
        .unwrap()
        .iter()
        .filter_map(Weak::upgrade)
        .filter(|s| s.epoch == epoch)
        .collect();
    let now = Instant::now();
    scopes
        .into_iter()
        .filter(|s| s.counters.flows.load(Relaxed) > 0)
        .map(|s| {
            let c = &s.counters;
            let counters = BTreeMap::from([
                ("flows", c.flows.load(Relaxed)),
                ("received", c.feedback.load(Relaxed)),
                ("sent", c.reports.load(Relaxed)),
                ("skipped", c.skips.load(Relaxed)),
                ("early", c.early.load(Relaxed)),
                ("short", c.priority.load(Relaxed)),
                ("paced", c.paced.load(Relaxed)),
                ("peer_paced", c.peer_paced.load(Relaxed)),
                ("repair_sessions", c.repair_sessions.load(Relaxed)),
                ("xor_sent_bytes", c.repair_tx.load(Relaxed)),
                ("xor_received_bytes", c.repair_rx.load(Relaxed)),
                ("early_bytes", c.recovered.load(Relaxed)),
                ("confirmed_10ms", c.useful.load(Relaxed)),
                ("common_veto", c.veto.load(Relaxed)),
                ("r7_joined", c.kernel.load(Relaxed)),
                ("burst", c.bursts.load(Relaxed)),
            ]);
            let directions = std::array::from_fn(|d| {
                let m = s.dir[d].lock().unwrap();
                let live = m
                    .now
                    .is_some_and(|t| now.saturating_duration_since(t) < LIVE);
                BTreeMap::from([
                    ("samples", m.samples as i64),
                    ("live", live as i64),
                    ("bytes", m.total as i64),
                    (
                        "bps",
                        if live {
                            m.rate.saturating_mul(8) as i64
                        } else {
                            0
                        },
                    ),
                    ("queue_us", m.trend),
                    ("reverse_us", m.reverse),
                    ("pressure", m.busy as i64),
                    ("gain_bps", m.gain * 8),
                    ("comparisons", m.compared as i64),
                    ("common", m.shared as i64),
                    ("hot", m.hot(now) as i64),
                    ("limit", m.limit(now).unwrap_or(0) as i64),
                ])
            });
            let transport = if !s.edge {
                "Direct H2"
            } else if s.ws.load(Relaxed) {
                "CDN WS"
            } else if s.h3.load(Relaxed) {
                "CDN H3"
            } else {
                "CDN H2"
            };
            Snapshot {
                node: s.tag.clone(),
                edge: s.edge,
                v6: s.v6,
                transport,
                counters,
                directions,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
