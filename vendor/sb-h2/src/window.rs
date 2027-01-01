//! One lease per physical connection. Automatic windows start at 4 MiB. A sustained
//! transfer can grow twice, without a new connection or a background timer.
use super::{Arc, AtomicUsize, Duration, Instant, MIB, Ordering};
use std::sync::Mutex;
use tokio::sync::watch;

pub const BASE_WINDOW: u32 = 4 << 20;
const BASE: usize = BASE_WINDOW as usize;
const MAX: usize = 16 * MIB;
const EXTRA: usize = 24 * MIB;
const FRESH: Duration = Duration::from_secs(120);

static LINK: AtomicUsize = AtomicUsize::new(0);

/// Forget previous-link download hints without cancelling in-flight transfers.
pub fn network_changed() {
    LINK.fetch_add(1, Ordering::AcqRel);
}

pub(super) fn generation() -> usize { LINK.load(Ordering::Acquire) }

// Per-outbound cap, including across peer IPs. Entries carry no user
// destinations. Each level expires independently even during overlapping dials.
#[derive(Clone, Debug, Default)]
pub struct Hint(Arc<Mutex<Vec<Level>>>, pub(super) Arc<AtomicUsize>, Option<Path>);

#[derive(Clone, Copy, Debug)]
struct Path {
    peer: std::net::SocketAddr,
    setup: Duration,
}

#[derive(Clone, Copy, Debug)]
struct Level {
    link: usize,
    path: Option<Path>,
    n: usize,
    at: Instant,
}

fn same_peer(a: Option<Path>, b: Option<Path>) -> bool {
    a.map(|p|p.peer) == b.map(|p|p.peer)
}

fn compatible(a: Option<Path>, b: Option<Path>) -> bool {
    if !same_peer(a,b) { return false; }
    let (Some(a), Some(b)) = (a,b) else { return true };
    // Setup includes TCP and authenticated outer TLS, not the site's TTFB.
    // Small timer/scheduling differences are common on short local links.
    let lo = a.setup.min(b.setup);
    let hi = a.setup.max(b.setup);
    hi <= lo.saturating_mul(2).saturating_add(Duration::from_millis(30))
}

#[derive(Default)]
struct Delivery {
    raw_sample: usize,
    baseline_ms: usize,
    since: Option<Instant>,
    bytes: usize,
    best_rate: usize,
    rate: usize,
    hold: Option<Instant>,
    last_save: Option<Instant>,
}

impl Delivery {
    fn pause(&mut self, now: Instant, span: Duration) {
        let until = now + span.clamp(Duration::from_millis(600), Duration::from_secs(3));
        self.hold = Some(self.hold.map_or(until, |old|old.max(until)));
    }

    fn record(&mut self, len: usize, now: Instant) {
        let start = *self.since.get_or_insert(now);
        let elapsed = now.saturating_duration_since(start);
        self.bytes = self.bytes.saturating_add(len);
        if elapsed < Duration::from_millis(250) { return; }
        // Bytes/ms. Age out an old peak, and never punish a fresh burst
        // for the idle time between two independent responses.
        if elapsed > Duration::from_secs(3) {
            self.best_rate = 0;
            self.rate = 0;
        } else {
            self.rate = self.bytes / elapsed.as_millis() as usize;
            self.best_rate = self.rate.max(self.best_rate - self.best_rate/8);
        }
        self.since = Some(now);
        self.bytes = 0;
    }

    fn delay_step(&mut self, sample: usize) -> bool {
        if sample == 0 || self.raw_sample == sample { return false; }
        self.raw_sample = sample;
        let ms = sample & 2047;
        let old = self.baseline_ms;
        let jump = old != 0 && ms > 2*old + 20;
        // Rebase gradually. A permanently longer route must be able to grow.
        self.baseline_ms = if old == 0 || ms < old { ms } else { old + (ms-old).div_ceil(4) };
        jump
    }

    fn slowing(&self) -> bool {
        self.best_rate > 0 && self.rate.saturating_mul(4) < self.best_rate.saturating_mul(3)
    }
}

pub(super) struct Lease {
    owner: Hint,
    pub(super) n: usize,
    at: Instant,
    span: Duration,
    bytes: usize,
    sample_bytes: usize,
    sampled_at: Option<Instant>,
    next: Option<watch::Sender<Resize>>,
    automatic: bool,
    requested: bool,
    download: bool,
    cache: bool,
    generation: usize,
    delivery: Delivery,
}

// Keep both values in the existing channel. The reader may request a
// larger window, but only the h2 driver can commit it.
struct Resize {
    wanted: u32,
    applied: AtomicUsize,
    owner: Hint,
    download_link: Option<usize>,
}

/// Only the h2 connection owner sends SETTINGS. Fixed windows have no
/// channel. A closed channel stays pending until the driver itself stops.
#[derive(Default)]
pub struct WindowUpdates(Option<watch::Receiver<Resize>>);

impl WindowUpdates {
    pub async fn next(&mut self) -> u32 {
        if let Some(rx) = self.0.as_mut() {
            if rx.changed().await.is_ok() {
                return rx.borrow_and_update().wanted;
            }
            self.0 = None;
        }
        std::future::pending().await
    }

    /// The callback queues both h2 limits. Outstanding SETTINGS can make
    /// this fail. Return the reservation immediately and keep the last hint.
    pub fn apply(&mut self, size: u32, resize: impl FnOnce(u32) -> bool) -> bool {
        let Some(rx) = &self.0 else { return false };
        let step = rx.borrow();
        let current = step.applied.load(Ordering::Acquire);
        let target = size as usize;
        if current == 0 || size != step.wanted || target != 2 * current || target > MAX
            || !step.owner.claim(target - current)
        {
            return false;
        }
        if !resize(size) {
            step.owner.1.fetch_sub(target - current, Ordering::AcqRel);
            return false;
        }
        step.applied.store(target, Ordering::Release);
        // A successful SETTINGS operation alone does not prove that
        // 16 MiB can be used. Confirm that level in the reader instead.
        if let Some(link) = step.download_link && target < MAX {
            step.owner.remember(target, Instant::now(), link);
        }
        true
    }
}

impl Hint {
    /// A lightweight scoped handle. History and the credit budget remain shared.
    pub fn for_peer(&self, peer: std::net::SocketAddr, setup: Duration) -> Self {
        Self(self.0.clone(), self.1.clone(), Some(Path {peer, setup}))
    }

    pub(super) fn remember(&self, n: usize, at: Instant, link: usize) {
        let mut records = self.0.lock().unwrap();
        if generation() != link { return; }
        records.retain(|v| v.link == link && at.saturating_duration_since(v.at) < FRESH
            && !(v.n == n && same_peer(self.2,v.path)));
        if records.len() >= 16 { records.remove(0); }
        records.push(Level {link, n, at, path:self.2});
    }

    fn cool(&self, link: usize) {
        self.0.lock().unwrap().retain(|v| v.link != link || !same_peer(v.path,self.2));
    }

    fn claim(&self, extra: usize) -> bool {
        self.1.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            let total = current.checked_add(extra)?;
            (total <= EXTRA).then_some(total)
        }).is_ok()
    }

    pub(super) fn reserve(&self, fixed: usize) -> Lease {
        let generation = generation();
        let mut n = fixed;
        if fixed == 0 {
            let now = Instant::now();
            n = self.0.lock().unwrap().iter()
                .filter(|v| v.link == generation && now.saturating_duration_since(v.at) < FRESH
                    && compatible(self.2, v.path))
                .map(|v| v.n).max().unwrap_or(BASE);
            if n > BASE && !self.claim(n - BASE) { n = BASE; }
        }
        Lease {
            owner: self.clone(), n, at: Instant::now(), bytes: 0, sample_bytes: 0, sampled_at: None,
            span: Duration::from_secs(3), next: None,
            automatic: fixed == 0, requested: false, download: true, cache: true, generation, delivery: Delivery::default(),
        }
    }

    pub(super) fn upload(&self) -> Lease {
        self.fresh(false)
    }

    fn fresh(&self, download: bool) -> Lease {
        Lease {
            owner: self.clone(), n: BASE, at: Instant::now(), bytes: 0, sample_bytes: 0, sampled_at: None,
            span: Duration::from_secs(4), next: None,
            automatic: true, requested: false, download, cache: false, generation: generation(), delivery: Delivery::default(),
        }
    }
}

impl Lease {
    pub(super) fn updates(&mut self) -> WindowUpdates {
        if !self.automatic || self.n >= MAX || self.next.is_some() {
            return WindowUpdates::default();
        }
        let (tx, rx) = watch::channel(Resize {
            wanted: self.n as u32,
            applied: AtomicUsize::new(self.n),
            owner: self.owner.clone(),
            download_link: self.cache.then_some(self.generation),
        });
        self.next = Some(tx);
        WindowUpdates(Some(rx))
    }

    pub(super) fn start(&mut self) {
        // Header latency is only a rough signal. Clamp it and count useful
        // bytes separately. A slow TLS negotiation alone never grants memory.
        self.span = self.at.elapsed().saturating_mul(4)
            .clamp(Duration::from_millis(600), Duration::from_secs(5));
        self.at = Instant::now();
    }

    /// Only active, automatically sized downloads request RTT observations.
    /// A request consumes the byte allowance even if the driver is busy.
    pub(super) fn observe(&mut self, len: usize, now: Instant, link: &super::Progress) {
        if !self.download || !self.automatic || len == 0 { return; }
        self.track(len, now, link.sample_ms.load(Ordering::Relaxed),
            link.observation.load(Ordering::Relaxed));
        let growing = self.next.is_some() && self.n < MAX;
        if !growing && !link.fast { return; }
        self.sample_bytes = self.sample_bytes.saturating_add(len);
        if self.sample_bytes < BASE / 2 { return; }
        let spacing = Duration::from_secs(if growing { 3 } else { 15 });
        if self.sampled_at.is_some_and(|t| now.saturating_duration_since(t) < spacing) {
            return;
        }
        self.sample_bytes = 0;
        self.sampled_at = Some(now);
        link.measure.notify_one();
    }

    fn track(&mut self, len: usize, now: Instant, ms: usize, raw: usize) {
        self.delivery.record(len, now);
        if ms != 0 {
            self.span = Duration::from_millis((ms * 4).clamp(600, 5000) as u64);
        }
        if self.delivery.delay_step(raw) {
            // Do not turn a queue spike into permission for more queued bytes.
            // A slow but steady long route can earn the next step after this pause.
            self.bytes = 0;
            self.delivery.pause(now, self.span);
            if self.cache && self.delivery.slowing() {
                self.owner.cool(self.generation);
            }
        }
    }

    pub(super) fn reader_blocked(&mut self, now: Instant) {
        if !self.automatic || !self.download { return; }
        self.bytes = 0;
        self.delivery.pause(now, self.span);
    }

    pub(super) fn account(&mut self, len: usize) {
        self.account_at(len, None);
    }

    pub(super) fn account_at(&mut self, len: usize, now: Option<Instant>) {
        if !self.automatic || len == 0 { return; }
        let now = now.unwrap_or_else(Instant::now);
        if self.delivery.hold.is_some_and(|until|now < until) {
            self.bytes = 0;
            return;
        }
        if self.bytes == 0 || now.saturating_duration_since(self.at) > self.span {
            self.at = now;
            self.bytes = 0;
        }
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes < 2 * self.n { return; }
        if self.n == MAX {
            self.bytes = 0;
            if self.cache && !self.delivery.slowing()
                && self.delivery.last_save.is_none_or(|last|now.saturating_duration_since(last) >= Duration::from_secs(20)) {
                self.owner.remember(MAX, now, self.generation);
                self.delivery.last_save = Some(now);
            }
            return;
        }
        // Synchronize only at a growth threshold, never for each DATA frame.
        if let Some(tx) = &self.next {
            tx.send_if_modified(|step| {
                self.n = *step.applied.get_mut();
                if self.n >= MAX {
                    self.bytes = 0;
                    return false;
                }
                if self.bytes < 2 * self.n { return false; }
                if self.download && self.delivery.slowing() && self.delivery.raw_sample != 0
                    && self.delivery.raw_sample & 2047 > self.delivery.baseline_ms * 3 / 2 + 20 {
                    self.bytes = 0;
                    return false;
                }
                self.bytes = 0;
                self.requested = true;
                step.wanted = (2 * self.n) as u32;
                true
            });
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.requested && let Some(tx) = &self.next {
            // Serialize with apply(), including an update racing teardown.
            // A queued event observed after this point cannot reserve again.
            tx.send_if_modified(|step| {
                self.n = std::mem::take(step.applied.get_mut());
                false
            });
        }
        if self.automatic && self.n > BASE {
            self.owner.1.fetch_sub(self.n - BASE, Ordering::AcqRel);
        }
    }
}

/// A CDN carrier gets the same growth thresholds and budget as a direct
/// connection. Idle or changing edges cannot inherit a previous edge's size.
/// Unlike pooled direct connections the edge has no stable end-to-end RTT.
#[derive(Clone)]
pub struct EdgeWindow(Arc<Mutex<EdgeState>>);

struct EdgeState {
    lease: Lease,
    seq: usize,
    observation: usize,
    next_sample: Instant,
}

impl EdgeWindow {
    pub fn new(hint: &Hint) -> (Self, WindowUpdates) {
        let mut lease = hint.fresh(true);
        let updates = lease.updates();
        lease.start();
        (Self(Arc::new(Mutex::new(EdgeState {
            lease, seq: 0, observation: 0, next_sample: Instant::now(),
        }))), updates)
    }

    /// One sample per H2 GET or, on H3, a smoothed QUIC RTT at a bounded rate.
    pub fn sample(&self, elapsed: Duration) {
        let mut s = self.0.lock().unwrap();
        let now = Instant::now();
        if now < s.next_sample || elapsed.is_zero() { return; }
        s.next_sample = now + Duration::from_millis(100);
        s.seq = s.seq.wrapping_add(1);
        s.observation = (s.seq << 11) | elapsed.as_millis().clamp(1, 1250) as usize;
    }

    /// Account after the consumer accepts DATA. A blocked application must
    /// not earn receive credit by waking up and emptying a local buffer.
    pub fn delivered(&self, len: usize, blocked: bool) {
        if len == 0 { return; }
        let now = Instant::now();
        let mut s = self.0.lock().unwrap();
        if blocked { s.lease.reader_blocked(now); }
        let raw = s.observation;
        s.lease.track(len, now, raw & 2047, raw);
        s.lease.account_at(len, Some(now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn request(sizes: &mut WindowUpdates, expected: usize) -> u32 {
        let n = tokio::time::timeout(Duration::from_secs(1), sizes.next()).await.unwrap();
        assert_eq!(n as usize, expected);
        n
    }

    #[tokio::test]
    async fn edges_use_one_budget_and_no_cross_edge_hint() {
        let h = Hint::default();
        let mut live = Vec::new();
        for _ in 0..2 {
            let (w, mut updates) = EdgeWindow::new(&h);
            assert_eq!(w.0.lock().unwrap().lease.n, BASE);
            let peer = w.clone();
            w.delivered(BASE, false);
            peer.delivered(BASE, false);
            let n = request(&mut updates, 2 * BASE).await;
            assert!(!updates.apply(n, |_| false));
            w.delivered(2 * BASE, false);
            let n = request(&mut updates, 2 * BASE).await;
            assert!(updates.apply(n, |_| true));
            w.delivered(4 * BASE, false);
            let n = request(&mut updates, MAX).await;
            assert!(updates.apply(n, |_| true));
            w.delivered(2 * MAX, false);
            assert_eq!(w.0.lock().unwrap().lease.n, MAX);
            assert!(!updates.0.as_ref().unwrap().has_changed().unwrap());
            live.push(w);
        }
        assert_eq!(h.1.load(Ordering::Acquire), EXTRA);
        let (last, mut pending) = EdgeWindow::new(&h);
        last.delivered(2 * BASE, false);
        let n = request(&mut pending, 2 * BASE).await;
        assert!(!pending.apply(n, |_| panic!("exceeded budget")));
        drop(live);
        assert_eq!(h.1.load(Ordering::Acquire), 0);
        assert!(h.0.lock().unwrap().is_empty());
        last.delivered(2 * BASE, false);
        let n = request(&mut pending, 2 * BASE).await;
        drop(last);
        assert!(!pending.apply(n, |_| panic!("late resize")));
    }

    #[test]
    fn edge_read_stall_and_delay_spike_freeze_growth() {
        let h = Hint::default();
        let (w, updates) = EdgeWindow::new(&h);
        w.delivered(MAX, true);
        assert!(!updates.0.unwrap().has_changed().unwrap());
        let (w, updates) = EdgeWindow::new(&h);
        w.sample(Duration::from_millis(35));
        w.delivered(BASE, false);
        w.0.lock().unwrap().next_sample = Instant::now();
        w.sample(Duration::from_millis(350));
        w.delivered(MAX, false);
        assert!(!updates.0.unwrap().has_changed().unwrap());
    }

    #[tokio::test]
    async fn delayed_path_resamples_without_granting_credit_for_delay_alone() {
        let h = Hint::default();
        let mut lease = h.reserve(0);
        let mut updates = lease.updates();
        let progress = super::super::Progress::new(false);
        let t = Instant::now();
        lease.start();
        progress.sampled(Duration::from_millis(40));
        lease.observe(BASE, t, &progress);
        assert_eq!(lease.span, Duration::from_millis(600));
        lease.account_at(BASE, Some(t));
        assert_eq!(lease.sampled_at, Some(t));
        let slow = t + Duration::from_millis(800);
        progress.sampled(Duration::from_millis(800));
        lease.observe(BASE, slow, &progress);
        assert_eq!(lease.span, Duration::from_millis(3200));
        assert_eq!(lease.sampled_at, Some(t));
        assert!(!lease.requested);
        lease.account_at(BASE, Some(slow));
        assert!(!lease.requested, "a sudden delay must not justify growth");
        lease.account_at(2*BASE, Some(slow + Duration::from_secs(3)));
        let size = request(&mut updates, 2 * BASE).await;
        assert!(updates.apply(size, |_| true));
        assert_eq!(h.1.load(Ordering::Acquire), BASE);
        progress.sampled(Duration::from_millis(20));
        lease.observe(BASE, t + Duration::from_secs(4), &progress);
        assert_eq!(lease.span, Duration::from_millis(1640));
        progress.sampled(Duration::from_secs(10));
        lease.observe(1, t + Duration::from_secs(5), &progress);
        assert_eq!(lease.span, Duration::from_secs(5));
        drop(lease);
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }

    #[test]
    fn steady_small_flows_and_nonadaptive_windows_do_not_probe() {
        let h = Hint::default();
        let progress = super::super::Progress::new(false);
        let now = Instant::now();
        for mut l in [h.reserve(MIB), h.upload()] {
            let _updates = l.updates();
            let old = l.span;
            progress.sampled(Duration::from_millis(900));
            l.observe(8 * MIB, now, &progress);
            assert_eq!(l.sampled_at, None);
            assert_eq!(l.span, old);
        }
        let mut l = h.reserve(0);
        let _updates = l.updates();
        l.observe(MIB, now, &progress);
        assert_eq!(l.sampled_at, None);
    }

    #[test]
    fn fast_sampling_slows_at_the_window_ceiling() {
        let h = Hint::default();
        let now = Instant::now();
        let fast = super::super::Progress::new(true);
        let normal = super::super::Progress::new(false);
        h.remember(MAX, now, generation());
        let mut l = h.reserve(0);
        let _sizes = l.updates();
        assert_eq!(l.n, MAX);
        l.observe(BASE, now, &normal);
        assert!(l.sampled_at.is_none());
        l.observe(BASE, now, &fast);
        l.observe(BASE, now + Duration::from_secs(14), &fast);
        assert_eq!(l.sampled_at, Some(now));
        let next = now + Duration::from_secs(15);
        l.observe(BASE, next, &fast);
        assert_eq!(l.sampled_at, Some(next));
        drop(l);
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn refused_settings_recover_without_false_hints_or_leaked_credit() {
        let h = Hint::default();
        let mut l = h.reserve(0);
        let mut sizes = l.updates();
        l.account(2 * BASE);
        let n = request(&mut sizes, 2 * BASE).await;
        assert_eq!(h.1.load(Ordering::Acquire), 0);
        assert!(!sizes.apply(n, |_| false));
        assert_eq!(h.1.load(Ordering::Acquire), 0);
        assert_eq!(h.reserve(0).n, BASE);
        l.account(2 * BASE);
        let n = request(&mut sizes, 2 * BASE).await;
        assert!(sizes.apply(n, |_| true));
        assert!(!sizes.apply(n, |_| panic!("duplicate")));
        assert_eq!(h.reserve(0).n, 2 * BASE);
        l.account(4 * BASE);
        let n = request(&mut sizes, MAX).await;
        assert!(!sizes.apply(n, |_| false));
        assert_eq!(h.reserve(0).n, 2 * BASE);
        assert_eq!(h.1.load(Ordering::Acquire), BASE);
        drop(l);
        assert!(!sizes.apply(n, |_| panic!("closed")));
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn active_growth_and_listener_budget() {
        let h = Hint::default();
        let mut a = h.upload();
        let mut b = h.upload();
        let mut c = h.upload();
        for lease in [&mut a, &mut b] {
            let mut sizes = lease.updates();
            lease.account(2 * BASE - 1);
            assert_eq!(lease.n, BASE);
            lease.account(1);
            let n = request(&mut sizes, 2 * BASE).await;
            assert!(sizes.apply(n, |_| true));
            lease.account(4 * BASE);
            let n = request(&mut sizes, MAX).await;
            assert!(sizes.apply(n, |_| true));
        }
        let mut sizes = c.updates();
        c.account(2 * BASE);
        let n = request(&mut sizes, 2 * BASE).await;
        assert_eq!(h.1.load(Ordering::Acquire), EXTRA);
        assert!(!sizes.apply(n, |_| panic!("over budget")));
        assert!(h.0.lock().unwrap().is_empty());
        drop(a);
        c.account(2 * BASE);
        let n = request(&mut sizes, 2 * BASE).await;
        assert!(sizes.apply(n, |_| true));
        drop((b, c));
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn old_link_cannot_enlarge_a_new_connection() {
        let h = Hint::default();
        let stale = generation().wrapping_sub(1);
        h.remember(MAX, Instant::now(), stale);
        let mut old = h.reserve(0);
        assert_eq!(old.n, BASE);
        old.generation = stale;
        let mut sizes = old.updates();
        old.account(2 * BASE);
        let n = request(&mut sizes, 2 * BASE).await;
        assert!(sizes.apply(n, |_| true));
        assert_eq!(h.reserve(0).n, BASE);
    }

    #[tokio::test]
    async fn old_samples_and_explicit_limits() {
        let h = Hint::default();
        let mut fixed = h.reserve(8 * MIB);
        assert!(fixed.updates().0.is_none());
        fixed.account(128 * MIB);
        assert_eq!(fixed.n, 8 * MIB);
        let mut l = h.reserve(0);
        l.at = Instant::now() - Duration::from_millis(800);
        l.start();
        assert!(l.span >= Duration::from_secs(3));
        let mut sizes = l.updates();
        l.account(BASE);
        l.at = Instant::now() - Duration::from_secs(10);
        l.account(BASE);
        assert_eq!(l.n, BASE);
        l.account(BASE);
        let n = request(&mut sizes, 2 * BASE).await;
        assert!(sizes.apply(n, |_| true));
        assert_eq!(h.reserve(0).n, 2 * BASE);
        drop((l, fixed));
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }

    #[test]
    fn separate_history_for_peers_and_levels_shares_one_budget() {
        let root = Hint::default();
        let scoped = |ip: &str, ms| root.for_peer(ip.parse().unwrap(), Duration::from_millis(ms));
        let a = scoped("127.0.0.1:443", 50);
        let b = scoped("[::1]:443", 50);
        let now = Instant::now();
        a.remember(MAX, now - FRESH, generation());
        a.remember(2 * BASE, now, generation());
        assert_eq!(a.reserve(0).n, 2 * BASE);
        assert_eq!(b.reserve(0).n, BASE);
        assert_eq!(scoped("127.0.0.1:444", 50).reserve(0).n, BASE);
        assert_eq!(scoped("127.0.0.1:443", 220).reserve(0).n, BASE);
        a.remember(MAX, now, generation());
        b.remember(MAX, now, generation());
        let loans = (a.reserve(0), b.reserve(0));
        assert_eq!(root.1.load(Ordering::Acquire), EXTRA);
        assert_eq!(a.reserve(0).n, BASE);
        drop(loans);
        assert_eq!(root.1.load(Ordering::Acquire), 0);
    }

    #[test]
    fn delay_jump_needs_weaker_delivery_to_forget_a_peer() {
        let h = Hint::default();
        let link = super::super::Progress::new(true);
        let now = Instant::now();
        h.remember(2 * BASE, now, generation());
        let mut lease = h.reserve(0);
        let _sizes = lease.updates();
        link.sampled(Duration::from_millis(45));
        lease.observe(BASE, now, &link);
        let delta = Duration::from_millis(300);
        link.sampled(Duration::from_millis(170));
        lease.observe(BASE, now + delta, &link);
        assert!(lease.delivery.hold.is_some());
        assert_eq!(h.reserve(0).n, 2 * BASE);
        link.sampled(Duration::from_millis(420));
        lease.observe(1024, now + 2 * delta, &link);
        assert!(lease.delivery.slowing());
        assert_eq!(h.reserve(0).n, BASE);
        for i in 3..=9 {
            link.sampled(Duration::from_millis(420));
            lease.observe(BASE, now + i * delta, &link);
        }
        assert!(!lease.delivery.slowing());
        assert!(lease.delivery.baseline_ms > 300);
        assert!(!lease.delivery.delay_step(link.observation.load(Ordering::Relaxed)));
    }

    #[tokio::test]
    async fn local_backpressure_pauses_growth_then_relearns_only_used_ceiling() {
        let h = Hint::default();
        let mut l = h.reserve(0);
        let mut updates = l.updates();
        let start = Instant::now();
        l.reader_blocked(start);
        l.account_at(2 * BASE, Some(start));
        assert!(!l.requested);
        let t = start + Duration::from_secs(4);
        for n in [2 * BASE, MAX] {
            l.account_at(n, Some(t));
            let got = request(&mut updates, n).await;
            assert!(updates.apply(got, |_| true));
        }
        assert_eq!(h.reserve(0).n, 2 * BASE);
        l.account_at(MAX, Some(t));
        assert_eq!(h.reserve(0).n, 2 * BASE);
        l.account_at(2 * MAX, Some(t));
        assert_eq!(h.reserve(0).n, MAX);
        drop(l);
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }
}
