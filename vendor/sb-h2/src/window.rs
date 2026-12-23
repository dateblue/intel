//! One stream on each connection. Automatic windows start small. A sustained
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

#[derive(Clone, Debug, Default)]
pub struct Hint(pub(super) Arc<Mutex<Option<(usize, Instant, usize)>>>, pub(super) Arc<AtomicUsize>);

pub(super) struct Lease {
    owner: Hint,
    pub(super) n: usize,
    at: Instant,
    span: Duration,
    bytes: usize,
    next: Option<watch::Sender<Resize>>,
    automatic: bool,
    requested: bool,
    download: bool,
    generation: usize,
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
        if let Some(link) = step.download_link {
            let mut hint = step.owner.0.lock().unwrap();
            if link == generation() {
                let old = hint.filter(|&(_, when, g)| g == link && when.elapsed() < FRESH)
                    .map_or(0, |v| v.0);
                *hint = Some((old.max(target), Instant::now(), link));
            }
        }
        true
    }
}

impl Hint {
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
            n = self.0.lock().unwrap()
                .filter(|&(_, when, link)| link == generation && when.elapsed() < FRESH)
                .map_or(BASE, |(size, _, _)| size);
            if n > BASE && !self.claim(n - BASE) { n = BASE; }
        }
        Lease {
            owner: self.clone(), n, at: Instant::now(), bytes: 0,
            span: Duration::from_secs(3), next: None,
            automatic: fixed == 0, requested: false, download: true, generation,
        }
    }

    pub(super) fn upload(&self) -> Lease {
        // Server SETTINGS always start at BASE, independently of clients.
        Lease {
            owner: self.clone(), n: BASE, at: Instant::now(), bytes: 0,
            span: Duration::from_secs(4), next: None,
            automatic: true, requested: false, download: false, generation: generation(),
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
            download_link: self.download.then_some(self.generation),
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

    pub(super) fn account(&mut self, len: usize) {
        self.account_at(len, None);
    }

    pub(super) fn account_at(&mut self, len: usize, now: Option<Instant>) {
        if self.next.is_none() || self.n >= MAX || len == 0 { return; }
        let now = now.unwrap_or_else(Instant::now);
        if self.bytes == 0 || now.duration_since(self.at) > self.span {
            self.at = now;
            self.bytes = 0;
        }
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes < 2 * self.n { return; }
        // Synchronize only at a growth threshold, never for each DATA frame.
        if let Some(tx) = &self.next {
            tx.send_if_modified(|step| {
                self.n = *step.applied.get_mut();
                if self.n >= MAX || self.bytes < 2 * self.n { return false; }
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

#[cfg(test)]
mod tests {
    use super::*;

    async fn request(sizes: &mut WindowUpdates, expected: usize) -> u32 {
        let n = tokio::time::timeout(Duration::from_secs(1), sizes.next()).await.unwrap();
        assert_eq!(n as usize, expected);
        n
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
        assert!(h.0.lock().unwrap().is_none());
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
        *h.0.lock().unwrap() = Some((MAX, Instant::now(), stale));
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
}
