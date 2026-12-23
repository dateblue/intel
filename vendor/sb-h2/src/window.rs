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
    next: Option<watch::Sender<u32>>,
    automatic: bool,
    download: bool,
    generation: usize,
}

/// Only the h2 connection owner sends SETTINGS. Fixed windows have no
/// channel. A closed channel stays pending until the driver itself stops.
#[derive(Default)]
pub struct WindowUpdates(Option<watch::Receiver<u32>>);

impl WindowUpdates {
    pub async fn next(&mut self) -> u32 {
        if let Some(rx) = self.0.as_mut() {
            if rx.changed().await.is_ok() {
                return *rx.borrow_and_update();
            }
            self.0 = None;
        }
        std::future::pending().await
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
            automatic: fixed == 0, download: true, generation,
        }
    }

    pub(super) fn upload(&self) -> Lease {
        // Server SETTINGS always start at BASE, independently of clients.
        Lease {
            owner: self.clone(), n: BASE, at: Instant::now(), bytes: 0,
            span: Duration::from_secs(4), next: None,
            automatic: true, download: false, generation: generation(),
        }
    }
}

impl Lease {
    pub(super) fn updates(&mut self) -> WindowUpdates {
        if !self.automatic || self.n >= MAX { return WindowUpdates::default(); }
        let (tx, rx) = watch::channel(self.n as u32);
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
        if self.next.is_none() || len == 0 { return; }
        let now = Instant::now();
        if self.bytes == 0 || now.duration_since(self.at) > self.span {
            self.at = now;
            self.bytes = 0;
        }
        self.bytes = self.bytes.saturating_add(len);
        if self.bytes < 2 * self.n { return; }
        self.bytes = 0;
        let target = (2 * self.n).min(MAX);
        if !self.owner.claim(target - self.n) { return; }
        self.n = target;
        if let Some(tx) = &self.next {
            tx.send_replace(target as u32);
        }
        if self.download {
            let mut hint = self.owner.0.lock().unwrap();
            if self.generation == generation() {
                let old = hint.filter(|&(_, when, link)| link == self.generation && when.elapsed() < FRESH)
                    .map_or(0, |v| v.0);
                *hint = Some((old.max(target), now, self.generation));
            }
        }
        if target == MAX { self.next = None; }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.automatic && self.n > BASE {
            self.owner.1.fetch_sub(self.n - BASE, Ordering::AcqRel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn active_growth_and_listener_budget() {
        let h = Hint::default();
        let mut a = h.upload();
        let mut b = h.upload();
        let mut c = h.upload();
        let mut sizes = a.updates();
        let _b = b.updates();
        let _c = c.updates();
        a.account(2 * BASE - 1);
        assert_eq!(a.n, BASE);
        a.account(1);
        assert_eq!(sizes.next().await, 8 << 20);
        a.account(4 * BASE);
        assert_eq!(sizes.next().await, 16 << 20);
        b.account(2 * BASE);
        b.account(4 * BASE);
        c.account(2 * BASE);
        assert_eq!((a.n, b.n, c.n), (MAX, MAX, BASE));
        assert!(h.0.lock().unwrap().is_none());
        drop(a);
        c.account(2 * BASE);
        assert_eq!(c.n, 2 * BASE);
        drop((b, c));
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }

    #[test]
    fn old_link_cannot_enlarge_a_new_connection() {
        let h = Hint::default();
        let stale = generation().wrapping_sub(1);
        *h.0.lock().unwrap() = Some((MAX, Instant::now(), stale));
        let mut old = h.reserve(0);
        assert_eq!(old.n, BASE);
        old.generation = stale;
        let _events = old.updates();
        old.account(2 * BASE);
        assert_eq!(h.reserve(0).n, BASE);
    }

    #[test]
    fn old_samples_and_explicit_limits() {
        let h = Hint::default();
        let mut fixed = h.reserve(8 * MIB);
        assert!(fixed.updates().0.is_none());
        fixed.account(128 * MIB);
        assert_eq!(fixed.n, 8 * MIB);
        let mut l = h.reserve(0);
        l.at = Instant::now() - Duration::from_millis(800);
        l.start();
        assert!(l.span >= Duration::from_secs(3));
        let _receiver = l.updates();
        l.account(BASE);
        l.at = Instant::now() - Duration::from_secs(10);
        l.account(BASE);
        assert_eq!(l.n, BASE);
        l.account(BASE);
        assert_eq!(l.n, 2 * BASE);
        assert_eq!(h.reserve(0).n, 2 * BASE);
        drop((l, fixed));
        assert_eq!(h.1.load(Ordering::Acquire), 0);
    }
}
