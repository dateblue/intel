use std::{
    future::Future,
    sync::{Mutex, MutexGuard},
};

use crate::{
    app::net::{OutboundInterface, PerBinding},
    common::singleflight::SingleFlight,
};

/// What identifies a binding for `PerBinding`: explicit or detected, the
/// interface index and name.
type BindingKey = Option<(bool, u32, String)>;

fn binding_key(iface: Option<&OutboundInterface>) -> BindingKey {
    iface.map(|i| {
        (
            matches!(i, OutboundInterface::Explicit(_)),
            i.index,
            i.name.clone(),
        )
    })
}

/// One connection per outbound interface. Callers that need the same one share
/// a dial, and its failure. No lock is held while dialing.
pub struct DialCache<T, E = String> {
    conns: Mutex<PerBinding<(u64, T, tokio::time::Instant)>>,
    dials: SingleFlight<(u64, BindingKey), Result<T, E>>,
}

impl<T, E> Default for DialCache<T, E> {
    fn default() -> Self {
        Self {
            conns: Default::default(),
            dials: Default::default(),
        }
    }
}

impl<T: Clone, E: Clone> DialCache<T, E> {
    fn lock(&self) -> MutexGuard<'_, PerBinding<(u64, T, tokio::time::Instant)>> {
        self.conns.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The last connection through `iface`, which may be dead by now.
    pub fn get(&self, iface: Option<&OutboundInterface>) -> Option<T> {
        self.lock()
            .get(iface)
            .filter(|(epoch, _, _)| *epoch == super::quic_dial::epoch())
            .map(|(_, value, _)| value.clone())
    }

    /// Returns the live connection through `iface`, or else joins the dial in
    /// flight for it, starting one if there is none. `retire` closes what the
    /// new connection replaces.
    pub async fn get_or_dial<F, Fut>(
        &self,
        iface: Option<&OutboundInterface>,
        is_alive: impl Fn(&T) -> bool,
        retire: impl Fn(T),
        dial: F,
    ) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        self.get_or_prefer(iface, is_alive, retire, |_| false, |_| dial())
            .await
    }

    // A successful IPv4 fallback remains usable while existing streams drain.
    // On the first new request after the cooldown recheck just IPv6, once per
    // binding. No backup socket or background work during the cooldown.
    pub(crate) async fn get_or_prefer<F, Fut>(
        &self,
        iface: Option<&OutboundInterface>,
        is_alive: impl Fn(&T) -> bool,
        retire: impl Fn(T),
        fallback: impl Fn(&T) -> bool,
        dial: F,
    ) -> Result<T, E>
    where
        F: FnOnce(bool) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let stamp = super::quic_dial::epoch();
        let live = || {
            let (generation, c, at) = self.lock().get(iface)?.clone();
            if generation != stamp || !is_alive(&c) {
                return None;
            }
            let due = at.elapsed() >= std::time::Duration::from_secs(60) && fallback(&c);
            Some((c, due))
        };
        if let Some((c, false)) = live() {
            return Ok(c);
        }
        self.dials
            .work((stamp, binding_key(iface)), || async {
                let old = match live() {
                    Some((c, false)) => return Ok(c),
                    Some((c, true)) => Some(c),
                    None => None,
                };
                let refresh = old.is_some();
                let value = match dial(refresh).await {
                    Ok(c) => c,
                    Err(e) => match old {
                        Some(c) if stamp == super::quic_dial::epoch() && is_alive(&c) => c,
                        _ => return Err(e),
                    },
                };
                let retired = {
                    let mut cache = self.lock();
                    if stamp == super::quic_dial::epoch() {
                        cache.insert(
                            iface.cloned(),
                            (stamp, value.clone(), tokio::time::Instant::now()),
                        )
                    } else {
                        Vec::new()
                    }
                };
                for (generation, c, _) in retired {
                    if !refresh || generation != stamp {
                        retire(c);
                    }
                }
                Ok(value)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };

    use tokio::sync::Notify;

    use super::*;

    type Conn = Arc<AtomicBool>; // alive flag

    #[derive(Default)]
    struct Fixture {
        conns: DialCache<Conn>,
        runs: AtomicUsize,
    }

    impl Fixture {
        fn new() -> Self {
            Self::default()
        }

        async fn get(
            &self,
            gate: Option<&Notify>,
            result: Result<(), &str>,
        ) -> Result<Conn, String> {
            self.conns
                .get_or_dial(
                    None,
                    |c| c.load(SeqCst),
                    |_| {},
                    || async {
                        self.runs.fetch_add(1, SeqCst);
                        if let Some(gate) = gate {
                            gate.notified().await;
                        }
                        result
                            .map(|_| Arc::new(AtomicBool::new(true)))
                            .map_err(str::to_owned)
                    },
                )
                .await
        }
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_dial() {
        let f = Fixture::new();
        let gate = Notify::new();
        let (a, b, c, _) = tokio::join!(
            f.get(Some(&gate), Ok(())),
            f.get(Some(&gate), Ok(())),
            f.get(Some(&gate), Ok(())),
            async {
                tokio::task::yield_now().await;
                gate.notify_one();
            }
        );
        assert_eq!(f.runs.load(SeqCst), 1);
        let (a, b, c) = (a.unwrap(), b.unwrap(), c.unwrap());
        assert!(Arc::ptr_eq(&a, &b) && Arc::ptr_eq(&b, &c));
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_failure() {
        let f = Fixture::new();
        let gate = Notify::new();
        let (a, b, _) = tokio::join!(
            f.get(Some(&gate), Err("boom")),
            f.get(Some(&gate), Err("boom")),
            async {
                tokio::task::yield_now().await;
                gate.notify_one();
            }
        );
        assert_eq!(f.runs.load(SeqCst), 1);
        assert_eq!(a.unwrap_err(), "boom");
        assert_eq!(b.unwrap_err(), "boom");
    }

    #[tokio::test]
    async fn live_cached_connection_skips_the_dial() {
        let f = Fixture::new();
        let first = f.get(None, Ok(())).await.unwrap();
        // A pending dial would hang this call if it were joined.
        let gate = Notify::new();
        let again = f.get(Some(&gate), Ok(())).await.unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(f.runs.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn dead_cached_connection_is_redialed() {
        let f = Fixture::new();
        let first = f.get(None, Ok(())).await.unwrap();
        first.store(false, SeqCst);
        let second = f.get(None, Ok(())).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(f.runs.load(SeqCst), 2);
    }
}
