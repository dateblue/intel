//! Only the manual CDN dial is scoped. No per-packet sampling, URLs, IDs,
//! network addresses or peer-provided strings are kept in this trace.
use std::{cell::RefCell, future::Future, time::Duration};
use tokio::time::Instant;

tokio::task_local! {
    static CURRENT: RefCell<Trace>;
}

#[derive(Clone, Debug)]
pub struct Trace {
    pub isolated: bool,
    pub reused: bool,
    pub open_timeout: bool,
    pub phase: &'static str,
    pub times: Vec<(&'static str, Duration)>,
    pub status: Option<u16>,
    pub protocol: &'static str,
    at: Instant,
}

impl Trace {
    fn finish(&mut self) {
        let now = Instant::now();
        self.times
            .push((self.phase, now.saturating_duration_since(self.at)));
        self.at = now;
    }
}

pub async fn measure<F: Future>(isolated: bool, task: F) -> (F::Output, Trace) {
    let state = RefCell::new(Trace {
        isolated,
        reused: false,
        open_timeout: false,
        phase: "setup",
        times: Vec::with_capacity(8),
        status: None,
        protocol: "",
        at: Instant::now(),
    });
    CURRENT
        .scope(state, async {
            let output = task.await;
            let trace = CURRENT.with(|v| {
                let mut t = v.borrow_mut();
                t.finish();
                t.clone()
            });
            (output, trace)
        })
        .await
}

pub fn active() -> bool {
    CURRENT.try_with(|_| ()).is_ok()
}
pub fn isolated() -> bool {
    CURRENT.try_with(|v| v.borrow().isolated).unwrap_or(false)
}
pub fn reuse() {
    let _ = CURRENT.try_with(|v| v.borrow_mut().reused = true);
}
pub fn phase(name: &'static str) {
    let _ = CURRENT.try_with(|v| {
        let mut s = v.borrow_mut();
        if name != s.phase {
            s.finish();
            s.phase = name;
        }
    });
}
pub fn protocol(value: &'static str) {
    let _ = CURRENT.try_with(|v| {
        let mut t = v.borrow_mut();
        t.protocol = value;
        t.reused = false;
        t.status = None;
        t.open_timeout = false;
    });
}
pub fn open_timeout() {
    let _ = CURRENT.try_with(|v| v.borrow_mut().open_timeout = true);
}
pub(crate) fn status(code: u16) {
    let _ = CURRENT.try_with(|v| v.borrow_mut().status = Some(code));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancelled_phase_and_parallel_probes_are_independent() {
        let timed = measure(
            true,
            tokio::time::timeout(Duration::from_millis(15), async {
                protocol("h2");
                phase("tcp");
                phase("tls");
                std::future::pending::<()>().await;
            }),
        );
        let ready = measure(false, async {
            protocol("h3");
            reuse();
            phase("get");
            status(200);
            tokio::task::yield_now().await;
            phase("prefix");
        });
        let ((r, a), (_, b)) = tokio::join!(timed, ready);
        assert!(r.is_err() && a.isolated && !a.reused);
        assert_eq!((a.phase, a.protocol, a.status), ("tls", "h2", None));
        assert_eq!(a.times.last().unwrap().0, "tls");
        assert!(b.reused && !b.isolated);
        assert_eq!((b.phase, b.protocol, b.status), ("prefix", "h3", Some(200)));
        assert!(!active());
    }
}
