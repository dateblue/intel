//! Latest foreground QUIC domain dial per node on the current network.
//! Record the handoff to the connector, never an IP, port, hostname, raw
//! error or payload. A connector call alone does not prove a packet left.
use std::{
    collections::BTreeMap,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

const LIMIT: usize = 256;
static IDS: AtomicU64 = AtomicU64::new(1);
static RECENT: Mutex<BTreeMap<String, Entry>> = Mutex::new(BTreeMap::new());

fn recent() -> MutexGuard<'static, BTreeMap<String, Entry>> {
    RECENT.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
struct Entry {
    network: u64,
    id: u64,
    start: Instant,
    first: Option<&'static str>,
    last: Option<&'static str>,
    switch_ms: Option<u64>,
    end: Option<(u64, &'static str)>,
}

pub(super) struct Attempt<'a> {
    tag: &'a str,
    id: u64,
}

impl<'a> Attempt<'a> {
    pub(super) fn new(tag: &'a str, network: u64) -> Self {
        let mut rows = recent();
        let id = IDS.fetch_add(1, Ordering::Relaxed);
        if !rows.contains_key(tag) && rows.len() >= LIMIT {
            if let Some(key) = rows
                .iter()
                .min_by_key(|(_, row)| row.id)
                .map(|(k, _)| k.clone())
            {
                rows.remove(&key);
            }
        }
        // A concurrent attempt on a newer network takes precedence.
        if rows.get(tag).is_none_or(|row| row.network <= network) {
            rows.insert(
                tag.to_owned(),
                Entry {
                    network,
                    id,
                    start: Instant::now(),
                    first: None,
                    last: None,
                    switch_ms: None,
                    end: None,
                },
            );
        }
        Self { tag, id }
    }

    fn update(&self, f: impl FnOnce(&mut Entry, u64)) {
        let mut rows = recent();
        if let Some(row) = rows.get_mut(self.tag)
            && row.id == self.id
            && row.end.is_none()
        {
            let elapsed = row.start.elapsed().as_millis() as u64;
            f(row, elapsed);
        }
    }

    pub(super) fn connecting(&self, v6: bool) {
        let family = if v6 { "IPv6" } else { "IPv4" };
        self.update(|row, elapsed| {
            if *row.first.get_or_insert(family) != family {
                row.switch_ms.get_or_insert(elapsed);
            }
            row.last = Some(family);
        });
    }

    pub(super) fn finish(self, state: &'static str) {
        self.update(|row, elapsed| row.end = Some((elapsed, state)));
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        // A shorter URL-test deadline can drop the whole future before
        // fallback. Do not misreport cancellation as a transport timeout.
        self.update(|row, elapsed| row.end = Some((elapsed, "cancelled")));
    }
}

pub(crate) fn snapshot(network: u64) -> Vec<serde_json::Value> {
    let mut rows: Vec<_> = recent()
        .iter()
        .filter(|(_, r)| r.network == network)
        .map(|(tag, r)| (tag.clone(), r.clone()))
        .collect();
    rows.sort_unstable_by_key(|(_, r)| std::cmp::Reverse(r.id));
    rows.into_iter()
        .map(|(tag, row)| {
            let age = row.start.elapsed();
            let (duration, state) = row.end.unwrap_or((age.as_millis() as u64, "pending"));
            serde_json::json!({
                "node":tag, "first":row.first, "last":row.last, "switch_ms":row.switch_ms,
                "state":state, "elapsed_ms":duration, "age_s":age.as_secs()
            })
        })
        .collect()
}
