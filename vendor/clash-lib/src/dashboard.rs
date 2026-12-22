//! Read-only status for the Android home screen. Selector events populate
//! the graph. Only successful TUN dispatches can acquire a live usage lease.
use serde_json::{Value, json};
use std::{cell::Cell, collections::HashMap, future::Future, net::SocketAddr,
    sync::{LazyLock, Mutex, MutexGuard}};

#[derive(Default)]
struct Panel {
    primary: String,
    override_group: Option<&'static str>,
    groups: HashMap<String, String>,
    // Leaf first, then its selected parent(s), just like Connected.chain.
    path: Vec<String>,
    epoch: u64,
    generation: u64,
    active: [usize; 2],
    last: u8,
    seen: u8,
}

impl Panel {
    fn from_profile(config: &Value, epoch: u64) -> Self {
        let mut state = Self { epoch, ..Self::default() };
        let mut first = None;
        for group in config["proxy-groups"].as_array().into_iter().flatten() {
            let Some(name) = group["name"].as_str() else { continue; };
            if first.is_none() { first = Some(name); }
            // Selectors will publish their restored choice during initialization.
            // URL tests publish only a choice the actual handler has made.
            state.groups.insert(name.to_owned(), String::new());
        }
        let fallback = config["rules"].as_array().and_then(|r| r.last())
            .and_then(Value::as_str).and_then(|r| r.strip_prefix("MATCH,")).unwrap_or("");
        let root = ["节点选择","PROXY",fallback].into_iter()
            .find(|name| state.groups.contains_key(*name))
            .or(first).unwrap_or(fallback);
        state.primary = root.to_owned();
        state.groups.insert("GLOBAL".into(), String::new());
        state.resolve();
        state
    }

    fn root(&self) -> &str { self.override_group.map_or(self.primary.as_str(), |s| s) }

    fn clear_usage(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.active = [0,0];
        self.last = 0;
    }

    fn resolve(&mut self) {
        let mut next = self.root();
        let mut names = Vec::new();
        while !next.is_empty() {
            // Never loop on a malformed provider graph.
            if names.len() > self.groups.len() { names.clear(); break; }
            names.push(next.to_owned());
            let Some(child) = self.groups.get(next) else { break; };
            if child.is_empty() { names.clear(); break; }
            next = child;
        }
        names.reverse();
        if names != self.path {
            self.path = names;
            self.clear_usage();
        }
    }

    fn selected(&mut self, group: &str, name: &str) {
        if let Some(slot) = self.groups.get_mut(group) {
            if slot.as_str() == name { return; }
            slot.clear();
            slot.push_str(name);
            self.resolve();
        }
    }

    fn network(&mut self, epoch: u64) {
        if epoch > self.epoch {
            self.epoch = epoch;
            self.seen = 0;
            self.clear_usage();
        }
    }

    fn enter(&mut self, epoch: u64, chain: &[String], hit: &Peer) -> Option<(u64,usize)> {
        self.network(epoch);
        if self.epoch != epoch || hit.epoch != epoch ||
            chain.first().map(String::as_str) != Some(hit.tag.as_str()) { return None; }
        // An independent group (e.g. streaming) can select the same leaf.
        // Its connection doesn't belong to the main selector.
        if self.path.is_empty() || !chain.starts_with(&self.path) { return None; }
        self.seen |= 1 << hit.index;
        self.active[hit.index] += 1;
        self.last = 1 << hit.index;
        Some((self.generation,hit.index))
    }

    fn leave(&mut self, token: (u64,usize)) {
        if self.generation == token.0 {
            self.active[token.1] = self.active[token.1].saturating_sub(1);
        }
    }

    fn snapshot(&self) -> String {
        let active = u8::from(self.active[0]!=0) | (u8::from(self.active[1]!=0)<<1);
        let clean = |tag:&str| tag.chars().filter(|c| !c.is_control()).take(64).collect::<String>();
        json!({"group": clean(self.root()), "node": self.path.first().map(|s| clean(s)),
            "active": active, "last": self.last, "seen":self.seen}).to_string()
    }
}

static PANEL: LazyLock<Mutex<Panel>> = LazyLock::new(|| Mutex::new(Panel::default()));
fn panel() -> MutexGuard<'static,Panel> { PANEL.lock().unwrap_or_else(|e| e.into_inner()) }

pub fn configure(config: &Value, epoch: u64) {
    let mut next = Panel::from_profile(config, epoch);
    let mut old = panel();
    next.generation = old.generation.wrapping_add(1);
    *old = next;
}
pub(crate) fn selected(group: &str, name: &str) { panel().selected(group, name); }
pub(crate) fn mode(group: Option<&'static str>) {
    let mut state = panel();
    state.override_group = group;
    state.resolve();
}
pub fn snapshot(epoch: u64) -> String {
    let mut state = panel();
    state.network(epoch);
    state.snapshot()
}

pub(crate) struct Peer { epoch: u64, tag: String, index: usize }
tokio::task_local! {
    // Kept with the dial future even if it moves between worker threads.
    // Health checks and other internal dials have no such scope.
    static DIAL: Cell<Option<Peer>>;
}
pub(crate) fn transport(epoch: u64, tag: &str, addr: SocketAddr) {
    let _ = DIAL.try_with(|slot| slot.set(Some(Peer {
        epoch, tag:tag.to_owned(), index:usize::from(addr.ip().to_canonical().is_ipv6())
    })));
}
pub(crate) async fn measure<F: Future>(dial: F) -> (F::Output,Option<Peer>) {
    DIAL.scope(Cell::new(None), async move {
        let result = dial.await;
        (result, DIAL.with(Cell::take))
    }).await
}
pub(crate) struct Usage((u64,usize));
impl Drop for Usage {
    fn drop(&mut self) { panel().leave(self.0); }
}
pub(crate) fn track(tun: bool, epoch: u64, chain: &[String], sample: Option<Peer>) -> Option<Usage> {
    if !tun { return None; }
    let hit = sample?;
    panel().enter(epoch, chain, &hit).map(Usage)
}
