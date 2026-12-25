//! One bounded, in-memory counter set per hotspot listener. No hostnames,
//! URLs or app identities. Live transfers only touch their device's atomics.
use std::{
    collections::BTreeMap,
    fmt::Write,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

const LIMIT: usize = 32;

#[derive(Default)]
pub(crate) struct Device {
    tcp: AtomicU64,
    http: AtomicU64,
    socks: AtomicU64,
    connect: AtomicU64,
    connected: AtomicU64,
    invalid: AtomicU64,
    denied: AtomicU64,
    failed: AtomicU64,
    timed_out: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}

impl Device {
    pub(crate) fn http(&self) {
        self.http.fetch_add(1, Relaxed);
    }
    pub(crate) fn socks(&self) {
        self.socks.fetch_add(1, Relaxed);
    }
    pub(crate) fn connect_start(&self) {
        self.connect.fetch_add(1, Relaxed);
    }
    pub(crate) fn connect_result(&self, status: u16) {
        match status {
            200 => &self.connected,
            400 => &self.invalid,
            403 => &self.denied,
            504 => &self.timed_out,
            _ => &self.failed,
        }
        .fetch_add(1, Relaxed);
    }
    pub(crate) fn upload(&self, bytes: usize) {
        self.up.fetch_add(bytes as u64, Relaxed);
    }
    pub(crate) fn download(&self, bytes: usize) {
        self.down.fetch_add(bytes as u64, Relaxed);
    }
    fn clear(&self) {
        for c in [
            &self.tcp,
            &self.http,
            &self.socks,
            &self.connect,
            &self.connected,
            &self.invalid,
            &self.denied,
            &self.failed,
            &self.timed_out,
            &self.up,
            &self.down,
        ] {
            c.store(0, Relaxed);
        }
    }
    fn append(&self, s: &mut String, label: &str) {
        let _ = write!(
            s,
            "\n\n{label}    TCP {}\nHTTP {}    SOCKS5 {}\nCONNECT 请求 {}    成功 {}",
            self.tcp.load(Relaxed),
            self.http.load(Relaxed),
            self.socks.load(Relaxed),
            self.connect.load(Relaxed),
            self.connected.load(Relaxed)
        );
        for (label, v) in [
            ("400 格式错误", &self.invalid),
            ("403 拒绝", &self.denied),
            ("502 连接失败", &self.failed),
            ("504 超时", &self.timed_out),
        ] {
            let n = v.load(Relaxed);
            if n != 0 {
                let _ = write!(s, "\n{label}  {n}");
            }
        }
        let _ = write!(
            s,
            "\n上传 {}    下载 {}",
            bytes(self.up.load(Relaxed)),
            bytes(self.down.load(Relaxed))
        );
    }
}

fn bytes(n: u64) -> String {
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1048575 => format!("{:.1} KiB", n as f64 / 1024.0),
        1048576..=1073741823 => format!("{:.1} MiB", n as f64 / 1048576.0),
        _ => format!("{:.2} GiB", n as f64 / 1073741824.0),
    }
}

#[derive(Default)]
pub(crate) struct Metrics {
    entries: Mutex<BTreeMap<Ipv4Addr, Arc<Device>>>,
    extra: Arc<Device>,
    blocked: AtomicU64,
    busy: AtomicU64,
}
impl Metrics {
    pub(crate) fn new(allowed: &[Ipv4Addr]) -> Self {
        let entries = allowed
            .iter()
            .take(LIMIT)
            .map(|ip| (*ip, Arc::default()))
            .collect();
        Self {
            entries: Mutex::new(entries),
            ..Self::default()
        }
    }
    pub(crate) fn blocked(&self) {
        self.blocked.fetch_add(1, Relaxed);
    }
    pub(crate) fn busy(&self) {
        self.busy.fetch_add(1, Relaxed);
    }
    // Only called AFTER the actual socket passed the listener ACL and quota.
    pub(crate) fn accept(&self, ip: IpAddr) -> Arc<Device> {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let d = if let IpAddr::V4(v4) = ip
            && (entries.len() < LIMIT || entries.contains_key(&v4))
        {
            entries.entry(v4).or_default().clone()
        } else {
            self.extra.clone()
        };
        d.tcp.fetch_add(1, Relaxed);
        d
    }
    pub(crate) fn device(&self, ip: IpAddr) -> Option<Arc<Device>> {
        let IpAddr::V4(v4) = ip else { return None };
        let entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries
            .get(&v4)
            .cloned()
            .or_else(|| (entries.len() >= LIMIT).then(|| self.extra.clone()))
    }
    pub(crate) fn snapshot(&self, reset: bool) -> String {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if reset {
            self.blocked.store(0, Relaxed);
            self.busy.store(0, Relaxed);
            for d in entries.values() {
                d.clear();
            }
            self.extra.clear();
        }
        let mut s = if entries.is_empty() {
            "等待设备连接代理端口"
        } else {
            "设备使用情况"
        }
        .to_owned();
        let _ = write!(
            &mut s,
            "\n来源被拒 {}    并发已满 {}",
            self.blocked.load(Relaxed),
            self.busy.load(Relaxed)
        );
        for (ip, d) in entries {
            d.append(&mut s, &ip.to_string());
        }
        if self.extra.tcp.load(Relaxed) != 0 {
            self.extra.append(&mut s, "其他设备");
        }
        s
    }
}
