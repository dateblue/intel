//! Optional erasure protection across three live XMUX carriers. Original
//! records stay on their own stream. A missing parity record costs no wait.
//! Scope = endpoint, authenticated user and a random per-path nonce.
//! Only the server can allocate the unrelated local TCP group identifier.
use super::{Lane, Relaxed, SERIAL};
use bytes::{BufMut, Bytes, BytesMut};
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{Arc, Mutex, OnceLock, Weak},
    task::{Context, Waker},
    time::{Duration, Instant},
};

pub const REPAIR: &str = "x-sbxhttp-xor";
pub(super) const HELLO: u16 = 65535;
pub(super) const PARITY: u16 = 65534;
pub(super) const MARK: u64 = 1 << 61;
pub(super) const MAX: usize = 32768;
const META: usize = 22;
const TTL: Duration = Duration::from_millis(800);
const PAIR: Duration = Duration::from_millis(25);
const MAX_PEERS: usize = 128;
const MAX_CACHE: usize = 12;
const MAX_GROUPS: usize = 512;

pub fn listener_id() -> u64 {
    SERIAL.fetch_add(1, Relaxed)
}
pub(super) fn nonce() -> Option<[u8; 16]> {
    let mut b = [0; 16];
    getrandom::fill(&mut b).ok()?;
    Some(b)
}
fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        !matches!(
            std::env::var("SB_XMUX_REPAIR").as_deref(),
            Ok("0" | "off" | "false")
        )
    })
}
pub fn offer_repair(h: &mut http::HeaderMap) -> bool {
    if !enabled() {
        return false;
    }
    h.insert(REPAIR, http::HeaderValue::from_static("xor1"));
    true
}
pub fn repair_offered(h: &http::HeaderMap) -> bool {
    enabled() && super::offered(h) && crate::matches_mode(h, REPAIR, "xor1", true)
}
pub(super) struct Arm {
    scope: u64,
    user: OnceLock<[u8; 16]>,
}
impl Lane {
    pub fn client_repair(mut self, paired: bool) -> Self {
        if paired {
            self.1 = Some(Arc::new(Arm {
                scope: 0,
                user: OnceLock::from([0; 16]),
            }));
        }
        self
    }
    pub fn server_repair(&self, h: &http::HeaderMap, scope: u64) -> Self {
        let arm = repair_offered(h).then(|| {
            Arc::new(Arm {
                scope,
                user: OnceLock::new(),
            })
        });
        Self(self.0.clone(), arm, super::offered(h) && crate::matches_mode(h, super::GUARD, "1", true))
    }
    pub fn negotiated(&self) -> bool {
        self.1.is_some()
    }
    pub fn authorize(&self, user: [u8; 16]) {
        if let Some(a) = &self.1 {
            let _ = a.user.set(user);
        }
    }
}

#[derive(Default)]
pub(super) struct Kernel {
    #[cfg(target_os = "linux")]
    fd: Option<std::os::fd::OwnedFd>,
    #[cfg(target_os = "linux")]
    group: OnceLock<u64>,
}
#[cfg(target_os = "linux")]
impl Lane {
    pub fn with_kernel(mut self, s: &tokio::net::TcpStream) -> Self {
        use std::os::fd::AsFd;
        // Probe the ABI before even duplicating an fd. No Linux version tests.
        if Kernel::status(s) == Some(0) {
            if let Some(c) = Arc::get_mut(&mut self.0) {
                c.kernel.fd = s.as_fd().try_clone_to_owned().ok();
            }
        }
        self
    }
}
impl Kernel {
    #[cfg(target_os = "linux")]
    const OPT: libc::c_int = 0x534207;
    #[cfg(target_os = "linux")]
    fn status(fd: &impl std::os::fd::AsRawFd) -> Option<u32> {
        let mut word = 0u32;
        let mut len = 4 as libc::socklen_t;
        // SAFETY: the owned socket outlives this call and both writable
        // native buffers have the exact lengths specified by the R7 ABI.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                Self::OPT,
                (&raw mut word).cast(),
                &mut len,
            )
        };
        (rc == 0 && len == 4 && word & 0xfffffff0 == 0x52370000).then_some(word & 15)
    }
    fn join(&self, group: u64) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.fd {
            use std::os::fd::AsRawFd;
            if group == 0 {
                return false;
            }
            return *self.group.get_or_init(|| {
                // SAFETY: group is a live native u64; the kernel copies 8 bytes.
                let ok = unsafe {
                    libc::setsockopt(
                        fd.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        Self::OPT,
                        (&raw const group).cast(),
                        8,
                    )
                };
                if ok == 0 && Self::status(fd).is_some_and(|s| s & 4 != 0) {
                    group
                } else {
                    0
                }
            }) == group;
        }
        let _ = group;
        false
    }
    fn flags(&self, group: u64) -> u32 {
        #[cfg(target_os = "linux")]
        if group != 0 && self.group.get() == Some(&group) {
            return self.fd.as_ref().and_then(Self::status).unwrap_or_default();
        }
        let _ = group;
        0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Scope(u64, [u8; 16], [u8; 16]);
type Registry = HashMap<Scope, Weak<Mutex<Hub>>>;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Ref {
    flow: u64,
    offset: u64,
    len: u16,
    check: u32,
}
impl Ref {
    fn write(self, out: &mut BytesMut) {
        out.put_u64(self.flow);
        out.put_u64(self.offset);
        out.put_u16(self.len);
        out.put_u32(self.check);
    }
    fn read(src: &[u8]) -> Self {
        use bytes::Buf;
        let mut src = src;
        Self {
            flow: src.get_u64(),
            offset: src.get_u64(),
            len: src.get_u16(),
            check: src.get_u32(),
        }
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "bad XMUX repair record")
}
struct Piece {
    r: Ref,
    data: Bytes,
    at: Instant,
}
struct Code {
    a: Ref,
    b: Ref,
    data: Bytes,
    at: Instant,
}
#[derive(Default)]
struct Port {
    read: Option<Waker>,
    out: Option<(Instant, Bytes)>,
    ready: Option<Piece>,
    closed: bool,
    offset: u64,
}
struct Member {
    carrier: u64,
    local: u64,
    port: Weak<Mutex<Port>>,
    signal: Option<(Instant, u32)>,
}
impl Member {
    fn distinct(&self, other: &Self) -> bool {
        self.carrier != other.carrier && self.local != other.local
    }
    fn flags(&self) -> u32 {
        self.signal
            .filter(|(at, _)| at.elapsed() < TTL)
            .map_or(0, |(_, f)| f)
    }
}
#[derive(Default)]
struct Hub {
    ports: HashMap<u64, Member>,
    group: u64,
    credit: usize,
    earned_at: Option<Instant>,
    pending: Option<Piece>,
    good: Option<Instant>,
    last_send: Option<Instant>,
    probes: u8,
    originals: VecDeque<Piece>,
    codes: VecDeque<Code>,
}
impl Hub {
    fn open(key: Scope, flow: u64, member: Member) -> Option<Arc<Mutex<Self>>> {
        static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
        let mut reg = REG.get_or_init(Default::default).lock().unwrap();
        let ptr = if let Some(ptr) = reg.get(&key).and_then(Weak::upgrade) {
            ptr
        } else {
            if reg.len() >= MAX_GROUPS {
                reg.retain(|_, v| v.strong_count() != 0);
                if reg.len() >= MAX_GROUPS {
                    return None;
                }
            }
            let ptr = Arc::new(Mutex::new(Hub {
                group: {
                    // Stable across idle intervals with live TCP carriers. Never pass a
                    // client-supplied token directly to the kernel.
                    use std::hash::{BuildHasher, RandomState};
                    static SEED: OnceLock<RandomState> = OnceLock::new();
                    SEED.get_or_init(RandomState::new).hash_one(key).max(1)
                },
                ..Default::default()
            }));
            reg.insert(key, Arc::downgrade(&ptr));
            ptr
        };
        let mut h = ptr.lock().unwrap();
        h.ports.retain(|_, m| m.port.strong_count() != 0);
        if h.ports.contains_key(&flow) || h.ports.len() >= MAX_PEERS {
            return None;
        }
        h.ports.insert(flow, member);
        drop(h);
        Some(ptr)
    }
    // Earn at most one record in advance, never borrow against future bytes.
    // A quiet group cannot send parity. Shared pressure invalidates the reserve.
    fn permit(&mut self, flow: u64, flags: u32, earned: usize, lane: &Lane) -> bool {
        let now = Instant::now();
        self.ports.get_mut(&flow).unwrap().signal = Some((now, flags));
        if self.ports.len() < 3 {
            self.pending = None;
            self.credit = 0;
            return false;
        }
        self.ports.retain(|_, m| m.port.strong_count() != 0);
        if self.ports.len() < 3 {
            self.pending = None;
            self.credit = 0;
            return false;
        }
        let mut risk = None;
        for p in self.ports.values() {
            let f = p.flags();
            if f & 2 != 0 || (f & 1 != 0 && risk.is_some_and(|r| r != p.carrier)) {
                self.credit = 0;
                self.pending = None;
                lane.counters().veto.fetch_add(1, Relaxed);
                return false;
            }
            if f & 1 != 0 {
                risk = Some(p.carrier)
            }
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|a| a.at.elapsed() > PAIR || !self.ports.contains_key(&a.r.flow))
        {
            self.pending = None;
        }
        let useful = self
            .good
            .is_some_and(|t| t.elapsed() < Duration::from_secs(3));
        if self.probes >= 4
            && !useful
            && self
                .last_send
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
        {
            self.credit = 0;
            self.pending = None;
            return false;
        }
        if self
            .last_send
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(2))
        {
            self.probes = 0;
        }
        if self.earned_at.is_none_or(|t| now.saturating_duration_since(t) >= TTL) {
            self.credit = 0;
        }
        self.earned_at = Some(now);
        let pct = match (lane.0.path.0.edge, useful && risk.is_some()) {
            (true, false) => 1,
            (true, true) => 4,
            (false, false) => 2,
            (false, true) => 7,
        };
        self.credit = (self.credit + earned * pct / 100).min(MAX + 54);
        if risk.is_none() {
            self.pending = None;
            return false;
        }
        let me = &self.ports[&flow];
        if let Some(a) = &self.pending {
            me.distinct(&self.ports[&a.r.flow]) && me.flags() == 0
        } else {
            if risk != Some(me.carrier) {
                return false;
            }
            // Never even mark originals if the active posts are multiplexed
            // over just one or two independent sockets (including edge fan-in).
            let mut mate: Option<&Member> = None;
            for p in self.ports.values() {
                if !p.distinct(me) || p.flags() != 0 {
                    continue;
                }
                if let Some(m) = mate {
                    if m.distinct(p) {
                        return true;
                    }
                } else {
                    mate = Some(p)
                }
            }
            false
        }
    }
    fn send(&mut self, p: Piece) -> Option<Waker> {
        let Some(a) = self.pending.take() else {
            self.pending = Some(p);
            return None;
        };
        let first = self.ports.get(&a.r.flow)?;
        let second = self.ports.get(&p.r.flow)?;
        let n = a.data.len().max(p.data.len());
        if a.at.elapsed() > PAIR
            || !first.distinct(second)
            || first.flags() != 1
            || second.flags() != 0
            || self.credit < n + 54
        {
            return None;
        }
        for other in self.ports.values() {
            if !other.distinct(first) || !other.distinct(second) || other.flags() != 0 {
                continue;
            }
            let Some(port) = other.port.upgrade() else {
                continue;
            };
            let mut out = port.lock().unwrap();
            if out.closed || out.out.is_some() || out.read.is_none() {
                continue;
            }
            let mut msg = BytesMut::with_capacity(n + 54);
            msg.put_u16(PARITY);
            msg.put_u64((n + 2 * META) as u64);
            a.r.write(&mut msg);
            p.r.write(&mut msg);
            msg.extend_from_slice(&a.data);
            msg.resize(54 + n, 0);
            for (b, x) in msg[54..].iter_mut().zip(&p.data) {
                *b ^= x;
            }
            let now = Instant::now();
            out.out = Some((now, msg.freeze()));
            self.last_send = Some(now);
            self.probes = self.probes.saturating_add(1);
            self.credit -= n + 54;
            return out.read.take();
        }
        None
    }
    fn restore(&mut self) -> Option<Waker> {
        self.originals.retain(|v| v.at.elapsed() < TTL);
        self.codes.retain(|v| v.at.elapsed() < TTL);
        let (i, base, wanted) = self.codes.iter().enumerate().find_map(|(i, c)| {
            let find = |r| self.originals.iter().find(|o| o.r == r);
            find(c.a)
                .map(|o| (i, o, c.b))
                .or_else(|| find(c.b).map(|o| (i, o, c.a)))
        })?;
        let code = self.codes.remove(i)?;
        let to = self.ports.get(&wanted.flow)?.port.upgrade()?;
        let mut port = to.lock().unwrap();
        if wanted.offset < port.offset
            || wanted.offset - port.offset > 262144
            || port.ready.is_some()
        {
            return None;
        }
        let mut bytes = code.data.slice(..wanted.len as usize).to_vec();
        for (x, y) in bytes.iter_mut().zip(&base.data) {
            *x ^= y
        }
        if crc32fast::hash(&bytes) != wanted.check {
            return None;
        }
        port.ready = Some(Piece {
            r: wanted,
            data: Bytes::from(bytes),
            at: Instant::now(),
        });
        port.read.take()
    }
}

pub(super) struct Stripe {
    lane: Lane,
    port: Arc<Mutex<Port>>,
    hub: Option<Arc<Mutex<Hub>>>,
    identity: Option<([u8; 16], u64, u64)>,
    group: u64,
    bytes: usize,
    flags: u32,
    update: Option<Instant>,
    pub hello: Bytes,
    pub control: Vec<u8>,
    pub want: usize,
    pub marked: BytesMut,
    pub collecting: bool,
    pub deliver: Bytes,
    verify: Option<Piece>,
    waiting: Option<Instant>,
    pub saved: bool,
    pub joined: bool,
    pub peer_joined: bool,
}
impl Stripe {
    pub fn new(lane: &Lane) -> Option<Box<Self>> {
        let arm = lane.1.as_ref()?;
        let mut frame = BytesMut::new();
        let identity = if arm.scope == 0 {
            // A zero nonce asks for an unprotected stream after an RNG failure.
            let id = lane.0.path.0.token.unwrap_or_default();
            let flow = listener_id();
            frame.put_u16(HELLO);
            frame.put_u64(32);
            frame.extend_from_slice(&id);
            frame.put_u64(lane.0.id);
            frame.put_u64(flow);
            Some((id, lane.0.id, flow))
        } else {
            None
        };
        Some(Box::new(Self {
            lane: lane.clone(),
            identity,
            port: Default::default(),
            hub: None,
            group: 0,
            bytes: 0,
            flags: 0,
            update: None,
            control: vec![],
            hello: frame.freeze(),
            want: 0,
            marked: Default::default(),
            collecting: false,
            deliver: Bytes::new(),
            verify: None,
            waiting: None,
            saved: false,
            joined: false,
            peer_joined: false,
        }))
    }
    pub fn attach(&mut self) {
        if self.hub.is_some() {
            return;
        }
        let Some((token, carrier, flow)) = self.identity else {
            return;
        };
        let arm = self.lane.1.as_ref().unwrap();
        let Some(&user) = arm.user.get() else { return };
        if token == [0; 16] || flow == 0 {
            return;
        }
        let local = Arc::as_ptr(&self.lane.0.fair) as usize as u64;
        if let Some(h) = Hub::open(
            Scope(arm.scope, user, token),
            flow,
            Member {
                carrier,
                local,
                port: Arc::downgrade(&self.port),
                signal: None,
            },
        ) {
            self.group = h.lock().unwrap().group;
            if arm.scope != 0 && !self.lane.0.path.0.edge && self.lane.0.kernel.join(self.group) {
                self.joined = true;
                self.lane.counters().kernel.fetch_add(1, Relaxed);
            }
            self.lane.counters().repair_sessions.fetch_add(1, Relaxed);
            self.hub = Some(h);
        } else {
            self.identity = Some((token, carrier, 0));
        }
    }
    pub fn arm_read(&self, cx: &Context<'_>) {
        self.port.lock().unwrap().read = Some(cx.waker().clone())
    }
    pub fn close(&self) {
        let mut p = self.port.lock().unwrap();
        p.closed = true;
        p.out = None
    }
    pub fn parity(&self) -> Option<Bytes> {
        let (at, data) = self.port.lock().unwrap().out.take()?;
        (at.elapsed() <= PAIR && self.flags == 0 && self.hello.is_empty() && !self.lane.pressured())
            .then_some(data)
    }
    pub fn committed(&mut self, n: usize) {
        self.bytes = self.bytes.saturating_add(n)
    }
    pub fn select(&mut self, n: usize, offset: u64) -> bool {
        let Some(h) = &self.hub else { return false };
        if n < 4096 || offset < 65536 || self.bytes < 65536 {
            return false;
        }
        let Ok(mut h) = h.try_lock() else {
            return false;
        };
        let flow = self.identity.unwrap().2;
        if self
            .update
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(if self.joined { 40 } else { 50 }))
        {
            let info = self.lane.0.kernel.flags(self.group);
            self.flags = (info & 3) | u32::from(self.lane.pressured());
            self.update = Some(Instant::now());
        }
        let earned = std::mem::take(&mut self.bytes).min(256 * 1024);
        h.permit(flow, self.flags, earned, &self.lane) && h.credit >= n + 54
    }
    pub fn record(&self, offset: u64, data: &[u8]) {
        let r = self.reference(offset, data);
        let wake = self.hub.as_ref().unwrap().lock().unwrap().send(Piece {
            r,
            data: Bytes::copy_from_slice(data),
            at: Instant::now(),
        });
        if let Some(w) = wake {
            w.wake()
        }
    }
    fn reference(&self, offset: u64, data: &[u8]) -> Ref {
        Ref {
            flow: self.identity.unwrap().2,
            offset,
            len: data.len() as u16,
            check: crc32fast::hash(data),
        }
    }
    pub fn confirmed(&self) {
        if let Some(h) = &self.hub {
            let mut h = h.lock().unwrap();
            if h.last_send
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
            {
                h.good = Some(Instant::now());
                h.probes = 0
            }
        }
    }
    pub fn start(&mut self, kind: u16, size: u64) -> io::Result<()> {
        if kind == HELLO && size == 32 && self.identity.is_none()
            || kind == PARITY && self.identity.is_some() && (45..=MAX as u64 + 44).contains(&size)
        {
            self.control.resize(size as usize, 0);
            self.want = size as usize;
            Ok(())
        } else {
            Err(invalid())
        }
    }
    pub fn control_done(&mut self) -> io::Result<()> {
        let src = &self.control;
        if src.len() == 32 {
            self.identity = Some((
                src[0..16].try_into().unwrap(),
                u64::from_be_bytes(src[16..24].try_into().unwrap()),
                u64::from_be_bytes(src[24..32].try_into().unwrap()),
            ));
            return Ok(());
        }
        let a = Ref::read(src);
        let b = Ref::read(&src[META..]);
        if a.flow == b.flow
            || a.len == 0
            || b.len == 0
            || src.len() != 44 + usize::from(a.len.max(b.len))
        {
            return Err(invalid());
        }
        let Some(h) = &self.hub else { return Ok(()) };
        let mut h = h.lock().unwrap();
        let Some(x) = h.ports.get(&a.flow) else {
            return Ok(());
        };
        let Some(y) = h.ports.get(&b.flow) else {
            return Ok(());
        };
        let z = &h.ports[&self.identity.unwrap().2];
        if !x.distinct(y) || !x.distinct(z) || !y.distinct(z) {
            return Ok(());
        }
        self.lane
            .counters()
            .repair_rx
            .fetch_add((src.len() + 10) as u64, Relaxed);
        if h.codes.len() >= MAX_CACHE {
            h.codes.pop_front();
        }
        h.codes.push_back(Code {
            a,
            b,
            data: Bytes::copy_from_slice(&src[44..]),
            at: Instant::now(),
        });
        let wake = h.restore();
        drop(h);
        if let Some(w) = wake {
            w.wake()
        }
        Ok(())
    }
    pub fn have_hello(&self) -> bool {
        self.identity.is_some()
    }
    pub fn awaiting(&self) -> bool {
        self.verify.is_some()
    }
    // A slow application can leave an already-arrived original unread.
    // Reward a repair only when the underlying reader really went pending.
    pub fn pending(&mut self) {
        if self.awaiting() && self.deliver.is_empty() {
            self.waiting.get_or_insert_with(Instant::now);
        }
    }
    pub fn take_early(&mut self, offset: u64) {
        if self.awaiting() || self.hub.is_none() {
            return;
        }
        let mut p = self.port.lock().unwrap();
        p.offset = offset;
        if p.ready
            .as_ref()
            .is_some_and(|v| v.r.offset > offset && v.at.elapsed() < TTL)
        {
            return;
        }
        if let Some(mut piece) = p.ready.take()
            && piece.r.offset == offset
            && piece.at.elapsed() < TTL
        {
            self.deliver = piece.data.clone();
            piece.at = Instant::now();
            self.verify = Some(piece);
            self.lane
                .counters()
                .recovered
                .fetch_add(self.deliver.len() as u64, Relaxed);
        }
    }
    pub fn finish(&mut self, offset: u64) -> io::Result<()> {
        self.collecting = false;
        let data = self.marked.split().freeze();
        let r = self.reference(offset, &data);
        if let Some(v) = self.verify.take() {
            if v.r != r || v.data != data {
                return Err(invalid());
            }
            if self
                .waiting
                .take()
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(10))
            {
                self.lane.counters().useful.fetch_add(1, Relaxed);
                self.saved = true;
            }
        } else {
            self.deliver = data.clone();
        }
        self.port.lock().unwrap().offset = offset + data.len() as u64;
        if let Some(h) = &self.hub {
            let mut h = h.lock().unwrap();
            if h.originals.len() >= MAX_CACHE {
                h.originals.pop_front();
            }
            h.originals.push_back(Piece {
                r,
                data,
                at: Instant::now(),
            });
            let wake = h.restore();
            drop(h);
            if let Some(w) = wake {
                w.wake()
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Path;
    use super::*;
    fn attach(h: &mut Hub, id: u64) -> Arc<Mutex<Port>> {
        let p = Arc::new(Mutex::new(Port::default()));
        h.ports.insert(
            id,
            Member {
                local: id,
                carrier: id,
                port: Arc::downgrade(&p),
                signal: None,
            },
        );
        p
    }
    #[test]
    fn budgets_and_adverse_feedback() {
        for edge in [false, true] {
            let lane = Path::client("isolated", listener_id(), edge, false).lane();
            let mut h = Hub::default();
            let _ports = [attach(&mut h, 1), attach(&mut h, 2), attach(&mut h, 3)];
            assert!(!h.permit(1, 0, 200000, &lane));
            assert_eq!(h.credit, if edge { 2000 } else { 4000 });
            assert!(h.permit(1, 1, 0, &lane));
            assert_eq!(h.credit, if edge { 2000 } else { 4000 });
            assert!(!h.permit(2, 1, 200000, &lane));
            assert_eq!(h.credit, 0);
            assert!(!h.permit(2, 2, 200000, &lane));
            assert_eq!(h.credit, 0);
            assert!(!h.permit(2, 0, 0, &lane));
            h.probes = 4;
            h.last_send = Some(Instant::now());
            assert!(!h.permit(1, 1, 200000, &lane));
            assert_eq!(h.credit, 0);
            h.good = Some(Instant::now());
            assert!(h.permit(1, 1, 200000, &lane));
            assert_eq!(h.credit, if edge { 8000 } else { 14000 });
            h.earned_at = Some(Instant::now() - TTL);
            h.ports.get_mut(&1).unwrap().signal = Some((Instant::now() - TTL, 1));
            assert!(!h.permit(2, 0, 0, &lane));
            assert_eq!(h.credit, 0);
        }
    }
    #[test]
    fn reserve_is_bounded_and_pressure_invalidates_it() {
        for edge in [false, true] {
            let lane = Path::client("burst", listener_id(), edge, false).lane();
            let mut h = Hub::default();
            let _keep = [attach(&mut h, 1), attach(&mut h, 2), attach(&mut h, 3)];
            for _ in 0..64 {
                assert!(!h.permit(1, 0, 65536, &lane));
            }
            assert_eq!(h.credit, MAX + 54);
            assert!(h.permit(1, 1, 0, &lane));
            assert!(!h.permit(2, 2, 65536, &lane));
            assert_eq!(h.credit, 0);
            assert!(!h.permit(1, 1, 65536, &lane));
            assert_eq!(h.credit, 0);
        }
    }

    #[test]
    fn authentication_scope_and_nonce_are_independent() {
        let id = listener_id();
        let h = |key| {
            let port = Arc::new(Mutex::new(Port::default()));
            let hub = Hub::open(
                key,
                listener_id(),
                Member {
                    local: 1,
                    carrier: 1,
                    port: Arc::downgrade(&port),
                    signal: None,
                },
            )
            .unwrap();
            (port, hub)
        };
        let key = Scope(id, [1; 16], [2; 16]);
        let (_, a) = h(key);
        let (_, b) = h(key);
        assert!(Arc::ptr_eq(&a, &b));
        for bad in [
            Scope(id, [3; 16], [2; 16]),
            Scope(id, [1; 16], [4; 16]),
            Scope(id + 1, [1; 16], [2; 16]),
        ] {
            assert!(!Arc::ptr_eq(&a, &h(bad).1))
        }
        let p = Lane::server(false);
        let mut headers = http::HeaderMap::new();
        headers.insert(super::super::HEADER, super::super::VERSION.parse().unwrap());
        offer_repair(&mut headers);
        let post = p.server_repair(&headers, id);
        let mut s = Stripe::new(&post).unwrap();
        s.identity = Some(([0x22; 16], 7, 8));
        s.attach();
        assert!(s.hub.is_none());
        post.authorize([3; 16]);
        s.attach();
        assert!(s.hub.is_some());
    }
    #[test]
    fn stalled_or_corrupted_parity_is_never_needed_for_delivery() {
        let mut h = Hub::default();
        let p = attach(&mut h, 12);
        let a = Ref {
            flow: 11,
            len: 4,
            offset: 0,
            check: crc32fast::hash(b"1111"),
        };
        let b = Ref {
            flow: 12,
            check: crc32fast::hash(b"2222"),
            ..a
        };
        h.originals.push_back(Piece {
            r: a,
            data: Bytes::from_static(b"1111"),
            at: Instant::now(),
        });
        for (data, t) in [
            (b"xxxx", Instant::now()),
            (b"\x03\x03\x03\x03", Instant::now() - TTL),
        ] {
            h.codes.push_back(Code {
                a,
                b,
                data: Bytes::copy_from_slice(data),
                at: t,
            });
            h.restore();
            assert!(p.lock().unwrap().ready.is_none());
        }
    }
}
