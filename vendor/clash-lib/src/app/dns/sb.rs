//! Ordered DNS decisions for the SB Rust profile. Rules are compiled once.
//! Internal lookups never hand a synthetic IP back to a dialer.
use super::{
    RuleSets,
    config::{Config, NameServer},
};
use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, RecordType},
};
use std::{collections::HashMap, net::IpAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Hosts,
    Fake,
    Real(usize),
}
#[derive(Clone, Debug)]
pub enum Action {
    Route(Target),
    Evaluate(usize, String),
    Respond,
    Code(ResponseCode),
}
#[derive(Default, Clone, Debug)]
pub struct Match {
    pub domains: Vec<String>,
    pub suffix: Vec<String>,
    pub keyword: Vec<String>,
    pub sets: Vec<String>,
    pub networks: Vec<ipnet::IpNet>,
    pub private: bool,
    pub types: Vec<RecordType>,
    pub prefer_hosts: bool,
    pub response: Option<String>,
    pub rcode: Option<ResponseCode>,
    pub invert: bool,
    pub children: Vec<Match>,
    pub disjunction: bool,
}
pub fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified()
        }
        IpAddr::V6(v) => {
            v.is_unique_local()
                || v.is_unicast_link_local()
                || v.is_loopback()
                || v.is_unspecified()
        }
    }
}
impl Match {
    pub(crate) fn applies(
        &self,
        host: &str,
        ty: RecordType,
        local: bool,
        sets: &RuleSets,
        previous: &HashMap<String, (usize, Message)>,
    ) -> bool {
        if !self.children.is_empty() {
            let it = self
                .children
                .iter()
                .map(|c| c.applies(host, ty, local, sets, previous));
            return it.fold(!self.disjunction, |a, b| {
                if self.disjunction { a || b } else { a && b }
            }) != self.invert;
        }
        let mut reply = None;
        if let Some(key) = &self.response {
            let Some((_, msg)) = previous.get(key) else {
                return false;
            };
            reply = Some(msg);
        }
        let check = || {
            if self.prefer_hosts && !local {
                return false;
            }
            if !self.types.is_empty() && !self.types.contains(&ty) {
                return false;
            }
            if let Some(code) = self.rcode
                && reply.is_none_or(|r| r.metadata.response_code != code)
            {
                return false;
            }
            let mut any = self.domains.is_empty()
                && self.suffix.is_empty()
                && self.keyword.is_empty()
                && self.networks.is_empty()
                && !self.private;
            any |= self.domains.iter().any(|d| d == host)
                || self.suffix.iter().any(|s| {
                    if s.starts_with('.') {
                        host.ends_with(s)
                    } else {
                        host == s || host.strip_suffix(s).is_some_and(|pre| pre.ends_with('.'))
                    }
                })
                || self.keyword.iter().any(|p| host.contains(p));
            let mut in_set = self.sets.is_empty();
            if let Some(msg) = reply {
                for a in &msg.answers {
                    let ip = match a.data {
                        RData::A(v) => IpAddr::V4(v.0),
                        RData::AAAA(v) => IpAddr::V6(v.0),
                        _ => continue,
                    };
                    any |= self.networks.iter().any(|n| n.contains(&ip))
                        || (self.private && private(ip));
                    if !in_set {
                        in_set = sets.matches_ip(&self.sets, ip)
                    }
                }
            } else if !in_set {
                in_set = sets.matches(&self.sets, host)
            }
            any && in_set
        };
        check() != self.invert
    }
}
#[derive(Debug, Clone)]
pub struct Rule {
    pub when: Match,
    pub action: Action,
    pub cache: bool,
    pub optimistic: bool,
    pub ttl: Option<u32>,
}
#[derive(Clone, Debug)]
pub struct Upstream {
    pub(crate) ns: NameServer,
    pub direct: bool,
    pub tag: String,
}
impl Upstream {
    pub fn new(tag: String, url: &str, detour: Option<String>, direct: bool) -> Result<Self> {
        let mut servers = Config::parse_nameserver(&[url.to_string()])?;
        ensure!(servers.len() == 1, "invalid DNS upstream {tag}");
        let mut ns = servers.remove(0);
        ns.proxy = detour;
        Ok(Self { ns, tag, direct })
    }
}
#[derive(Default, Clone, Debug)]
pub struct Plan {
    pub timeout: Option<std::time::Duration>,
    pub sniff: Option<Sniff>,
    pub resolve: HashMap<usize, Resolve>,
    pub events: Option<tokio::sync::watch::Receiver<u8>>,
    pub servers: Vec<Upstream>,
    pub rules: Vec<Rule>,
    pub fallback: usize,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub strategy: String,
    pub family: u8,
    pub reverse: bool,
    pub optimistic: bool,
    pub disable_cache: bool,
    pub capacity: usize,
    pub stale: u64,
    pub tun_name: String,
    pub legacy_fake: bool,
    pub nodes: HashMap<String, usize>,
    // Tags, not hostnames: HY2 and TCP can legitimately use different
    // preferences for the same server. The upstream is still host-scoped.
    pub node_strategies: HashMap<String,String>,
}
impl Plan {
    pub fn node_strategy(&self, tag: &str) -> &str {
        self.node_strategies.get(tag).map(String::as_str).unwrap_or_else(||match self.strategy.as_str(){
            "ipv4_only"|"ipv6_only"=>&self.strategy,
            _=>"prefer_ipv6"
        })
    }
}
type TransportLog=std::collections::BTreeMap<String,(u64,&'static str,std::time::Instant)>;
static TRANSPORT:std::sync::Mutex<TransportLog>=std::sync::Mutex::new(TransportLog::new());

pub(crate) fn transport_stats()->serde_json::Value{
    let current=crate::proxy::utils::quic_dial::epoch();
    let sessions:Vec<_>=TRANSPORT.lock().unwrap().iter().filter(|(_,v)|v.0==current)
        .map(|(tag,(_,family,at))|serde_json::json!({"node":tag,"family":family,"age_s":at.elapsed().as_secs()})).collect();
    let cdn_edges:Vec<_>=sb_cdn::edge_views(current).into_iter().map(|v|serde_json::json!({
        "node":v.node,"slot":v.slot,"id":v.id,"family":if v.v6{"IPv6"}else{"IPv4"},
        "primary":v.opened,"slow":v.slow,"down":v.down,"up":v.up,"failures":v.failures,"cooling":v.cooling
    })).collect();
    let cdn_xmux:std::collections::BTreeMap<_,_>=sb_cdn::snapshot().into_iter().collect();
    let xmux:std::collections::BTreeMap<_,_>=sb_h2::mux_stats::snapshot().into_iter().collect();
    let attempts = crate::proxy::utils::dial_status::snapshot(current);
    let delivery:Vec<_>=sb_h2::link::snapshot(current).into_iter().map(|s|serde_json::json!({
        "node":s.node,"edge":s.edge,"transport":s.transport,"v6":s.v6,"counters":s.counters,
        "up":s.directions[0],"down":s.directions[1]
    })).collect();
    serde_json::json!({"peers":sessions,"delivery":delivery,"xmux":xmux,"cdn_xmux":cdn_xmux,"cdn_edges":cdn_edges,"quic_attempts":attempts})
}
pub(crate) fn peer_ready(stamp:u64, tag:&str, addr:std::net::SocketAddr) {
    if stamp != crate::proxy::utils::quic_dial::epoch() { return; }
    let family=if addr.is_ipv6() {"IPv6"} else {"IPv4"};
    tracing::debug!(family, "node transport ready");
    #[cfg(target_os="android")]
    crate::dashboard::transport(stamp,tag,addr);
    let mut log=TRANSPORT.lock().unwrap();
    if stamp!=crate::proxy::utils::quic_dial::epoch(){return;}
    if let Some(value)=log.get_mut(tag){
        *value=(stamp,family,std::time::Instant::now());
    }else{
        if log.len()>=256 && let Some(key)=log.iter().min_by_key(|(_,v)|v.2).map(|(k,_)|k.clone()){log.remove(&key);}
        log.insert(tag.to_owned(),(stamp,family,std::time::Instant::now()));
    }
}

#[cfg(target_os="android")]
pub fn panel_status() -> String {
    crate::dashboard::snapshot(crate::proxy::utils::quic_dial::epoch())
}

#[cfg(target_os="android")]
pub fn configure_panel(config:&serde_json::Value) {
    crate::dashboard::configure(config,crate::proxy::utils::quic_dial::epoch());
}

#[cfg(target_os="android")]
pub fn advance_link() { crate::proxy::utils::quic_dial::link_changed(); }

pub fn rcode(s: &str) -> Result<ResponseCode> {
    Ok(match s.to_ascii_uppercase().as_str() {
        "NOERROR" => ResponseCode::NoError,
        "NXDOMAIN" => ResponseCode::NXDomain,
        "REFUSED" => ResponseCode::Refused,
        "SERVFAIL" => ResponseCode::ServFail,
        "FORMERR" => ResponseCode::FormErr,
        "NOTIMP" => ResponseCode::NotImp,
        _ => anyhow::bail!("unsupported DNS rcode {s}"),
    })
}
pub fn qtype(s: &str) -> Result<RecordType> {
    if let Ok(n) = s.parse::<u16>() {
        return Ok(RecordType::from(n));
    }
    Ok(s.to_ascii_uppercase().parse()?)
}
/// 0 unknown, 1 IPv4, 2 IPv6, 3 dual. Only actual physical egress is relevant.
pub fn family(
    name: &str,
    tun: &str,
    v4: Option<std::net::Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
) -> u8 {
    if name.is_empty() || name.eq_ignore_ascii_case(tun) || name == "lo" {
        return 0;
    }
    let a = v4.is_some_and(|v| {
        !v.is_unspecified() && !v.is_link_local() && !v.is_loopback() && !v.is_multicast()
    });
    let b = v6.is_some_and(|v| {
        v.segments()[0] & 0xe000 == 0x2000
            && !(v.segments()[0] == 0x2001 && v.segments()[1] == 0xdb8)
    });
    if !b && v6.is_some_and(|v| v.is_unique_local()) {
        return 0;
    }
    u8::from(a) + 2 * u8::from(b)
}
pub fn suppress_public_aaaa(
    only_v4: bool,
    direct: bool,
    do_bit: bool,
    ad: bool,
    ok: bool,
    ips: &[IpAddr],
) -> bool {
    only_v4
        && direct
        && !do_bit
        && !ad
        && ok
        && !ips.is_empty()
        && ips
            .iter()
            .all(|ip| matches!(ip,IpAddr::V6(v) if v.segments()[0]&0xe000==0x2000))
}

// One immutable snapshot for both address families. Collect outside the lock.
// Never substitute a detected device for a user-selected interface.
#[cfg(any(target_os="linux",windows))]
type Egress = crate::app::net::OutboundInterface;
#[cfg(any(target_os="linux",windows))]
static PATHS: std::sync::RwLock<[Option<Egress>; 2]> = std::sync::RwLock::new([None, None]);

#[cfg(any(target_os="linux",windows))]
pub(crate) fn binding_for_family(original: &Egress, v6: bool) -> Option<Egress> {
    if !matches!(original, Egress::Detected(_)) { return None; }
    let paths = PATHS.read().unwrap_or_else(|e|e.into_inner());
    let selected = paths[usize::from(v6)].as_ref()?;
    if original.index == selected.index || !paths.iter().flatten().any(|i| i.index == original.index) {
        return None;
    }
    Some(selected.clone().detected())
}

#[cfg(any(target_os="linux",windows))]
#[doc(hidden)]
pub fn combined(v4: Option<u8>, v6: Option<u8>) -> u8 {
    let usable = v4.unwrap_or(0) & 1 | v6.unwrap_or(0) & 2;
    // A route without a usable source, or a global source without
    // a matching default route, is ambiguous during DHCP/RA changes.
    if v4.is_some_and(|m| m & 1 == 0) || v6.is_some_and(|m| m & 2 == 0)
        || (v4.unwrap_or(0) | v6.unwrap_or(0)) & !usable != 0 {
        return 0;
    }
    usable
}

#[cfg(any(target_os="linux",windows))]
pub(crate) fn refresh_paths(exclude: &str) -> (u8, bool) {
    let detect = |v6| crate::app::net::sys::for_family(v6)
        .filter(|n| !n.name.eq_ignore_ascii_case(exclude) && n.name != "lo");
    let next = [detect(false), detect(true)];
    let bits = |n: &Egress| family(&n.name, exclude, n.addr_v4, n.addr_v6);
    let mask = combined(next[0].as_ref().map(bits), next[1].as_ref().map(bits));
    let mut old = PATHS.write().unwrap_or_else(|e|e.into_inner());
    let changed = old.iter().zip(next.iter()).any(|(a,b)| match (a,b) {
        (Some(a),Some(b)) => a.index != b.index || a.name != b.name
            || a.addr_v4 != b.addr_v4 || a.addr_v6 != b.addr_v6,
        (None,None) => false,
        _ => true,
    });
    *old = next;
    (mask,changed)
}

pub fn current_family(exclude: &str) -> u8 {
    #[cfg(any(target_os="linux",windows))]
    { refresh_paths(exclude).0 }
    #[cfg(not(any(target_os="linux",windows)))]
    {
        let Some(n) = crate::app::net::get_outbound_interface() else { return 0; };
        family(&n.name, exclude, n.addr_v4, n.addr_v6)
    }
}

#[cfg(all(test,any(target_os="linux",windows)))]
#[test]
fn r25_routes_are_independent() {
    assert_eq!(combined(Some(1), Some(2)), 3);
    assert_eq!(combined(Some(3), Some(3)), 3);
    assert_eq!(combined(Some(1), None), 1);
    assert_eq!(combined(None, Some(2)), 2);
    assert_eq!(combined(Some(3), None), 0);
    assert_eq!(combined(Some(1), Some(0)), 0);
    assert_eq!(combined(None,None), 0);
}

#[derive(Clone, Debug)]
pub struct Sniff {
    pub ms: u64,
    pub http: bool,
    pub tls: bool,
}
#[derive(Clone, Debug)]
pub struct Resolve {
    pub route_only: bool,
    pub server: Option<usize>,
    pub strategy: String,
    pub cache: bool,
    pub optimistic: bool,
    pub ms: u64,
}
