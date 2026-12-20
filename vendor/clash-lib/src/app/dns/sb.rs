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
}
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

/// Query the OS before creating our TUN and disregard its virtual addresses.
pub fn current_family(exclude: &str) -> u8 {
    let Some(n) = crate::app::net::get_outbound_interface() else {
        return 0;
    };
    family(&n.name, exclude, n.addr_v4, n.addr_v6)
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
