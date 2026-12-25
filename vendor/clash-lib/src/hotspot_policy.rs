//! Narrow, data-only boundary between Android's interface monitor and the listener.
//! A profile cannot grant LAN access. Never interpret an invalid list as "allow all".
use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub net: Ipv4Net,
    pub port: u16,
    pub index: u32,
    pub(crate) clients: Vec<Ipv4Addr>,
}

impl Binding {
    // "10.23.45.240/24 7890 12 *" or an explicit comma-separated client list.
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split(' ');
        let net: Ipv4Net = parts.next()?.parse().ok()?;
        let port: u16 = parts.next()?.parse().ok()?;
        let index: u32 = parts.next()?.parse().ok()?;
        let list = parts.next()?;
        if parts.next().is_some()
            || index == 0
            || port < 1024
            || !(16..=30).contains(&net.prefix_len())
            || !net.addr().is_private()
            || net.addr() == net.network()
            || net.addr() == net.broadcast()
        {
            return None;
        }
        let mut b = Self {
            net,
            port,
            index,
            clients: Vec::new(),
        };
        if list != "*" {
            for part in list.split(',') {
                let ip: Ipv4Addr = part.parse().ok()?;
                if !b.is_neighbor(ip) || b.clients.len() >= 32 || b.clients.contains(&ip) {
                    return None;
                }
                b.clients.push(ip);
            }
        }
        Some(b)
    }

    fn is_neighbor(&self, ip: Ipv4Addr) -> bool {
        self.net.contains(&ip)
            && ip != self.net.addr()
            && ip != self.net.network()
            && ip != self.net.broadcast()
    }
    pub fn allows(&self, addr: IpAddr) -> bool {
        let IpAddr::V4(ip) = addr else { return false };
        self.is_neighbor(ip) && (self.clients.is_empty() || self.clients.contains(&ip))
    }
}

// Apply at the real DIRECT dial as well, after DNS (including mapped literals).
pub fn internet_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if let IpAddr::V6(addr) = ip {
        // Well-known NAT64 prefix must not turn the phone into a private-network relay.
        if addr.to_bits() >> 32 == (0x0064ff9bu128 << 64) {
            return internet_address(IpAddr::V4(Ipv4Addr::from(addr.to_bits() as u32)));
        }
    }
    ip.is_global() && !ip.is_multicast()
}
