//! Recover a local service's return path on Linux full-tunnel routers.
//! An nft return verdict alone would leave the RPDB's TUN decision intact.
//! A route/output mark change causes another route lookup after conntrack.
use super::LEASE_SECONDS;
use std::io;

#[derive(Debug)]
pub(super) struct ReplyRoute {
    pub table: String,
    pub mark: u32,
    pub create: String,
    pub renew: String,
}

impl ReplyRoute {
    /// Only the LAN explicitly bound to this policy can return a forwarded
    /// TCP connection. Track packet direction in conntrack, never by port.
    pub(super) fn with_lan(mut self, lan: &str, net: ipnet::Ipv4Net) -> io::Result<Self> {
        if lan.is_empty()
            || lan == "lo"
            || lan.len() > 15
            || net.prefix_len() < 8
            || !lan
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid reply LAN",
            ));
        }
        let table = &self.table;
        let net = net.trunc();
        let mark = self.mark;
        let lease = format!(
            "add element inet {table} active_lan {{ \"{lan}\" timeout {LEASE_SECONDS}s }}\n"
        );
        // Run after conntrack and mangle, before route lookup. Require DNAT
        // on THIS router and exclude hairpin traffic and all marked traffic.
        // No ordinary outbound LAN connection can satisfy these conditions.
        self.create.push_str(&format!(
            "add set inet {table} active_lan {{ type ifname; flags timeout; timeout {LEASE_SECONDS}s; }}\n\
             {lease}\
             add chain inet {table} lan_reply {{ type filter hook prerouting priority -139; policy accept; }}\n\
             add rule inet {table} lan_reply iifname @active_lan meta mark 0 meta l4proto tcp ip saddr {net} ip daddr != {net} ct direction reply ct status dnat ct mark 0 counter meta mark set {mark:#x}\n"
        ));
        self.renew
            .push_str(&format!("flush set inet {table} active_lan\n{lease}"));
        Ok(self)
    }

    pub(super) fn new(device: &str, mark: u32) -> io::Result<Self> {
        // The name becomes a quoted nft literal. Check it at the sink too.
        if mark == 0
            || device.is_empty()
            || device.len() > 15
            || device == "lo"
            || !device
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN reply policy",
            ));
        }
        let table = format!("sb_rust_reply_{}", uuid::Uuid::new_v4().simple());
        let element = format!(
            "add element inet {table} active_tun {{ \"{device}\" timeout {LEASE_SECONDS}s }}\n"
        );
        // Only local TCP/UDP replies that would otherwise leave via THIS
        // TUN. Neither FORWARD nor the original direction visits this rule.
        // Leave marks owned by other software alone. No connmark writes.
        let create = format!(
            "create table inet {table}\n\
             add set inet {table} active_tun {{ type ifname; flags timeout; timeout {LEASE_SECONDS}s; }}\n\
             {element}\
             add chain inet {table} local_reply {{ type route hook output priority -140; policy accept; }}\n\
             add rule inet {table} local_reply meta mark 0 oifname @active_tun meta l4proto {{ tcp, udp }} ct direction reply counter meta mark set {mark:#x}\n"
        );
        let renew = format!("flush set inet {table} active_tun\n{element}");
        Ok(Self {
            table,
            mark,
            create,
            renew,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unmarked_local_replies_that_would_enter_this_tun() {
        let r = ReplyRoute::new("sb-test", 0x1285).unwrap();
        assert!(r.create.contains("type route hook output priority -140"));
        assert!(r.create.contains("meta mark 0 oifname @active_tun meta l4proto { tcp, udp } ct direction reply counter meta mark set 0x1285"));
        assert_eq!(r.create.matches("add rule ").count(), 1);
        assert!(r.renew.contains("\"sb-test\" timeout 120s"));
        assert!(!r.renew.contains("chain"));
        assert!(!r.renew.contains("rule"));
        for disallowed in [
            "ct mark set",
            "dport",
            "sport",
            "fw4",
            "dnat",
            "hook input",
            "hook forward",
            "0x9a4",
        ] {
            assert!(!r.create.contains(disallowed));
        }
        assert!(
            ReplyRoute::new("sing-box", 2468)
                .unwrap()
                .create
                .ends_with("0x9a4\n")
        );
    }

    #[test]
    fn forwarded_dnat_is_bound_to_the_verified_lan_and_lease() {
        let scope = "192.168.10.0/24".parse().unwrap();
        let route = || ReplyRoute::new("sb-test", 2468).unwrap();
        let r = route().with_lan("br-lan", scope).unwrap();
        assert_eq!(r.create.matches("add rule ").count(), 2);
        assert!(r.create.contains("iifname @active_lan meta mark 0 meta l4proto tcp ip saddr 192.168.10.0/24 ip daddr != 192.168.10.0/24 ct direction reply ct status dnat ct mark 0 counter meta mark set 0x9a4"));
        assert!(r.renew.contains("active_lan { \"br-lan\" timeout 120s }"));
        assert_eq!(r.renew.matches("flush set").count(), 2);
        assert!(route().with_lan("br\\\"", scope).is_err());
        assert!(route().with_lan("lo", scope).is_err());
        assert!(
            route()
                .with_lan("br-lan", "0.0.0.0/0".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn reject_inactive_mark_or_ambiguous_interfaces() {
        assert!(ReplyRoute::new("sing-box", 0).is_err());
        for dev in [
            "",
            "lo",
            "tun*",
            "tun\"\n",
            "1234567890123456",
            "white space",
        ] {
            assert!(ReplyRoute::new(dev, 2468).is_err());
        }
    }
}
