//! Linux auto_redirect. LAN DNS DNAT and local service replies have
//! separate scopes and separate, expiring nftables tables.
//! No shell, persistent firewall include, UCI writes, or DNS sidecar.
use crate::config::{only, string};
use anyhow::{Context, Result, ensure};
use ipnet::{IpNet, Ipv4Net};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use serde_json::Value;
use std::{
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr},
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

const LEASE_SECONDS: u64 = 120;
const RENEW_SECONDS: u64 = 45;
pub(crate) const NFT_PATHS: [&str; 4] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];

#[path = "local_reply.rs"]
mod local_reply;
use local_reply::ReplyRoute;

#[derive(Clone, Debug)]
struct Scope {
    interface: String,
    address: Ipv4Addr,
    source: Ipv4Net,
}

#[derive(Clone, Debug)]
pub struct Policy {
    device: String,
    gateway: Ipv4Net,
    target: Ipv4Addr,
    scope: Option<Scope>,
}

#[derive(Clone, Debug)]
struct Redirect {
    interface: String,
    address: Ipv4Addr,
    source: Ipv4Net,
    target: Ipv4Addr,
    device: String,
    gateway: Ipv4Net,
}

impl Scope {
    fn parse(v: &Value, device: &str) -> Result<Self> {
        only(v, "interface address source")?;
        let interface = string(v, "interface")?;
        ensure!(
            interface.len() <= 15
                && interface != "lo"
                && interface != device
                && interface.as_bytes()[0].is_ascii_alphanumeric()
                && interface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
            "lan_dns_redirect requires a distinct, literal LAN interface"
        );
        let address = string(v, "address")?.parse::<Ipv4Addr>()?;
        let source = string(v, "source")?.parse::<Ipv4Net>()?;
        ensure!(
            address.is_private()
                && source.addr() == source.network()
                && source.network().is_private()
                && source.broadcast().is_private()
                && source.prefix_len() >= 8,
            "lan_dns_redirect requires a private IPv4 address and canonical private source CIDR"
        );

        Ok(Self {
            interface: interface.to_owned(),
            address,
            source,
        })
    }

    fn detect(all: &[NetworkInterface]) -> io::Result<Self> {
        // A WAN, container bridge or the first enumerated interface is never a fallback.
        let mut candidates = all
            .iter()
            .filter(|i| i.name == "br-lan" && !i.internal)
            .flat_map(|i| &i.addr)
            .filter_map(|a| match a {
                Addr::V4(v) if v.ip.is_private() => Ipv4Net::with_netmask(v.ip, v.netmask?).ok(),
                _ => None,
            });
        let err = || {
            io::Error::other(
                "auto_redirect requires a unique private IPv4 on br-lan or an explicit lan_dns_redirect",
            )
        };
        let net = candidates.next().ok_or_else(err)?;
        if candidates.next().is_some()
            || !net.network().is_private()
            || !net.broadcast().is_private()
            || net.prefix_len() < 8
        {
            return Err(err());
        }
        Ok(Self {
            interface: "br-lan".into(),
            address: net.addr(),
            source: net.trunc(),
        })
    }
}

impl Policy {
    pub(crate) fn parse(tun: &Value, nets: &[IpNet], dns: &[IpAddr]) -> Result<Self> {
        let v = &tun["lan_dns_redirect"];
        let device = tun["interface_name"].as_str().unwrap_or("sb-rust");
        let scope = if v.is_null() {
            ensure!(
                device != "br-lan",
                "auto_redirect needs a distinct TUN interface"
            );
            None
        } else {
            Some(Scope::parse(v, device)?)
        };
        let gateway = nets
            .iter()
            .find_map(|n| if let IpNet::V4(v) = n { Some(*v) } else { None })
            .context("missing IPv4 TUN address")?;
        let target = dns
            .iter()
            .find_map(|ip| {
                if let IpAddr::V4(v) = ip {
                    Some(*v)
                } else {
                    None
                }
            })
            .context("lan_dns_redirect requires an IPv4 dns_address")?;
        ensure!(
            gateway.contains(&target)
                && target != gateway.addr()
                && !target.is_loopback()
                && !target.is_link_local()
                && (gateway.prefix_len() >= 31
                    || (target != gateway.network() && target != gateway.broadcast())),
            "use a reachable TUN peer as dns_address"
        );

        let policy = Self {
            device: device.to_owned(),
            gateway,
            target,
            scope,
        };
        if let Some(ref scope) = policy.scope {
            policy.bind(scope)?;
        }
        Ok(policy)
    }

    fn bind(&self, scope: &Scope) -> io::Result<Redirect> {
        if self.gateway.contains(&scope.address)
            || self.gateway.contains(&scope.source.network())
            || scope.source.contains(&self.gateway.network())
        {
            return Err(io::Error::other("LAN and TUN subnets must be disjoint"));
        }
        Ok(Redirect {
            interface: scope.interface.clone(),
            address: scope.address,
            source: scope.source,
            target: self.target,
            device: self.device.clone(),
            gateway: self.gateway,
        })
    }

    pub(crate) fn install(&self, mark: Option<u32>) -> io::Result<Box<dyn Send>> {
        let scope = match &self.scope {
            Some(s) => s.clone(),
            None => Scope::detect(&NetworkInterface::show().map_err(io::Error::other)?)?,
        };
        self.bind(&scope)?.install(mark)
    }

    #[cfg(test)]
    fn create(&self, table: &str) -> String {
        self.bind(self.scope.as_ref().unwrap())
            .unwrap()
            .create(table)
    }
    #[cfg(test)]
    fn renew(&self, table: &str) -> String {
        self.bind(self.scope.as_ref().unwrap())
            .unwrap()
            .renew(table)
    }
}

impl Redirect {
    fn check_links(&self) -> io::Result<()> {
        let all = NetworkInterface::show().map_err(io::Error::other)?;
        let local = all
            .iter()
            .filter(|i| i.name == self.interface && !i.internal)
            .flat_map(|i| &i.addr)
            .any(|a| match a {
                Addr::V4(v) if v.ip == self.address => v
                    .netmask
                    .and_then(|m| Ipv4Net::with_netmask(v.ip, m).ok())
                    .is_some_and(|n| {
                        n.contains(&self.source)
                            && self.address != n.network()
                            && self.address != n.broadcast()
                    }),
                _ => false,
            });
        let on_tun = all
            .iter()
            .any(|i| i.name == self.device && i.addr.iter().any(|a| a.ip() == self.gateway.addr()));
        if !local
            || !on_tun
            || all
                .iter()
                .any(|i| i.addr.iter().any(|a| a.ip() == self.target))
        {
            return Err(io::Error::other(format!(
                "LAN DNS: verify {}/{} on {}, {} on {}, and non-local TUN DNS {}",
                self.address,
                self.source,
                self.interface,
                self.gateway.addr(),
                self.device,
                self.target
            )));
        }
        if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim() != "1" {
            return Err(io::Error::other("LAN DNS requires Linux IPv4 forwarding"));
        }
        Ok(())
    }

    fn create(&self, table: &str) -> String {
        let mut rules = format!(
            "create table ip {table}\n\
             add set ip {table} local_dns {{ type ipv4_addr; flags timeout; timeout {LEASE_SECONDS}s; }}\n\
             add element ip {table} local_dns {{ {} timeout {LEASE_SECONDS}s }}\n\
             add chain ip {table} ingress_dns {{ type nat hook prerouting priority -105; policy accept; }}\n",
            self.address
        );
        for protocol in ["udp", "tcp"] {
            rules.push_str(&format!(
                "add rule ip {table} ingress_dns iifname \"{}\" ip saddr {} ip daddr @local_dns {protocol} dport 53 counter dnat to {}\n",
                self.interface, self.source, self.target
            ));
        }
        rules
    }

    fn renew(&self, table: &str) -> String {
        // Both changes commit together. There is no gap for in-flight DNS.
        format!(
            "flush set ip {table} local_dns\nadd element ip {table} local_dns {{ {} timeout {LEASE_SECONDS}s }}\n",
            self.address
        )
    }

    fn install(&self, mark: Option<u32>) -> io::Result<Box<dyn Send>> {
        self.check_links()?;
        let nft = NFT_PATHS
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .ok_or_else(|| io::Error::other("lan_dns_redirect needs the nft executable"))?;
        let table = format!("sb_rust_dns_{}", uuid::Uuid::new_v4().simple());
        let mut reply = mark.map(|m| {
            ReplyRoute::new(&self.device, m)?.with_lan(&self.interface, self.source)
        }).transpose()?;
        let mut rules = self.create(&table);
        if let Some(r) = &reply {
            rules.push_str(&r.create);
        }
        // One transaction. If either policy fails, the TUN runner rolls back.
        if let Err(error) = execute(nft, &rules) {
            // Some minimal Wrt kernels omit conntrack mark support. A failed
            // atomic transaction has installed nothing. Preserve the old
            // OUTPUT and DNS policy when only this extra match is unavailable.
            let Some(m) = mark else { return Err(error) };
            let prior = ReplyRoute::new(&self.device, m)?;
            execute(nft, &(self.create(&table) + &prior.create))?;
            eprintln!("auto_redirect forwarded TCP replies unavailable: {error}");
            reply = Some(prior);
        }
        let lease = Arc::new(Lease { nft, table, reply });
        if let Some(r) = &lease.reply {
            eprintln!("auto_redirect local replies active: {} -> main, mark {:#x}, table inet {}",
                self.device, r.mark, r.table);
        }
        eprintln!(
            "auto_redirect LAN DNS active: {} {} -> {}:53 -> {}:53 (UDP/TCP), table ip {}",
            self.interface, self.source, self.address, self.target, lease.table
        );
        let weak = Arc::downgrade(&lease);
        let config = self.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(RENEW_SECONDS)).await;
                let weak = weak.clone();
                let config = config.clone();
                let result = tokio::task::spawn_blocking(move || -> io::Result<()> {
                    if let Some(owner) = weak.upgrade() {
                        config.check_links()?;
                        owner.refresh(&config)?;
                    }
                    Ok(())
                })
                .await;
                match result {
                    Ok(Ok(())) => (),
                    Ok(Err(e)) => eprintln!("LAN DNS refresh failed, will retry: {e}"),
                    Err(e) => eprintln!("LAN DNS maintenance failed: {e}"),
                }
            }
        });
        Ok(Box::new(Guard {
            task,
            _lease: lease,
        }))
    }
}

// Only absolute system paths are accepted, and the validated batch travels on
// stdin. Do not let a hung nft hold TUN startup or shutdown indefinitely.
pub(crate) fn execute(nft: &str, input: &str) -> io::Result<()> {
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let start = Instant::now();
    let io_result = (|| {
        child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("nft stdin unavailable"))?
            .write_all(input.as_bytes())?;
        loop {
            if let Some(status) = child.try_wait()? {
                if status.success() {
                    return Ok(());
                }
                let mut log = String::new();
                if let Some(err) = child.stderr.take() {
                    let _ = err.take(1536).read_to_string(&mut log);
                }
                return Err(io::Error::other(format!("nft {status}: {}", log.trim())));
            }
            if start.elapsed() >= Duration::from_secs(2) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "nft exceeded 2 seconds",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    if io_result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    io_result
}

struct Lease {
    nft: &'static str,
    table: String,
    reply: Option<ReplyRoute>,
}

impl Lease {
    fn refresh(&self, config: &Redirect) -> io::Result<()> {
        let dns = config.renew(&self.table);
        let mut both = dns.clone();
        if let Some(r) = &self.reply {
            both.push_str(&r.renew);
        }
        if execute(self.nft, &both).is_ok() {
            return Ok(());
        }
        // A firewall reload can remove just one family. Renew both
        // independently on this slow path, even if one cannot be restored.
        let restore = |table: &str, renew: &str, create: &str| -> io::Result<()> {
            if let Err(e) = execute(self.nft, renew) {
                execute(self.nft, create).map_err(|r| {
                    io::Error::other(format!("{table}: {e}, restore failed: {r}"))
                })?;
                eprintln!("auto_redirect table restored: {table}");
            }
            Ok(())
        };
        let dns_status = restore(&self.table, &dns, &config.create(&self.table));
        if let Some(r) = &self.reply {
            restore(&r.table, &r.renew, &r.create)?;
        }
        dns_status
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(r) = &self.reply {
            if let Err(e) = execute(self.nft, &format!("delete table inet {}\n", r.table)) {
                eprintln!("Local reply cleanup for {}: {e}. Matching expires within {LEASE_SECONDS}s.", r.table);
            }
        }
        if let Err(e) = execute(self.nft, &format!("delete table ip {}\n", self.table)) {
            eprintln!(
                "LAN DNS cleanup for {}: {e}. New-flow matching expires within {LEASE_SECONDS}s.",
                self.table
            );
        } else {
            eprintln!("LAN DNS removed: {}", self.table);
        }
    }
}

struct Guard {
    task: tokio::task::JoinHandle<()>,
    _lease: Arc<Lease>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::translate;
    use serde_json::json;

    fn config() -> Value {
        serde_json::from_str(include_str!("../examples/linux-lan-dns-test.json")).unwrap()
    }

    #[test]
    fn udp_and_tcp_are_scoped_to_one_router_and_renew_without_changing_rules() {
        let plan = translate(&config(), None, true).unwrap().lan_dns.unwrap();
        let batch = plan.create("sb_test");
        assert_eq!(batch.matches("dnat to").count(), 2);
        assert!(batch.starts_with("create table ip sb_test\n"));
        assert!(batch.contains("192.168.10.2 timeout 120s"));
        assert!(batch.contains("hook prerouting priority -105"));
        for proto in ["udp", "tcp"] {
            assert!(batch.contains(&format!(
                "iifname \"br-lan\" ip saddr 192.168.10.0/24 ip daddr @local_dns {proto} dport 53 counter dnat to 172.18.0.2\n"
            )));
        }
        let update = plan.renew("sb_test");
        assert!(update.starts_with("flush set ip sb_test local_dns\n"));
        assert!(update.contains("add element ip sb_test local_dns { 192.168.10.2 timeout 120s }"));
        assert!(!update.contains("rule "));
        assert!(!batch.contains("fw4"));
    }

    #[test]
    fn accepts_single_client_and_non_default_tun_target() {
        let mut v = config();
        v["inbounds"][0]["lan_dns_redirect"]["source"] = json!("192.168.10.221/32");
        v["inbounds"][0]["address"][0] = json!("172.27.4.1/29");
        v["inbounds"][0]["dns_address"][0] = json!("172.27.4.5");
        let policy = translate(&v, None, false).unwrap().lan_dns.unwrap();
        let rules = policy.create("sb_test");
        assert!(rules.contains("ip saddr 192.168.10.221/32"));
        assert!(rules.contains("dnat to 172.27.4.5"));
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_addresses_and_interfaces() {
        for (k, v) in [
            ("interface", ""),
            ("interface", "lo"),
            ("interface", "sb-test"),
            ("interface", "br-lan*"),
            ("interface", "bad\"\nfoo"),
            ("interface", "br-lan; drop"),
            ("address", "0.0.0.0"),
            ("address", "198.51.100.1"),
            ("address", "::1"),
            ("address", "172.18.0.2"),
            ("source", "0.0.0.0/0"),
            ("source", "192.168.1.1/24"),
            ("source", "203.0.113.0/24"),
            ("source", "172.18.0.0/16"),
            ("unexpected", "yes"),
        ] {
            let mut profile = config();
            profile["inbounds"][0]["lan_dns_redirect"][k] = json!(v);
            assert!(translate(&profile, None, true).is_err(), "{k}={v}");
        }
        for bad in [
            json!([]),
            json!(["172.18.0.0"]),
            json!(["172.18.0.3"]),
            json!(["192.168.10.2"]),
            json!(["172.18.0.1"]),
        ] {
            let mut profile = config();
            profile["inbounds"][0]["dns_address"] = bad;
            assert!(translate(&profile, None, true).is_err());
        }
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn auto_redirect_only_discovers_one_specific_lan() {
        let mut profile: Value =
            serde_json::from_str(include_str!("../examples/linux-lan-dns-test.json")).unwrap();
        profile["inbounds"][0]["lan_dns_redirect"] = Value::Null;
        let parsed = crate::config::translate(&profile, None, true)
            .unwrap()
            .lan_dns
            .unwrap();
        assert!(parsed.scope.is_none());
        let iface = |ifname: &str, addr: &str| {
            NetworkInterface::new_afinet(
                ifname,
                addr.parse().unwrap(),
                Some("255.255.255.0".parse().unwrap()),
                None,
                2,
                false,
            )
        };
        let lan = iface("br-lan", "192.168.10.2");
        let wan = iface("eth0", "10.10.10.2");
        assert!(Scope::detect(std::slice::from_ref(&wan)).is_err());
        assert!(Scope::detect(&[iface("br-lan", "203.0.113.5")]).is_err());
        assert!(Scope::detect(&[lan.clone(), iface("br-lan", "192.168.11.2")]).is_err());
        let bound = parsed.bind(&Scope::detect(&[wan, lan]).unwrap()).unwrap();
        assert_eq!(bound.address.to_string(), "192.168.10.2");
        assert_eq!(bound.source.to_string(), "192.168.10.0/24");
        profile["inbounds"][0]["auto_redirect"] = json!("yes");
        assert!(crate::config::translate(&profile, None, true).is_err());
        profile["inbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("auto_redirect");
        assert!(
            crate::config::translate(&profile, None, true)
                .unwrap()
                .lan_dns
                .is_none()
        );
    }
}
