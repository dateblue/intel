//! Optional Linux HY2 UDP fan-in. No TUN, shell, sysctl, persistent firewall
//! writes, forwarding rule, or INPUT accept rule. Absent listen_ports is inert.
use crate::{config, lan_dns};
use anyhow::{Context, Result, ensure};
use clash_lib::Hy2Ports;
use serde_json::Value;
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

#[derive(Clone, Debug)]
pub(crate) struct Redirect {
    target: SocketAddr,
    ports: Hy2Ports,
}

impl Redirect {
    pub(crate) fn parse(input: &Value, all: &[Value], existing: &[Self]) -> Result<Self> {
        let target = config::bind(input)?;
        ensure!(target.ip().is_unspecified(), "listen_ports needs listen :: or 0.0.0.0");
        let ports = config::hy2_config::pool(&input["listen_ports"])
            .context("invalid HY2 listen_ports")?;
        ensure!(ports.first() >= 1024, "do not redirect privileged ports");
        ensure!(ports.canonical().len() <= 2048, "too many separate listen_ports ranges");
        for listener in all {
            if let Some(n) = listener["listen_port"].as_u64().and_then(|v| u16::try_from(v).ok()) {
                ensure!(!ports.contains(n), "HY2 listen_ports overlaps configured listener {n}");
            }
        }
        ensure!(existing.iter().all(|r| !r.ports.intersects(&ports)),
                "overlapping HY2 listen_ports");
        Ok(Self { target, ports })
    }

    fn create(&self, name: &str) -> String {
        // Generated identifiers and decimal port intervals only. NAT runs
        // after conventional dstnat, and never matches routed transit traffic.
        let family = if self.target.is_ipv4() { "meta nfproto ipv4 " } else { "" };
        let ports = self.ports.canonical();
        let target = self.target.port();
        format!(
            "create table inet {name}\n\
             add set inet {name} alive {{ type inet_proto; flags timeout; timeout 120s; }}\n\
             add element inet {name} alive {{ 17 timeout 120s }}\n\
             add chain inet {name} ingress_hy2 {{ type nat hook prerouting priority -95; policy accept; }}\n\
             add rule inet {name} ingress_hy2 iifname != \"lo\" {family}fib daddr type local ct direction original meta l4proto @alive udp dport {{ {ports} }} counter redirect to :{target}\n"
        )
    }

    pub(crate) fn install(self) -> Result<Guard> {
        let nft = lan_dns::NFT_PATHS.into_iter().find(|p| Path::new(p).is_file())
            .context("HY2 listen_ports requires nft and CAP_NET_ADMIN")?;
        // Refuse to divert traffic if another daemon owns the target socket.
        let probe = std::net::UdpSocket::bind(self.target)
            .context("cannot reserve HY2 listen_port")?;
        let name = format!("sb_rust_hy2_{}", uuid::Uuid::new_v4().simple());
        let create = self.create(&name);
        let renew = format!(
            "flush set inet {name} alive\nadd element inet {name} alive {{ 17 timeout 120s }}\n"
        );
        lan_dns::execute(nft, &create).context("cannot install HY2 listen_ports")?;
        drop(probe);
        eprintln!("HY2 UDP {} -> {}, nft inet {name}", self.ports.canonical(), self.target);
        let lease = Arc::new(Lease { name, nft });
        let weak = Arc::downgrade(&lease);
        let task = tokio::spawn(async move {
            let create = Arc::new(create);
            let renew = Arc::new(renew);
            loop {
                tokio::time::sleep(Duration::from_secs(45)).await;
                let Some(owner) = weak.upgrade() else { break };
                let (create, renew) = (create.clone(), renew.clone());
                let result = tokio::task::spawn_blocking(move || -> io::Result<()> {
                    // Recreate only our unique table if nftables was reloaded.
                    lan_dns::execute(owner.nft, &renew)
                        .or_else(|_| lan_dns::execute(owner.nft, &create))
                }).await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => eprintln!("HY2 port refresh failed: {e}"),
                    Err(e) => eprintln!("HY2 port maintenance failed: {e}"),
                }
            }
        });
        Ok(Guard { task, _lease: lease })
    }
}

struct Lease {
    name: String,
    nft: &'static str,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Err(e) = lan_dns::execute(self.nft, &format!("delete table inet {}\n", self.name)) {
            eprintln!("HY2 cleanup failed: {e}. New matches expire within 120 seconds.");
        }
    }
}

pub(crate) struct Guard {
    task: tokio::task::JoinHandle<()>,
    _lease: Arc<Lease>,
}

impl Drop for Guard {
    fn drop(&mut self) { self.task.abort(); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn narrow_redirect_only() {
        let spec = json!({"listen":"::","listen_port":2087,"listen_ports":["30000:40000"]});
        let r = Redirect::parse(&spec, std::slice::from_ref(&spec), &[]).unwrap();
        let batch = r.create("ut");
        assert!(batch.contains("fib daddr type local ct direction original"));
        assert!(batch.contains("udp dport { 30000-40000 } counter redirect to :2087"));
        assert!(!batch.contains("tcp") && !batch.contains("flush ruleset"));
        assert!(Redirect::parse(&spec, &[], &[r]).is_err());
        assert!(Redirect::parse(&spec, &[json!({"listen_port":32700})], &[]).is_err());
    }
}
