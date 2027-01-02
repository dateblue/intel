//! R5.2 JSON subset. No boot-time protocol guessing or fallback to DIRECT.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value as J, json};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
};
use uuid::Uuid;
#[path = "controller.rs"]
mod controller;
#[path = "hy2_config.rs"]
pub(crate) mod hy2_config;
#[path = "dns.rs"]
mod dns;
#[path = "rules.rs"]
mod rules;
pub struct Plan {
    pub dns: Option<clash_lib::sb_dns::Plan>,
    pub tun_dns: Vec<IpAddr>,
    #[cfg(target_os = "linux")]
    pub lan_dns: Option<crate::lan_dns::Policy>,
    #[cfg(target_os = "linux")]
    pub(crate) hy2_redirects: Vec<crate::hy2_redirect::Redirect>,
    pub runtime: J,
    pub servers: Vec<J>,
    pub tun: bool,
}
pub fn string<'a>(v: &'a J, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|x| !x.is_empty())
        .with_context(|| format!("missing or empty {k}"))
}
pub fn only(v: &J, keys: &str) -> Result<()> {
    for k in v.as_object().context("expected object")?.keys() {
        ensure!(
            keys.split_whitespace().any(|s| s == k),
            "unsupported field {k}"
        );
    }
    Ok(())
}
fn flag(v: &J, k: &str, def: bool) -> Result<bool> {
    if v[k].is_null() {
        return Ok(def);
    }
    v[k].as_bool()
        .with_context(|| format!("invalid boolean {k}"))
}
pub fn port(v: &J, k: &str) -> Result<u16> {
    v[k].as_u64()
        .and_then(|i| u16::try_from(i).ok())
        .filter(|i| *i > 0)
        .with_context(|| format!("invalid {k}"))
}
pub fn uuid(v: &J) -> Result<Uuid> {
    let u = Uuid::parse_str(string(v, "uuid")?)?;
    ensure!(!u.is_nil(), "nil uuid");
    Ok(u)
}
fn items(v: &J) -> Result<&[J]> {
    if v.is_null() {
        return Ok(&[]);
    }
    Ok(v.as_array().context("expected list")?)
}
fn strings(v: &J) -> Result<Vec<&str>> {
    if let Some(s) = v.as_str() {
        return Ok(vec![s]);
    }
    items(v)?
        .iter()
        .map(|s| s.as_str().context("expected string"))
        .collect()
}
fn seconds(s: &str) -> Result<u64> {
    let (n, m) = match s.chars().last() {
        Some('s') => (s.trim_end_matches('s'), 1),
        Some('m') => (s.trim_end_matches('m'), 60),
        Some('h') => (s.trim_end_matches('h'), 3600),
        Some('d') => (s.trim_end_matches('d'), 86400),
        _ => bail!("expected number with s/m/h/d"),
    };
    let n = n
        .parse::<u64>()?
        .checked_mul(m)
        .context("interval overflow")?;
    ensure!(n > 0 && n <= 31536000, "invalid interval");
    Ok(n)
}
pub fn cc(v: &J) -> Result<&'static str> {
    Ok(match v["congestion_control"].as_str().unwrap_or("bbr") {
        "bbr3" | "bbrv3" => "bbr3",
        "bbr" => "bbr",
        "cubic" => "cubic",
        "new_reno" => "new_reno",
        _ => bail!("bad TUIC congestion_control"),
    })
}
pub(crate) fn vision_enabled(v: &J) -> Result<bool> {
    let enabled = flag(&v["transport"], "vision_inner_tls", false)?;
    let check = |node: &J| -> Result<()> {
        let flow = &node["flow"];
        ensure!(if enabled {
            flow.as_str() == Some(clash_lib::sb_vision::FLOW)
        } else {
            flow.is_null() || flow.as_str() == Some("")
        }, "direct Vision requires flow xtls-rprx-vision and transport.vision_inner_tls together for every user");
        Ok(())
    };
    if v["users"].is_null() {
        check(v)?;
    } else {
        for user in items(&v["users"])? { check(user)?; }
    }
    Ok(enabled)
}

pub(crate) fn mux_enabled(v: &J) -> Result<bool> {
    let t = &v["transport"];
    ensure!(t.get("fec").is_none(),
        "SB-XHTTP: remove transport.fec on both ends, use a boolean transport.xmux instead");
    match t.get("xmux") {
        None => Ok(false),
        Some(J::Bool(on)) => Ok(*on),
        _ => bail!("SB-XHTTP xmux must be a boolean"),
    }
}

pub fn direct(v: &J) -> Result<(&str, usize, bool)> {
    let t = &v["transport"];
    mux_enabled(v)?;
    only(t, "type mode path recovery_profile direct_receive_window vision_inner_tls reliable xmux")?;
    ensure!(!flag(t, "reliable", false)?, "SB-XHTTP replay is not available");
    vision_enabled(v)?;
    ensure!(
        t["type"] == "sbxhttp" && (t["mode"].is_null() || t["mode"] == "direct"),
        "invalid SB-XHTTP transport; choose direct or configure a separate ENC CDN node"
    );
    let p = t["path"].as_str().unwrap_or("/sbxhttp");
    ensure!(sb_h2::valid_path(p), "invalid SB-XHTTP path");
    let w = if t["direct_receive_window"].is_null() {
        0
    } else {
        usize::try_from(t["direct_receive_window"]
            .as_u64().context("window must be bytes")?)
            .context("window exceeds platform capacity")?
    };
    ensure!(
        w == 0 || (sb_h2::MIB..=16 * sb_h2::MIB).contains(&w),
        "window outside 1..16 MiB"
    );
    let profile = t["recovery_profile"].as_str().unwrap_or("default");
    ensure!(
        matches!(profile, "default" | "balanced" | "fast"),
        "bad profile"
    );
    Ok((p, w, profile == "fast"))
}
fn proxy(v: &J) -> Result<J> {
    let kind = string(v, "type")?;
    let tag = string(v, "tag")?;
    let server = string(v, "server")?;
    let t = &v["tls"];
    ensure!(t["enabled"] == true, "TLS required");
    let sni = t["server_name"].as_str().unwrap_or(server);
    ensure!(
        !flag(t, "insecure", false)?,
        "insecure TLS is disabled in R2. Use a trusted certificate or certificate_path"
    );
    let mut out = json!({"type":kind,"name":tag,"server":server});
    if kind == "hysteria2" {
        hy2_config::set_peer(v, &mut out)?;
    } else {
        out["port"] = json!(port(v, "server_port")?);
    }
    let allowed = "type tag server server_port tls domain_resolver ";
    match kind {
        "vless" if v["transport"]["mode"]=="cdn" => {
            only(v,&(allowed.to_owned()+"uuid transport encryption flow"))?;
            only(t,"enabled server_name alpn insecure certificate_path")?;
            let tr=&v["transport"];
            let mux = mux_enabled(v)?;
            only(tr,"type mode path cdn_protocol xmux cdn_ips")?;
            let mut peers=Vec::new();
            if let Some(raw)=tr.get("cdn_ips") {
                let list=raw.as_array().context("cdn_ips requires an array of 2 or 3 IP addresses")?;
                ensure!(mux && (2..=3).contains(&list.len()),"cdn_ips requires xmux=true and two or three distinct IPs");
                for item in list {
                    let ip=item.as_str().context("invalid cdn_ips entry")?
                        .parse::<std::net::IpAddr>().context("cdn_ips entries must be IP literals without ports")?.to_canonical();
                    ensure!(!ip.is_unspecified() && !ip.is_multicast() && !peers.contains(&ip),
                        "cdn_ips requires distinct unicast addresses");
                    peers.push(ip);
                }
                // Keep Yacd slot numbers in JSON order. multi::connect applies
                // the current address family policy after assigning the slots.
            }
            ensure!(tr["type"]=="sbxhttp" && (v["flow"].is_null() || v["flow"]==""),
                "ENC CDN requires SB-XHTTP, empty flow and standard TLS");
            let path=string(tr,"path")?;
            let protocol=if tr["cdn_protocol"].is_null() {"h2"} else {string(tr,"cdn_protocol")?};
            ensure!(matches!(protocol,"h2"|"h3"|"auto"),"invalid cdn_protocol");
            let alpn=&t["alpn"];
            let expected=match protocol {
                "h3"=>json!(["h3"]),
                "auto"=>json!(["h3","h2"]),
                _=>json!(["h2"]),
            };
            ensure!(alpn.is_null() || alpn==&expected,"CDN ALPN conflicts with cdn_protocol");
            let enc=string(v,"encryption")?;
            let ca=if t["certificate_path"].is_null(){None}else{Some(string(t,"certificate_path")?)};
            sb_cdn::Client::new(string(t,"server_name")?,path,enc,ca)?;
            out["network"]=json!("sb-enc-cdn");
            out["tls"]=json!(true);
            out["servername"]=json!(sni);
            out["uuid"]=json!(uuid(v)?.to_string());
            out["udp"]=json!(true);
            out["sb-cdn"]=json!({"path":path,"protocol":protocol,"encryption":enc,"ca":ca,"xmux":mux,"ips":peers});
        }
        "vless" => {
            only(v, &(allowed.to_owned() + "uuid transport flow"))?;
            if vision_enabled(v)? { out["flow"] = json!(clash_lib::sb_vision::FLOW); }
            only(t, "enabled server_name reality utls alpn insecure")?;
            let (path, w, fast) = direct(v)?;
            let r = &t["reality"];
            only(r, "enabled public_key short_id")?;
            ensure!(r["enabled"] == true, "REALITY required");
            let sid = string(r, "short_id")?;
            ensure!(
                sid.len() <= 16 && sid.len() % 2 == 0 && sid.bytes().all(|b| b.is_ascii_hexdigit()),
                "bad short_id"
            );
            use base64::Engine as _;
            let key = string(r, "public_key")?;
            let pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key)?;
            ensure!(
                pk.len() == 32 && pk.iter().any(|v| *v != 0),
                "bad public_key"
            );
            if !t["utls"].is_null() {
                only(&t["utls"], "enabled fingerprint")?;
                ensure!(
                    t["utls"]["enabled"] == true && t["utls"]["fingerprint"] == "chrome",
                    "R2 accepts chrome only"
                );
            }
            ensure!(
                t["alpn"].is_null() || t["alpn"] == json!(["h2"]),
                "only h2 is accepted"
            );
            out["uuid"] = json!(uuid(v)?.to_string());
            out["tls"] = json!(true);
            out["udp"] = json!(true);
            out["servername"] = json!(sni);
            out["client-fingerprint"] = json!("chrome");
            out["reality-opts"] = json!({"public-key":key,"short-id":sid});
            out["network"] = json!("xhttp");
            out["xhttp-opts"] =
                json!({"host":sni,"path":path,"mode":"sb-direct","direct-window":w,"fast":fast,"xmux":mux_enabled(v)?});
        }
        "tuic" | "hysteria2" => {
            only(t, "enabled server_name alpn insecure certificate_path")?;
            ensure!(
                t["alpn"].is_null() || t["alpn"] == json!(["h3"]),
                "QUIC requires h3"
            );
            out["alpn"] = json!(["h3"]);
            out["sni"] = json!(sni);
            out["password"] = json!(string(v, "password")?);
            if !t["certificate_path"].is_null() {
                out["ca"] = json!(string(t, "certificate_path")?)
            }
            if kind == "tuic" {
                only(
                    v,
                    &(allowed.to_owned()
                        + "uuid password congestion_control heartbeat udp_relay_mode zero_rtt_handshake udp_over_stream"),
                )?;
                let uot = flag(v, "udp_over_stream", false)?;
                ensure!(
                    !uot || v["udp_relay_mode"].is_null(),
                    "TUIC UDP modes conflict"
                );
                let relay = v["udp_relay_mode"].as_str().unwrap_or("native");
                ensure!(matches!(relay, "native" | "quic"), "bad relay");
                out["udp-relay-mode"] = json!(if uot { "uot-v2" } else { relay });
                out["uuid"] = json!(uuid(v)?.to_string());
                out["congestion-controller"] = json!(cc(v)?);
                out["reduce-rtt"] = json!(flag(v, "zero_rtt_handshake", false)?);
                out["heartbeat-interval"] =
                    json!(1000 * seconds(v["heartbeat"].as_str().unwrap_or("10s"))?);
                out["request-timeout"] = json!(15000);
            } else {
                only(v, &(allowed.to_owned() + "password up_mbps down_mbps obfs server_ports hop_interval hop_interval_max"))?;
                if !t["certificate_path"].is_null() {
                    out["ca"] = json!(string(t, "certificate_path")?)
                }
                for (from, to) in [("up_mbps", "up"), ("down_mbps", "down")] {
                    if !v[from].is_null() {
                        let n = v[from].as_u64().context("invalid Mbps")?;
                        ensure!((1..=1000).contains(&n), "R2 supports 1..1000 Mbps");
                        out[to] = json!(n);
                    }
                }
                if v["obfs"]["type"] == "gecko" {
                    out["gecko"] = hy2_config::gecko(&v["obfs"])?;
                } else if !v["obfs"].is_null() {
                    only(&v["obfs"], "type password")?;
                    ensure!(v["obfs"]["type"] == "salamander", "unsupported HY2 obfs");
                    out["obfs"] = json!("salamander");
                    out["obfs-password"] = json!(string(&v["obfs"], "password")?);
                }
            }
        }
        _ => bail!("unsupported outbound type {kind}"),
    }
    Ok(out)
}
pub fn bind(v: &J) -> Result<SocketAddr> {
    let ip = v["listen"]
        .as_str()
        .unwrap_or("127.0.0.1")
        .parse::<IpAddr>()?;
    Ok(SocketAddr::new(ip, port(v, "listen_port")?))
}
fn safe_token(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty() && s.trim() == s && !s.contains([',', '\r', '\n', '(', ')']),
        "invalid rule or tag"
    );
    Ok(())
}
fn map_route(
    root: &J,
    rt: &mut J,
    aliases: &HashMap<String, String>,
    has_tun: bool,
) -> Result<Vec<(usize, J)>> {
    let mut steps = vec![];
    let route = &root["route"];
    if !route.is_null() {
        only(
            route,
            "rules rule_set final auto_detect_interface default_domain_resolver",
        )?
    }
    let target = |s: &str| {
        aliases
            .get(s)
            .cloned()
            .context("unknown outbound in route or group")
    };
    let mut rs = vec![];
    let mut sets = json!({});
    for set in items(&route["rule_set"])? {
        only(
            set,
            "tag type format url path update_interval download_detour",
        )?;
        let name = string(set, "tag")?;
        safe_token(name)?;
        ensure!(sets.get(name).is_none(), "duplicate rule-set");
        ensure!(
            set["format"] == "binary",
            "only SRS binary inputs supported"
        );
        let mut provider = json!({"behavior":"classical","format":"srs"});
        match string(set, "type")? {
            "remote" => {
                let u = string(set, "url")?;
                ensure!(
                    u.starts_with("https://") && !u.contains('#'),
                    "HTTPS URL required"
                );
                provider["type"] = json!("http");
                if !set["download_detour"].is_null() {
                    ensure!(
                        target(string(set, "download_detour")?)? == "DIRECT",
                        "remote SRS currently requires direct download"
                    )
                }
                if !set["path"].is_null() {
                    provider["path"] = json!(string(set, "path")?)
                }
                provider["url"] = json!(u);
                provider["interval"] =
                    json!(seconds(set["update_interval"].as_str().unwrap_or("24h"))?);
            }
            "local" => {
                provider["type"] = json!("file");
                provider["path"] = json!(string(set, "path")?);
            }
            _ => bail!("bad SRS type"),
        }
        sets[name] = provider;
    }
    for (i, r) in items(&route["rules"])?.iter().enumerate() {
        if r["action"] == "hijack-dns" {
            only(r, "action protocol port network")?;
            ensure!(
                has_tun
                    && (r["port"] == 53 || r["port"].is_null())
                    && (r["protocol"].is_null() || r["protocol"] == "dns")
                    && r["network"].is_null(),
                "TUN only supports DNS interception on TCP/UDP 53"
            );
            continue;
        }
        if r["action"] == "sniff" {
            ensure!(rs.is_empty() && steps.is_empty(), "sniff must be first");
            only(r, "action sniffer timeout")?;
            steps.push((rs.len(), r.clone()));
            continue;
        }
        if r["action"] == "resolve" {
            ensure!(r["outbound"].is_null(), "resolve is a non-final action");
            let mut condition = r.clone();
            let keys = condition.as_object_mut().context("bad resolve rule")?;
            for key in [
                "action",
                "server",
                "strategy",
                "route_only",
                "timeout",
                "disable_cache",
                "disable_optimistic_cache",
            ] {
                keys.remove(key);
            }
            let predicate = rules::compile(&condition, &sets, root, 0)
                .with_context(|| format!("route.rules[{i}]"))?;
            steps.push((rs.len(), r.clone()));
            // The runtime intercepts this index and continues with resolved_ip.
            // Without an attached plan this position must fail closed.
            rs.push(format!("{predicate},REJECT"));
            continue;
        }
        let dst = match r["action"].as_str().unwrap_or("route") {
            "reject" => {
                ensure!(r["outbound"].is_null(), "reject cannot select an outbound");
                "REJECT".to_owned()
            }
            "route" => target(string(r, "outbound")?)?,
            k => bail!("unsupported route action {k}"),
        };
        let predicate =
            rules::compile(r, &sets, root, 0).with_context(|| format!("route.rules[{i}]"))?;
        rs.push(format!("{predicate},{dst}"));
    }
    let last = match route["final"].as_str() {
        Some(s) => target(s)?,
        None if aliases.len() == 1 => aliases.values().next().unwrap().clone(),
        None => bail!("route.final required with multiple outbounds"),
    };
    rs.push(format!("MATCH,{last}"));
    rt["rules"] = json!(rs);
    rt["rule-providers"] = sets;
    Ok(steps)
}
fn route_step(spec: &mut clash_lib::sb_dns::Plan, idx: usize, v: &J) -> Result<()> {
    use clash_lib::sb_dns::{Resolve, Sniff};
    let sniff = v["action"] == "sniff";
    let ms = if v["timeout"].is_null() {
        if sniff { 300 } else { 5000 }
    } else {
        let s = string(v, "timeout")?;
        if let Some(n) = s.strip_suffix("ms") {
            n.parse::<u64>()?
        } else {
            1000 * seconds(s)?
        }
    };
    ensure!((1..=10000).contains(&ms), "timeout outside 1ms..10s");
    if sniff {
        let names = strings(&v["sniffer"])?;
        ensure!(
            names.iter().all(|s| matches!(*s, "http" | "tls")),
            "only HTTP Host and TLS SNI over TCP are supported"
        );
        spec.sniff = Some(Sniff {
            ms,
            http: names.is_empty() || names.contains(&"http"),
            tls: names.is_empty() || names.contains(&"tls"),
        });
    } else {
        let server = if v["server"].is_null() {
            None
        } else {
            let tag = string(v, "server")?;
            Some(
                spec.servers
                    .iter()
                    .position(|n| n.tag == tag)
                    .context("resolve requires a real DNS server")?,
            )
        };
        let route_only = flag(v, "route_only", false)?;
        let cache = !flag(v, "disable_cache", false)?;
        let optimistic = !flag(v, "disable_optimistic_cache", false)?;
        ensure!(
            server.is_some() || (cache && optimistic),
            "resolve cache options require server"
        );
        let strategy = if v["strategy"].is_null() {
            spec.strategy.as_str()
        } else {
            string(v, "strategy")?
        };
        ensure!(
            matches!(
                strategy,
                "auto" | "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
            ),
            "invalid resolve strategy"
        );
        spec.resolve.insert(
            idx,
            Resolve {
                ms,
                route_only,
                server,
                strategy: strategy.to_owned(),
                cache,
                optimistic,
            },
        );
    }
    Ok(())
}
fn tun(v: &J, rt: &mut J, fd: Option<i32>, ipv6: bool, detect: bool) -> Result<()> {
    only(
        v,
        "tag type address mtu interface_name auto_route auto_redirect strict_route route_address route_exclude_address dns_mode dns_address lan_dns_redirect tcp_congestion_control",
    )?;
    ensure!(
        v["dns_mode"].is_null() || v["dns_mode"] == "hijack",
        "only TUN DNS hijack supported"
    );
    let mut cfg = json!({"enable":true,"dns-mode":"hijack","dns-hijack":["any:53","tcp://any:53"]});
    let mut ipv6_addr = false;
    let mut v4 = false;
    for addr in strings(&v["address"])? {
        let n = addr.parse::<ipnet::IpNet>()?;
        if n.addr().is_ipv4() {
            ensure!(!v4, "single v4 subnet required");
            cfg["gateway"] = json!(addr);
            v4 = true;
        } else if ipv6 {
            ensure!(!ipv6_addr, "only one IPv6 TUN subnet");
            ipv6_addr = true;
            cfg["gateway-v6"] = json!(addr);
        }
    }
    ensure!(v4, "TUN requires an IPv4 address");
    let mtu = v["mtu"].as_u64().unwrap_or(1500);
    ensure!((1280..=9000).contains(&mtu), "bad TUN mtu");
    cfg["mtu"] = json!(mtu);
    if let Some(fd) = fd {
        ensure!(fd >= 0, "invalid Android fd");
        ensure!(
            flag(v, "auto_route", true)?,
            "Android VPN requires auto_route"
        );
        for k in ["route_address", "route_exclude_address"] {
            for s in strings(&v[k])? {
                let n = s.parse::<ipnet::IpNet>()?;
                ensure!(
                    n.network() == n.addr(),
                    "Android route must be a network prefix"
                );
            }
        }
        cfg["device-id"] = json!(format!("fd://{fd}"));
        cfg["auto-route"] = json!(false);
        cfg["auto-detect-interface"] = json!(false);
    } else {
        let dev = v["interface_name"].as_str().unwrap_or("sb-rust");
        ensure!(
            dev.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
            "invalid TUN name"
        );
        cfg["device-id"] = json!(format!("dev://{dev}"));
        cfg["auto-route"] = json!(flag(v, "auto_route", true)?);
        cfg["auto-detect-interface"] = json!(detect);
        cfg["strict-route"] = json!(flag(v, "strict_route", true)?);
        for (key, dest) in [
            ("route_address", "route-address"),
            ("route_exclude_address", "route-exclude-address"),
        ] {
            let mut routes = vec![];
            for s in strings(&v[key])? {
                let n = s.parse::<ipnet::IpNet>()?;
                if ipv6 || n.addr().is_ipv4() {
                    routes.push(s)
                }
            }
            cfg[dest] = json!(routes);
        }
    }
    rt["tun"] = cfg;
    Ok(())
}
pub fn translate(root: &J, fd: Option<i32>, available_v6: bool) -> Result<Plan> {
    only(root, "log dns route experimental inbounds outbounds")?;
    let strategy = root["dns"]["strategy"].as_str().unwrap_or("auto");
    ensure!(
        matches!(
            strategy,
            "auto" | "ipv4_only" | "ipv6_only" | "prefer_ipv6" | "prefer_ipv4"
        ),
        "unsupported family strategy"
    );
    // A virtual dual-stack subnet must survive changes of the physical uplink.
    let dual = items(&root["inbounds"])?.iter().any(|v| {
        v["type"] == "tun"
            && v["address"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|ip| ip.as_str().is_some_and(|s| s.contains(':')))
            })
    });
    let ipv6 = (dual || available_v6 || strategy == "ipv6_only" || strategy == "prefer_ipv6")
        && strategy != "ipv4_only";
    let mut rt = json!({"mode":"rule","ipv6":ipv6,"allow-lan":false,"profile":{"store-selected":true,"store-fake-ip":false}});
    if !root["log"].is_null() {
        only(&root["log"], "level")?;
        rt["log-level"] = json!(string(&root["log"], "level")?);
    }
    let mut aliases = HashMap::new();
    let mut proxies = vec![];
    let mut groups = vec![];
    for v in items(&root["outbounds"])? {
        let kind = string(v, "type")?;
        let tag = string(v, "tag")?;
        safe_token(tag)?;
        ensure!(
            v["domain_resolver"].is_null() || !root["dns"].is_null(),
            "domain_resolver requires dns"
        );
        let alias = match kind {
            "direct" => "DIRECT",
            "block" => "REJECT",
            _ => tag,
        };
        ensure!(
            alias != tag
                || !matches!(tag, "GLOBAL" | "DIRECT" | "REJECT")
                || kind == "direct"
                || kind == "block",
            "reserved tag"
        );
        ensure!(
            aliases.insert(tag.to_owned(), alias.to_owned()).is_none(),
            "duplicate tag"
        );
    }
    for v in items(&root["outbounds"])? {
        let tag = string(v, "tag")?;
        match string(v, "type")? {
            "direct" | "block" => only(v, "type tag")?,
            "selector" | "urltest" => {
                let sel = v["type"] == "selector";
                only(
                    v,
                    if sel {
                        "type tag outbounds default"
                    } else {
                        "type tag outbounds url interval tolerance"
                    },
                )?;
                let mut list = strings(&v["outbounds"])?
                    .into_iter()
                    .map(|s| aliases.get(s).cloned().context("unknown group member"))
                    .collect::<Result<Vec<_>>>()?;
                ensure!(!list.is_empty(), "empty group");
                if let Some(x) = v["default"].as_str() {
                    let m = aliases.get(x).context("unknown selector default")?;
                    let i = list
                        .iter()
                        .position(|a| a == m)
                        .context("default is not a member")?;
                    list[..=i].rotate_right(1);
                }
                let mut g =
                    json!({"name":tag,"type":if sel{"select"}else{"url-test"},"proxies":list});
                if !sel {
                    g["url"] = json!(string(v, "url")?);
                    g["interval"] = json!(seconds(v["interval"].as_str().unwrap_or("5m"))?);
                    g["tolerance"] = json!(v["tolerance"].as_u64().unwrap_or(50));
                }
                groups.push(g);
            }
            _ => proxies.push(proxy(v).with_context(|| format!("outbound {tag}"))?),
        }
    }
    rt["proxies"] = json!(proxies);
    rt["proxy-groups"] = json!(groups);
    let mut listeners = vec![];
    let mut servers = vec![];
    let mut has_tun = false;
    let mut tun_dns = vec![];
    #[cfg(target_os = "linux")]
    let mut lan_dns = None;
    #[cfg(target_os = "linux")]
    let mut hy2_redirects = Vec::new();
    for (i, v) in items(&root["inbounds"])?.iter().enumerate() {
        let kind = string(v, "type")?;
        let name = v["tag"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("in-{i}"));
        safe_token(&name)?;
        match kind {
            "tun" => {
                ensure!(
                    !has_tun && !root["dns"].is_null(),
                    "TUN requires one DNS profile"
                );
                tun(
                    v,
                    &mut rt,
                    fd,
                    ipv6,
                    flag(&root["route"], "auto_detect_interface", true)?,
                )?;
                let nets = strings(&v["address"])?
                    .iter()
                    .map(|a| a.parse::<ipnet::IpNet>())
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for a in strings(&v["dns_address"])? {
                    let ip = a.parse::<IpAddr>()?;
                    if ip.is_ipv6() && !ipv6 {
                        continue;
                    }
                    ensure!(
                        nets.iter().any(|n| n.contains(&ip) && ip != n.addr())
                            && !ip.is_multicast()
                            && !ip.is_unspecified(),
                        "dns_address must be another address on the TUN subnet"
                    );
                    ensure!(
                        tun_dns.iter().all(|i: &IpAddr| i.is_ipv4() != ip.is_ipv4()),
                        "one dns_address per family"
                    );
                    tun_dns.push(ip)
                }
                // Only explicit Linux auto_redirect enables firewall changes.
                let redirect = flag(v, "auto_redirect", false)?;
                if redirect {
                    ensure!(
                        cfg!(target_os = "linux") && fd.is_none() && flag(v, "auto_route", true)?,
                        "auto_redirect requires Linux TUN with auto_route"
                    );
                    #[cfg(target_os = "linux")]
                    {
                        lan_dns = Some(crate::lan_dns::Policy::parse(v, &nets, &tun_dns)?);
                    }
                }
                // Older 2.7.4 profiles could opt in explicitly. This is
                // now a compatibility assertion, never a runtime switch.
                if let Some(value) = v.get("tcp_congestion_control") {
                    ensure!(
                        value.is_null() || value.as_str() == Some("bbrv3"),
                        "TUN uses BBRv3 automatically. Remove tcp_congestion_control"
                    );
                }
                has_tun = true;
            }
            "socks" | "mixed" | "http" | "hysteria2" => {
                let addr = bind(v)?;
                let mut l = json!({"type":kind,"name":name,"port":addr.port(),"listen":addr.ip().to_string()});
                if kind == "hysteria2" {
                    only(v, "type tag listen listen_port listen_ports tls users obfs")?;
                    if !v["obfs"].is_null() {
                        l["gecko"] = hy2_config::gecko(&v["obfs"])?;
                    }
                    if !v["listen_ports"].is_null() {
                        ensure!(cfg!(target_os = "linux") && fd.is_none(),
                                "HY2 listen_ports is available only on Linux servers");
                        #[cfg(target_os = "linux")]
                        {
                            let redirect = crate::hy2_redirect::Redirect::parse(
                                v, items(&root["inbounds"])?, &hy2_redirects,
                            )?;
                            hy2_redirects.push(redirect);
                        }
                    }
                    let tls = &v["tls"];
                    only(tls, "enabled certificate_path key_path alpn")?;
                    ensure!(
                        tls["enabled"] == true
                            && (tls["alpn"].is_null() || tls["alpn"] == json!(["h3"])),
                        "HY2 requires TLS/h3"
                    );
                    l["allow-lan"] = json!(true);
                    l["certificate"] = json!(string(tls, "certificate_path")?);
                    l["private-key"] = json!(string(tls, "key_path")?);
                    let mut users = vec![];
                    for (n, u) in items(&v["users"])?.iter().enumerate() {
                        only(u, "name password")?;
                        let p = string(u, "password")?;
                        ensure!(
                            p.is_ascii() && p.bytes().all(|b| b.is_ascii_graphic()),
                            "HY2 password must be header-safe"
                        );
                        users.push(json!({"name":u["name"].as_str().map(str::to_owned).unwrap_or_else(||format!("user-{n}")),"password":p}));
                    }
                    ensure!(!users.is_empty(), "empty HY2 users");
                    l["password"] = users[0]["password"].clone();
                    l["users"] = json!(users);
                } else {
                    only(v, "type tag listen listen_port")?;
                    ensure!(
                        addr.ip().is_loopback(),
                        "unauthenticated proxy restricted to loopback"
                    );
                }
                listeners.push(l);
            }
            "tuic" | "vless" => {
                ensure!(
                    cfg!(target_os = "linux"),
                    "R2 server profile requires Linux"
                );
                servers.push(v.clone());
            }
            _ => bail!("unsupported inbound {kind}"),
        }
    }
    ensure!(
        has_tun || !listeners.is_empty() || !servers.is_empty(),
        "no inbound"
    );
    if fd.is_some() {
        ensure!(has_tun, "Android requires TUN")
    }
    #[cfg(target_os = "linux")]
    ensure!(hy2_redirects.is_empty() || !has_tun, "HY2 listen_ports cannot be used with TUN");
    if !servers.is_empty() {
        ensure!(
            root["route"].is_null()
                && aliases.len() == 1
                && aliases.values().next().is_some_and(|s| s == "DIRECT")
                && !has_tun
                && root["dns"].is_null(),
            "R2 server supports direct egress with OS DNS only"
        );
    }
    rt["listeners"] = json!(listeners);
    let steps = map_route(root, &mut rt, &aliases, has_tun)?;
    let mut dns = if root["dns"].is_null() {
        // No DNS service: keep OS resolution, but do not let the Clash
        // DNS defaults silently suppress AAAA on the VPS. A dual-stack
        // result is ordered at connect time, including after a late RA.
        if fd.is_none() && !has_tun {
            rt["ipv6"] = json!(true);
        }
        rt["dns"] = json!({"enable":false,"ipv6":rt["ipv6"]});
        None
    } else {
        Some(dns::compile(root, &mut rt, &aliases, ipv6, available_v6)?)
    };
    if has_tun {
        for key in ["fake-ip-range", "fake-ip-range6"] {
            if let Some(s) = rt["dns"][key].as_str() {
                let pool = s.parse::<ipnet::IpNet>()?;
                ensure!(
                    pool.addr().is_ipv4() == (key == "fake-ip-range"),
                    "wrong FakeIP address family"
                );
                for addr in ["gateway", "gateway-v6"] {
                    if let Some(value) = rt["tun"][addr].as_str() {
                        let net = value.parse::<ipnet::IpNet>()?;
                        ensure!(
                            !pool.contains(&net.addr()) && !net.contains(&pool.addr()),
                            "FakeIP pool overlaps TUN"
                        );
                    }
                }
            }
        }
    }
    for (idx, v) in steps {
        route_step(
            dns.as_mut().context("sniff and resolve require DNS")?,
            idx,
            &v,
        )?;
    }
    let e = &root["experimental"];
    if !e.is_null() {
        only(e, "clash_api")?;
        let api = &e["clash_api"];
        only(api, "external_controller external_ui secret remote_domain")?;
        let a = string(api, "external_controller")?.parse::<SocketAddr>()?;
        let desktop = cfg!(any(target_os = "linux", windows)) && fd.is_none();
        let origins = controller::lan_origin(a, string(api, "secret")?, desktop)
            .map_err(anyhow::Error::msg)?;
        if let Some(origins) = origins {
            rt["external-controller-cors"] = json!({
                "allow-origins": origins,
                "allow-private-network": false
            });
        }
        rt["external-controller"] = json!(a.to_string());
        rt["secret"] = api["secret"].clone();
        if let Some(value) = api.get("remote_domain") {
            let names = strings(value)
                .context("remote_domain expects a hostname or an array of hostnames")?;
            let domains =
                controller::remote_domains(a, desktop, &names).map_err(anyhow::Error::msg)?;
            rt["sb-remote-domain"] = json!(domains);
            rt["external-ui"] = json!("yacd");
        }
        if !api["external_ui"].is_null() {
            let dir = string(api, "external_ui")?;
            rt["external-ui"] =
                json!(controller::ui_dir(dir, desktop).map_err(anyhow::Error::msg)?);
        } else if fd.is_some() {
            rt["external-ui"] = json!("yacd");
        }
    }
    Ok(Plan {
        runtime: rt,
        dns,
        tun_dns,
        #[cfg(target_os = "linux")]
        lan_dns,
        #[cfg(target_os = "linux")]
        hy2_redirects,
        servers,
        tun: has_tun,
    })
}
