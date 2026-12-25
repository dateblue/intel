//! Validate the R5.2 DNS profile before publishing it to the two DNS entry points.
use super::*;
use clash_lib::sb_dns::{self as sb, Action, Match, Rule, Target, Upstream};
fn name(s: &str) -> Result<String> {
    ensure!(
        !s.is_empty() && s.len() <= 254 && !s.contains([' ', '/', '\n', '\r', '#']),
        "invalid DNS name"
    );
    let n = s.trim_end_matches('.').to_ascii_lowercase();
    ensure!(!n.is_empty(), "empty DNS name");
    Ok(n)
}
fn list(v: &J) -> Result<Vec<String>> {
    strings(v)?.into_iter().map(name).collect()
}
fn resolver(v: &J) -> Result<Option<&str>> {
    if v.is_null() {
        return Ok(None);
    }
    if let Some(s) = v.as_str() {
        return Ok(Some(s));
    }
    only(v, "server strategy")?;
    Ok(Some(string(v, "server")?))
}
fn parse_when(
    v: &J,
    tags: &HashMap<String, Target>,
    sets: &J,
    bound: &HashSet<String>,
    depth: usize,
) -> Result<Match> {
    ensure!(depth <= 12, "DNS logical nesting exceeds limit");
    only(
        v,
        "type mode rules invert domain domain_suffix domain_keyword query_type rule_set preferred_by match_response ip_cidr ip_is_private rcode response_rcode action tag server disable_cache disable_optimistic_cache rewrite_ttl",
    )?;
    if depth > 0 {
        ensure!(
            [
                "action",
                "server",
                "tag",
                "disable_cache",
                "rewrite_ttl",
                "disable_optimistic_cache"
            ]
            .iter()
            .all(|k| v[*k].is_null()),
            "nested DNS rules must be predicates"
        )
    }
    let mut m = Match {
        invert: flag(v, "invert", false)?,
        ..Default::default()
    };
    if v["type"] == "logical" {
        only(
            v,
            "type mode rules invert action tag server disable_cache disable_optimistic_cache rewrite_ttl rcode",
        )?;
        m.disjunction = match string(v, "mode")? {
            "and" => false,
            "or" => true,
            _ => bail!("bad DNS logical mode"),
        };
        for r in items(&v["rules"])? {
            m.children
                .push(parse_when(r, tags, sets, bound, depth + 1)?)
        }
        ensure!(!m.children.is_empty(), "empty DNS logical rule");
        return Ok(m);
    }
    ensure!(
        (v["type"].is_null() || v["type"] == "default")
            && v["mode"].is_null()
            && v["rules"].is_null(),
        "invalid DNS predicate"
    );
    if !v["match_response"].is_null() && v["match_response"] != false {
        let key = if v["match_response"] == true {
            String::new()
        } else {
            string(v, "match_response")?.to_owned()
        };
        ensure!(
            bound.contains(&key),
            "DNS match_response requires an earlier evaluate"
        );
        m.response = Some(key)
    }
    m.domains = list(&v["domain"])?;
    m.suffix = list(&v["domain_suffix"])?;
    m.keyword = list(&v["domain_keyword"])?;
    for s in strings(&v["rule_set"])? {
        ensure!(sets.get(s).is_some(), "DNS references unknown rule_set {s}");
        m.sets.push(s.to_owned())
    }
    for k in strings(&v["preferred_by"])? {
        ensure!(
            tags.get(k) == Some(&Target::Hosts),
            "preferred_by requires the hosts server"
        );
        m.prefer_hosts = true
    }
    for ip in strings(&v["ip_cidr"])? {
        m.networks.push(ip.parse()?)
    }
    if !v["ip_is_private"].is_null() {
        ensure!(
            flag(v, "ip_is_private", false)?,
            "use invert for negative matches"
        );
        m.private = true
    }
    if !v["response_rcode"].is_null() {
        m.rcode = Some(sb::rcode(string(v, "response_rcode")?)?)
    }
    ensure!(
        m.response.is_some() || (m.networks.is_empty() && !m.private && m.rcode.is_none()),
        "IP/response_rcode requires match_response"
    );
    if !v["query_type"].is_null() {
        let qt = &v["query_type"];
        for q in qt
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(qt))
        {
            m.types.push(sb::qtype(
                &q.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| q.to_string()),
            )?)
        }
        ensure!(!m.types.is_empty(), "empty query_type")
    }
    for key in [
        "domain",
        "domain_suffix",
        "domain_keyword",
        "ip_cidr",
        "rule_set",
        "preferred_by",
    ] {
        ensure!(
            v[key].as_array().is_none_or(|v| !v.is_empty()),
            "empty DNS match {key}"
        )
    }
    Ok(m)
}
// Per-exchange budget across connection acquisition, retransmission and
// transport fallback. Zero or an omitted timeout retains the 10s default.
fn query_timeout(value: &J) -> Result<Option<std::time::Duration>> {
    if value.is_null() { return Ok(None); }
    let raw = value.as_str().context("dns.timeout must be a duration string")?;
    let (digits, unit) = if let Some(ms) = raw.strip_suffix("ms") {
        (ms, 1u64)
    } else if let Some(secs) = raw.strip_suffix('s') {
        (secs, 1000u64)
    } else {
        bail!("dns.timeout requires ms or s");
    };
    ensure!(!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
        "dns.timeout requires an integer duration");
    let ms = digits.parse::<u64>().context("invalid dns.timeout")?
        .checked_mul(unit).context("dns.timeout overflow")?;
    ensure!(ms <= 60_000, "dns.timeout exceeds 60s");
    Ok((ms != 0).then(|| std::time::Duration::from_millis(ms)))
}

fn check_listen_address(value: &J) -> Result<()> {
    let addr = value.as_str().context("expected DNS listen address")?.parse::<SocketAddr>()?;
    ensure!(
        addr.ip().is_loopback() && addr.port() != 0,
        "DNS listen must use loopback and a nonzero port"
    );
    Ok(())
}

pub(super) fn compile(
    root: &J,
    rt: &mut J,
    aliases: &HashMap<String, String>,
    ipv6: bool,
    available: bool,
) -> Result<sb::Plan> {
    let d = &root["dns"];
    only(
        d,
        "servers rules final strategy fake_ip_filter listen bootstrap optimistic reverse_mapping disable_cache cache_capacity independent_cache timeout",
    )?;
    let strategy = d["strategy"].as_str().unwrap_or("auto").to_owned();
    let tun = items(&root["inbounds"])?
        .iter()
        .find(|v| v["type"] == "tun");
    let tun_name = tun
        .and_then(|v| v["interface_name"].as_str())
        .unwrap_or("sb-rust")
        .to_owned();
    let mut plan = sb::Plan {
        timeout: query_timeout(&d["timeout"])?,
        strategy,
        reverse: flag(d, "reverse_mapping", true)?,
        disable_cache: flag(d, "disable_cache", false)?,
        capacity: if d["cache_capacity"].is_null() {
            4096
        } else {
            d["cache_capacity"].as_u64().context("invalid capacity")? as usize
        },
        family: if available { 3 } else { 0 },
        tun_name,
        ..Default::default()
    };
    ensure!(
        (1..=131072).contains(&plan.capacity),
        "DNS cache_capacity out of range"
    );
    if !d["independent_cache"].is_null() {
        ensure!(
            flag(d, "independent_cache", true)?,
            "DNS caches are isolated by upstream"
        )
    }
    if d["optimistic"].is_object() {
        let o = &d["optimistic"];
        only(o, "enabled timeout")?;
        plan.optimistic = flag(o, "enabled", false)?;
        plan.stale = seconds(o["timeout"].as_str().unwrap_or("30s"))?
    } else {
        plan.optimistic = flag(d, "optimistic", false)?;
        plan.stale = 30
    }
    let mut cfg = json!({"enable":true,"ipv6":ipv6,"use-hosts":true});
    let mut tags = HashMap::new();
    let mut fake = false;
    let mut host_tag = None;
    let mut upstream = vec![];
    let all = items(&d["servers"])?;
    for s in all {
        let tag = string(s, "tag")?;
        safe_token(tag)?;
        let target = match string(s, "type")? {
            "hosts" => {
                only(s, "type tag predefined")?;
                ensure!(host_tag.is_none(), "only one hosts table supported");
                host_tag = Some(tag);
                for (host, ips) in s["predefined"]
                    .as_object()
                    .context("hosts.predefined required")?
                {
                    let host = name(host)?;
                    let addrs = strings(ips)?
                        .into_iter()
                        .map(str::parse::<IpAddr>)
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    ensure!(
                        !addrs.is_empty()
                            && addrs.len() <= 64
                            && plan.hosts.insert(host, addrs).is_none(),
                        "empty/duplicate hosts entry"
                    )
                }
                Target::Hosts
            }
            "fakeip" => {
                only(s, "type tag inet4_range inet6_range")?;
                ensure!(!fake, "duplicate FakeIP pool");
                fake = true;
                cfg["enhanced-mode"] = json!("fake-ip");
                cfg["fake-ip-range"] = json!(s["inet4_range"].as_str().unwrap_or("198.18.0.0/15"));
                if ipv6 && !s["inet6_range"].is_null() {
                    cfg["fake-ip-range6"] = s["inet6_range"].clone()
                }
                Target::Fake
            }
            k @ ("udp" | "tcp" | "https" | "tls" | "quic") => {
                only(s, "type tag server server_port path domain_resolver detour")?;
                let host = string(s, "server")?;
                ensure!(
                    host.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b".:-".contains(&c)),
                    "invalid upstream host"
                );
                let host = if host.contains(':') {
                    format!("[{}]", host.parse::<std::net::Ipv6Addr>()?)
                } else {
                    host.to_owned()
                };
                let port = if s["server_port"].is_null() {
                    String::new()
                } else {
                    format!(":{}", port(s, "server_port")?)
                };
                ensure!(
                    s["path"].is_null() || k == "https" && s["path"] == "/dns-query",
                    "unsupported DNS path"
                );
                let path = if k == "https" { "/dns-query" } else { "" };
                let url = format!("{k}://{host}{port}{path}");
                let detour = if s["detour"].is_null() {
                    None
                } else {
                    let t = string(s, "detour")?;
                    let a = aliases
                        .get(t)
                        .with_context(|| format!("unknown DNS detour {t}"))?;
                    ensure!(a != "REJECT", "DNS detour cannot be block");
                    (a != "DIRECT").then(|| a.clone())
                };
                let index = upstream.len();
                let direct = detour.is_none() && tag == "dns_direct";
                plan.servers
                    .push(Upstream::new(tag.into(), &url, detour, direct)?);
                upstream.push(url);
                Target::Real(index)
            }
            k => bail!("unsupported DNS transport {k}"),
        };
        ensure!(
            tags.insert(tag.to_owned(), target).is_none(),
            "duplicate DNS server tag {tag}"
        )
    }
    ensure!(!upstream.is_empty(), "no real DNS upstream");
    for s in all {
        if let Some(t) = resolver(&s["domain_resolver"])? {
            ensure!(
                host_tag == Some(t) && plan.hosts.contains_key(&name(string(s, "server")?)?),
                "upstream domain_resolver needs a predefined hosts entry"
            );
            ensure!(
                s["domain_resolver"].get("strategy").is_none(),
                "use dns.strategy for bootstrap addresses"
            )
        }
    }
    let get = |tag: &str| {
        tags.get(tag)
            .copied()
            .with_context(|| format!("unknown DNS server {tag}"))
    };
    let real = |tag: &str| -> Result<usize> {
        match get(tag)? {
            Target::Real(i) => Ok(i),
            _ => bail!("real DNS upstream required for {tag}"),
        }
    };
    plan.fallback = if d["final"].is_null() {
        0
    } else {
        real(string(d, "final")?)?
    };
    if !tags.contains_key("dns_direct")
        && all
            .iter()
            .find(|s| s["tag"] == plan.servers[plan.fallback].tag)
            .is_some_and(|s| s["detour"].is_null())
    {
        plan.servers[plan.fallback].direct = true
    }
    let default_node = &root["route"]["default_domain_resolver"];
    let default_target = resolver(default_node)?
        .map(real)
        .transpose()?
        .unwrap_or(plan.fallback);
    for node in items(&root["outbounds"])? {
        let explicit = &node["domain_resolver"];
        if node["server"].is_null() {
            continue;
        }
        let idx = resolver(explicit)?
            .map(real)
            .transpose()?
            .unwrap_or(default_target);
        let selected = explicit.get("strategy").or_else(|| {
            if explicit.is_null() { default_node.get("strategy") } else { None }
        });
        if let Some(value) = selected {
            let s = value.as_str().context("invalid domain_resolver.strategy")?;
            ensure!(matches!(s, "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" | "auto"),
                "unsupported domain_resolver.strategy");
            plan.node_strategies.insert(string(node,"tag")?.to_owned(),s.to_owned());
        }
        let ns = &plan.servers[idx];
        let def = all.iter().find(|s| s["tag"] == ns.tag).unwrap();
        ensure!(
            def["detour"].is_null()
                || def["detour"]
                    .as_str()
                    .and_then(|t| aliases.get(t))
                    .is_some_and(|a| a == "DIRECT"),
            "node DNS resolver must be direct to prevent loops"
        );
        let key = name(string(node, "server")?)?;
        ensure!(
            plan.nodes
                .insert(key, idx)
                .is_none_or(|before| before == idx),
            "same node hostname has conflicting resolvers"
        )
    }
    let mut bound = HashSet::new();
    for (i, r) in items(&d["rules"])?.iter().enumerate() {
        let when = parse_when(r, &tags, &rt["rule-providers"], &bound, 0)
            .with_context(|| format!("dns.rules[{i}]"))?;
        let k = r["action"].as_str().unwrap_or("route");
        ensure!(
            r["tag"].is_null() || k == "evaluate",
            "tag only applies to evaluate"
        );
        ensure!(
            r["rcode"].is_null() || k == "predefined",
            "rcode requires predefined"
        );
        ensure!(
            r["server"].is_null() || matches!(k, "route" | "evaluate"),
            "unexpected server"
        );
        let action = match k {
            "route" => Action::Route(get(string(r, "server")?)?),
            "evaluate" => {
                let key = r["tag"].as_str().unwrap_or_default().to_owned();
                bound.insert(key.clone());
                Action::Evaluate(real(string(r, "server")?)?, key)
            }
            "respond" => {
                ensure!(
                    bound.contains(when.response.as_deref().unwrap_or_default()),
                    "respond requires preceding evaluate"
                );
                Action::Respond
            }
            "predefined" => Action::Code(sb::rcode(string(r, "rcode")?)?),
            "reject" => Action::Code(sb::rcode("REFUSED")?),
            _ => bail!("unsupported DNS action {k}"),
        };
        let ttl = if r["rewrite_ttl"].is_null() {
            None
        } else {
            Some(u32::try_from(
                r["rewrite_ttl"].as_u64().context("bad rewrite_ttl")?,
            )?)
        };
        plan.rules.push(Rule {
            when,
            action,
            ttl,
            cache: !flag(r, "disable_cache", false)?,
            optimistic: !flag(r, "disable_optimistic_cache", false)?,
        });
    }
    plan.legacy_fake = plan.rules.is_empty() && fake;
    ensure!(
        plan.rules.is_empty() || d["fake_ip_filter"].is_null(),
        "use ordered rules instead of mixing fake_ip_filter with dns.rules"
    );
    if !plan.hosts.is_empty() {
        rt["hosts"] = json!(plan.hosts)
    }
    cfg["nameserver"] = json!([upstream[plan.fallback]]);
    cfg["proxy-server-nameserver"] = json!([upstream[default_target]]);
    cfg["default-nameserver"] = if d["bootstrap"].is_null() {
        json!(["223.5.5.5", "223.6.6.6"])
    } else {
        d["bootstrap"].clone()
    };
    let listen = &d["listen"];
    if !listen.is_null() {
        // Preserve the legacy UDP-only string. TCP must be explicitly enabled.
        if let Some(endpoints) = listen.as_object() {
            only(listen, "udp tcp")?;
            ensure!(!endpoints.is_empty(), "empty dns.listen");
            for (protocol, value) in endpoints {
                check_listen_address(value).with_context(|| format!("dns.listen.{protocol}"))?;
            }
        } else {
            check_listen_address(listen)?;
        }
        cfg["listen"] = listen.clone();
    }
    cfg["fake-ip-filter"] = json!(strings(&d["fake_ip_filter"])?);
    rt["dns"] = cfg;
    Ok(plan)
}
