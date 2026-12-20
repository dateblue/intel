//! Preserve the R5.2 rule groups. Never flatten a conjunction into top-level routes.
use super::*;
fn group(op: &str, mut xs: Vec<String>) -> Result<String> {
    ensure!(!xs.is_empty(), "empty predicate");
    if xs.len() == 1 && op != "NOT" {
        return Ok(xs.pop().unwrap());
    }
    Ok(format!("{op},(({}))", xs.join("),(")))
}
fn nums(v: &J) -> Result<Vec<String>> {
    let mut vals = vec![];
    for p in v
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(std::slice::from_ref(v))
    {
        if let Some(n) = p.as_u64() {
            vals.push(u16::try_from(n)?.to_string());
            continue;
        }
        let s = p.as_str().context("expected port or port range")?;
        if let Some((l, r)) = s.split_once(':') {
            let lo = if l.is_empty() { 0 } else { l.parse::<u16>()? };
            let hi = if r.is_empty() {
                65535
            } else {
                r.parse::<u16>()?
            };
            ensure!(lo <= hi, "descending port range");
            vals.push(format!("{lo}-{hi}"));
        } else {
            vals.push(s.parse::<u16>()?.to_string())
        }
    }
    ensure!(!vals.is_empty(), "empty port set");
    Ok(vals)
}
pub(super) fn compile(v: &J, sets: &J, root: &J, depth: u8) -> Result<String> {
    ensure!(depth < 12, "route nesting limit");
    if depth != 0 {
        ensure!(
            v["action"].is_null() && v["outbound"].is_null(),
            "nested rule cannot have an action"
        )
    }
    let mut groups = vec![];
    if v["type"] == "logical" {
        only(v, "type mode rules invert action outbound")?;
        let op = match string(v, "mode")? {
            "and" => "AND",
            "or" => "OR",
            _ => bail!("invalid logical mode"),
        };
        let mut children = vec![];
        for r in items(&v["rules"])? {
            children.push(compile(r, sets, root, depth + 1)?)
        }
        groups.push(group(op, children)?)
    } else {
        ensure!(
            v["type"].is_null() || v["type"] == "default",
            "bad rule type"
        );
        only(
            v,
            "type domain domain_suffix domain_keyword domain_regex ip_cidr ip_is_private source_ip_cidr source_ip_is_private rule_set port port_range source_port source_port_range network ip_version inbound process_name process_path invert action outbound",
        )?;
        let mut dest = vec![];
        let mut src = vec![];
        for (key, kind) in [
            ("domain", "DOMAIN"),
            ("domain_suffix", "DOMAIN-SUFFIX"),
            ("domain_keyword", "DOMAIN-KEYWORD"),
            ("domain_regex", "DOMAIN-REGEX"),
            ("ip_cidr", "IP-CIDR"),
            ("source_ip_cidr", "SRC-IP-CIDR"),
            ("network", "NETWORK"),
            ("rule_set", "RULE-SET"),
            ("inbound", "IN-TYPE"),
            ("process_name", "PROCESS-NAME"),
            ("process_path", "PROCESS-PATH"),
        ] {
            if v[key].is_null() {
                continue;
            }
            let x = strings(&v[key])?;
            ensure!(!x.is_empty(), "empty match list {key}");
            let mut terms = vec![];
            for val in x {
                safe_token(val)?;
                if key == "rule_set" {
                    ensure!(sets.get(val).is_some(), "unknown rule_set {val}")
                }
                if key == "inbound" {
                    let inbound = items(&root["inbounds"])?
                        .iter()
                        .find(|x| x["tag"] == val)
                        .context("missing inbound")?;
                    let ty = string(inbound, "type")?;
                    ensure!(
                        items(&root["inbounds"])?
                            .iter()
                            .filter(|x| x["type"] == ty)
                            .count()
                            == 1,
                        "ambiguous inbound of type {ty}"
                    );
                    for t in match ty {
                        "tun" => vec!["TUN"],
                        "mixed" => vec!["HTTP", "HTTP-CONNECT", "SOCKS5"],
                        "socks" => vec!["SOCKS5"],
                        "http" => vec!["HTTP", "HTTP-CONNECT"],
                        _ => bail!("unsupported inbound condition"),
                    } {
                        terms.push(format!("IN-TYPE,{t}"))
                    }
                    continue;
                }
                if key == "domain_suffix" && val.starts_with('.') {
                    let domain = val.trim_start_matches('.');
                    ensure!(!domain.is_empty(), "empty suffix");
                    terms.push(format!(
                        "AND,((DOMAIN-SUFFIX,{domain}),(NOT,((DOMAIN,{domain}))))"
                    ));
                    continue;
                }
                let value = if key == "network" {
                    ensure!(matches!(val, "tcp" | "udp"), "unsupported network");
                    val.to_ascii_uppercase()
                } else {
                    val.to_string()
                };
                terms.push(format!("{kind},{value}"));
            }
            match key {
                "domain" | "domain_suffix" | "domain_keyword" | "domain_regex" | "ip_cidr" => {
                    dest.extend(terms)
                }
                "source_ip_cidr" => src.extend(terms),
                _ => groups.push(group("OR", terms)?),
            }
        }
        for (key, kind, terms) in [
            ("ip_is_private", "IP-CIDR", &mut dest),
            ("source_ip_is_private", "SRC-IP-CIDR", &mut src),
        ] {
            if !v[key].is_null() {
                ensure!(flag(v, key, false)?, "use invert for non-private");
                for s in [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "224.0.0.0/4",
                    "255.255.255.255/32",
                    "::/128",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10",
                    "ff00::/8",
                ] {
                    terms.push(format!("{kind},{s}"))
                }
            }
        }
        for terms in [src, dest] {
            if !terms.is_empty() {
                groups.push(group("OR", terms)?)
            }
        }
        for (p, r, k) in [
            ("port", "port_range", "DST-PORT"),
            ("source_port", "source_port_range", "SRC-PORT"),
        ] {
            let mut vals = vec![];
            for key in [p, r] {
                if !v[key].is_null() {
                    vals.extend(nums(&v[key])?)
                }
            }
            if !vals.is_empty() {
                groups.push(format!("{k},{}", vals.join("/")))
            }
        }
        if !v["ip_version"].is_null() {
            groups.push(match v["ip_version"].as_u64() {
                Some(4) => "IP-CIDR,0.0.0.0/0".into(),
                Some(6) => "IP-CIDR,::/0".into(),
                _ => bail!("invalid ip_version"),
            })
        }
    }
    if groups.is_empty() {
        ensure!(depth == 0 && !flag(v, "invert", false)?, "empty condition");
        return Ok("MATCH".into());
    }
    let expr = group("AND", groups)?;
    if flag(v, "invert", false)? {
        group("NOT", vec![expr])
    } else {
        Ok(expr)
    }
}
