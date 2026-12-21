//! Convert the sing-box JSON profile to the shared HY2 runtime configuration.
use super::{J, Result, ensure, json, port};
use anyhow::{Context, bail};
use clash_lib::Hy2Ports;

pub(crate) fn pool(value: &J) -> Result<Hy2Ports> {
    let entries: &[J] = match value {
        J::Array(v) => v,
        _ => std::slice::from_ref(value),
    };
    ensure!(!entries.is_empty() && entries.len() <= 65535, "empty or oversized port list");
    let mut text = Vec::with_capacity(entries.len());
    for item in entries {
        match item {
            J::String(s) => text.push(s.clone()),
            J::Number(n) if n.is_u64() => text.push(n.to_string()),
            _ => bail!("expected single ports or start:end strings"),
        }
    }
    Hy2Ports::from_ranges(&text).map_err(anyhow::Error::msg)
}

fn interval(v: &J) -> Result<u64> {
    let s = v.as_str().context("expected a duration, for example 45s")?;
    // Accept whole seconds or composite durations such as 1m30s.
    let mut rest = s;
    let mut total = 0u64;
    while !rest.is_empty() {
        let i = rest.bytes().take_while(u8::is_ascii_digit).count();
        ensure!(i != 0, "expected a duration");
        let n: u64 = rest[..i].parse()?;
        let (unit, next) = match rest.as_bytes().get(i) {
            Some(b's') => (1u64, i + 1),
            Some(b'm') => (60, i + 1),
            Some(b'h') => (3600, i + 1),
            Some(b'd') => (86400, i + 1),
            _ => bail!("expected s, m, h or d"),
        };
        total = total.checked_add(n.checked_mul(unit).context("interval overflow")?)
            .context("interval overflow")?;
        rest = &rest[next..];
    }
    ensure!((5..=31_536_000).contains(&total), "HY2 hop interval must be 5s..365d");
    Ok(total)
}

pub(super) fn set_peer(v: &J, out: &mut J) -> Result<()> {
    let has_min = !v["hop_interval"].is_null();
    let has_max = !v["hop_interval_max"].is_null();
    if v["server_ports"].is_null() {
        ensure!(!has_min && !has_max, "HY2 hop intervals require server_ports");
        out["port"] = json!(port(v, "server_port")?);
        return Ok(());
    }
    ensure!(v["server_port"].is_null(), "choose server_port or server_ports");
    let ports = pool(&v["server_ports"]).context("invalid HY2 server_ports")?;
    ensure!(!has_max || has_min, "hop_interval_max requires hop_interval");
    let lo = if has_min { interval(&v["hop_interval"])? } else { 30 };
    let hi = if has_max { interval(&v["hop_interval_max"])? } else { lo };
    ensure!(lo <= hi, "hop_interval_max is less than hop_interval");
    // The handler needs an address for DNS. Only the pool is used on the wire.
    out["port"] = json!(ports.first());
    out["ports"] = json!(ports.canonical());
    out["hop-interval"] = json!(lo);
    if hi != lo {
        out["hop-interval-max"] = json!(hi);
    }
    Ok(())
}

/// The same validated Gecko profile is passed to both QUIC endpoints.
pub(super) fn gecko(v: &J) -> Result<J> {
    super::only(v, "type password min_packet_size max_packet_size")?;
    ensure!(v["type"] == "gecko", "expected HY2 Gecko");
    let key = super::string(v, "password")?;
    ensure!(key.len() <= 4096, "Gecko password too long");
    let size = |field: &str, default: u64| -> Result<u64> {
        if v[field].is_null() { return Ok(default); }
        v[field].as_u64().context("Gecko packet sizes must be integers")
    };
    let lo = size("min_packet_size", 512)?;
    let hi = size("max_packet_size", 1200)?;
    ensure!(lo > 0 && lo <= hi && hi <= 2048, "Gecko requires 1 <= min <= max <= 2048");
    Ok(json!({"password":key, "min_packet_size":lo, "max_packet_size":hi}))
}
