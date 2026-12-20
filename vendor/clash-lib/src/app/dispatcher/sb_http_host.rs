//! Sniff only real DNS names. A bare IPv6 Host must never become its first hextet.
pub(super) fn host_name(authority: &str) -> Option<&str> {
    if authority.is_empty() || authority.starts_with('[') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            port.parse::<u16>().ok()?;
            host
        }
        None => authority,
    };
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty()
        || name.parse::<std::net::IpAddr>().is_ok()
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return None;
    }
    Some(name)
}
