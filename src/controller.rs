//! Address policy for the optional local / router management API.
use std::net::SocketAddr;

/// A configured private listener is opt-in. Wildcards, public IPv4, and
/// externally reachable IPv6 must not silently become management endpoints.
pub(super) fn lan_origin(
    addr: SocketAddr,
    secret: &str,
    linux_router: bool,
) -> Result<Option<String>, &'static str> {
    if secret.len() < 16 {
        return Err("controller secret must be at least 16 bytes");
    }
    if addr.ip().is_loopback() {
        return Ok(None);
    }
    let SocketAddr::V4(socket) = addr else {
        return Err("use a loopback address or a private IPv4 router address");
    };
    if !linux_router || !socket.ip().is_private() || socket.port() == 0 {
        return Err("LAN controller requires a specific private IPv4 and nonzero port on Linux");
    }
    if !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("LAN controller requires a printable ASCII secret without spaces");
    }
    Ok(Some(format!("http://{addr}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &str = "test-only-secret-12345";

    #[test]
    fn explicit_private_lan_only() {
        for a in ["192.168.10.2:9999", "10.0.0.2:8080", "172.31.0.3:9999"] {
            let addr = a.parse().unwrap();
            assert_eq!(
                lan_origin(addr, KEY, true).unwrap(),
                Some(format!("http://{a}"))
            );
            assert!(lan_origin(addr, KEY, false).is_err());
        }
        for a in [
            "0.0.0.0:9999",
            "[::]:9999",
            "[fd00::2]:9999",
            "192.168.10.2:0",
            "203.0.113.7:9999",
            "172.32.0.2:9999",
            "169.254.1.2:9999",
            "100.64.0.1:9999",
            "255.255.255.255:9999",
        ] {
            assert!(lan_origin(a.parse().unwrap(), KEY, true).is_err());
        }
    }

    #[test]
    fn authentication_and_loopback() {
        let addr = "192.168.10.2:9999".parse().unwrap();
        for secret in ["", "short", "                 ", "long-test-secret\n"] {
            assert!(lan_origin(addr, secret, true).is_err());
        }
        for a in ["127.0.0.1:9999", "[::1]:9999"] {
            assert_eq!(lan_origin(a.parse().unwrap(), KEY, false), Ok(None));
        }
    }
}
