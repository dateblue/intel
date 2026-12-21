//! Management is opt-in. The Android VPN never exposes a LAN controller.
use std::net::SocketAddr;

// None means loopback. An explicitly empty CORS list permits only same-origin
// browser requests. The HTTP server also restricts the peer of wildcard binds.
pub(super) fn lan_origin(
    addr: SocketAddr,
    secret: &str,
    desktop: bool,
) -> Result<Option<Vec<String>>, &'static str> {
    if secret.len() < 16 || addr.port() == 0 {
        return Err("controller needs a nonzero port and a secret of at least 16 bytes");
    }
    if addr.ip().is_loopback() {
        return Ok(None);
    }
    if !desktop || !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "LAN control requires Windows or Linux and a printable ASCII secret without spaces",
        );
    }
    match addr {
        SocketAddr::V6(a) if a.ip().is_unspecified() && a.scope_id() == 0 => Ok(Some(vec![])),
        SocketAddr::V4(a) if a.ip().is_private() => Ok(Some(vec![format!("http://{addr}")])),
        _ => Err("controller expects loopback, private IPv4 or [::] with local access only"),
    }
}

// Keep parent access limited to the two conventional dashboard directories.
// Any absolute, UNC, multi-parent and Windows device paths are invalid.
pub(super) fn ui_dir(input: &str, desktop: bool) -> Result<String, &'static str> {
    let dir = input.replace('\\', "/");
    let dir = dir.strip_suffix('/').unwrap_or(&dir);
    if desktop && matches!(dir, "../ui" | "../yacd") {
        return Ok(dir.to_owned());
    }
    let dir = dir.strip_prefix("./").unwrap_or(dir);
    if dir.is_empty()
        || !dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err("external_ui expects a dedicated directory name or ../ui on desktop");
    }
    let upper = dir.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "AUX" | "PRN" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit())
    {
        return Err("invalid UI directory");
    }
    Ok(dir.to_owned())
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
                Some(vec![format!("http://{a}")])
            );
            assert!(lan_origin(addr, KEY, false).is_err());
        }
        for a in [
            "0.0.0.0:9999",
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
    fn wildcard_is_opt_in_and_does_not_open_cors() {
        let bind = "[::]:9999".parse().unwrap();
        assert_eq!(lan_origin(bind, KEY, true), Ok(Some(vec![])));
        assert!(lan_origin(bind, KEY, false).is_err());
        assert!(lan_origin(bind, "", true).is_err());
        assert!(lan_origin("[::]:0".parse().unwrap(), KEY, true).is_err());
        for s in ["../ui", "..\\ui", "../ui/"] {
            assert_eq!(ui_dir(s, true).unwrap(), "../ui");
            assert!(ui_dir(s, false).is_err());
        }
        for s in [
            "../",
            "./",
            "C:/ui",
            "..//ui",
            "/ui",
            "//host/ui",
            "../private",
            "../../ui",
            "../ui/config",
            "AUX",
            "NUL",
            "config.json",
        ] {
            assert!(ui_dir(s, true).is_err(), "{s}");
        }
        assert_eq!(ui_dir("./yacd", true).unwrap(), "yacd");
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
