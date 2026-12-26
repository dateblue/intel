//! Outbound IPv6 only. A QUIC probe is a UDP payload before socket wrappers.
//! Keep Windows probes within the IPv6 minimum link MTU even when the route
//! has no cached PMTU. This is independent of the virtual TUN's interface MTU.
use std::net::SocketAddr;

pub(super) const UDP_V6: u16 = 1280 - 40 - 8;
const SALT: u16 = 8;

pub(super) fn upper_bound(windows: bool, addr: SocketAddr, salted: bool) -> Option<u16> {
    match addr {
        SocketAddr::V6(v6) if windows && v6.ip().to_ipv4_mapped().is_none() => {
            Some(UDP_V6 - if salted { SALT } else { 0 })
        }
        _ => None,
    }
}

pub(super) fn configure(
    transport: &mut quinn_proto::TransportConfig,
    disabled: bool,
    cap: Option<u16>,
) {
    if disabled {
        transport.mtu_discovery_config(None);
    } else if let Some(limit) = cap {
        let mut mtu = quinn::MtuDiscoveryConfig::default();
        mtu.upper_bound(limit);
        transport.mtu_discovery_config(Some(mtu));
    }
}

// Gecko long-header fragments have their own *outer* padding range. It must
// not re-introduce oversize datagrams after the QUIC limit was applied.
pub(super) fn padding(low: u16, high: u16, limited: bool) -> (u16, u16) {
    if limited && low > 0 && low <= high && high <= 2048 {
        (low.min(UDP_V6), high.min(UDP_V6))
    } else {
        (low, high)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_is_per_peer_not_global() {
        for port in [443, 30000, 34444, 40000] {
            let v6 = SocketAddr::from(([0x2001u16, 0xdb8, 0, 0, 0, 0, 0, 1], port));
            for salt in [false, true] {
                let limit = upper_bound(true, v6, salt).unwrap();
                let added = if salt { 8 } else { 0 };
                assert!(limit >= 1200);
                assert_eq!(limit + added + 48, 1280);
                assert!(limit + added < 1397);
                assert_eq!(upper_bound(false, v6, salt), None);
            }
        }
        for peer in ["192.0.2.1:443", "[::ffff:192.0.2.1]:443"] {
            assert_eq!(upper_bound(true, peer.parse().unwrap(), true), None);
        }
    }

    #[test]
    fn padding_never_inverts_or_relaxes_validation() {
        assert_eq!(padding(512, 1200, true), (512, 1200));
        assert_eq!(padding(512, 2048, true), (512, 1232));
        assert_eq!(padding(1500, 2048, true), (1232, 1232));
        assert_eq!(padding(512, 2048, false), (512, 2048));
        assert_eq!(padding(1900, 1400, true), (1900, 1400));
        assert_eq!(padding(1, 2050, true), (1, 2050));
        let peer = "[2001:db8::1]:443".parse().unwrap();
        let limit = usize::from(upper_bound(true, peer, true).unwrap());
        for n in 2..=8 {
            for len in 1..=limit {
                let last = len - (n - 1) * (len / n);
                assert!(last + 8 + 5 <= usize::from(UDP_V6));
            }
        }
    }
}
