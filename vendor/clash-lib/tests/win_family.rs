#[path = "../src/proxy/utils/family_race.rs"]
mod family_race;
#[path = "../src/proxy/utils/win_family.rs"]
mod win_family;
use std::net::IpAddr;
use win_family::{effective, only_v4};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn dual_stack_tun_cannot_create_external_ipv6() {
    let mut rows = vec![
        (1, ip("127.0.0.1")),
        (1, ip("::1")),
        (4, ip("fe80::1")),
        (4, ip("192.168.1.10")),
        (9, ip("fd00::1")),
        (9, ip("172.18.0.1")),
    ];
    let skip = |i| i == 9;
    assert!(only_v4(rows.iter().copied(), skip));
    for addr in [
        "fd42::1",
        "fc00::1",
        "2001:db8::1",
        "3fff:123::1",
        "2001:0::1",
        "2002:db8::1",
        "2001:2::1",
        "::ffff:192.0.2.1",
    ] {
        rows.push((4, ip(addr)));
        assert!(only_v4(rows.iter().copied(), skip), "{addr}");
    }
    rows.push((9, ip("240e:1::1")));
    assert!(only_v4(rows.iter().copied(), skip));
    for addr in ["240e:1::1", "2603:1::2", "2a00:1::3", "2001:470::1"] {
        rows.push((4, ip(addr)));
        assert!(!only_v4(rows.iter().copied(), skip), "{addr}");
        rows.pop();
    }
    assert!(!only_v4([(4, ip("fd42::1"))], skip));
    assert!(!only_v4([(4, ip("169.254.1.2")), (9, ip("fd00::1"))], skip));
    assert!(!only_v4([], skip));
}

#[test]
fn explicit_policies_and_localhost_are_preserved() {
    for mode in ["ipv6_only", "ipv4_only", "prefer_ipv4"] {
        assert_eq!(effective(mode, "example.test", || panic!()), mode);
    }
    for mode in ["auto", "prefer_ipv6"] {
        assert_eq!(effective(mode, "LOCALHOST.", || true), mode);
        assert_eq!(effective(mode, "api.localhost", || true), mode);
        assert_eq!(effective(mode, "service.LOCAL.", || true), mode);
        assert_eq!(effective(mode, "node.test", || true), "ipv4_only");
        assert_eq!(effective(mode, "example.test", || false), mode);
    }
}

#[tokio::test]
async fn no_silent_v6_wait_then_immediate_v6_preference_on_restore() {
    // A loopback listener and an IPv6 TUN do not make the WAN dual-stack.
    // Restore and then lose physical IPv6 in the same test process.
    let mut sources = vec![
        (1, ip("::1")),
        (4, ip("192.168.1.10")),
        (4, ip("fe80::1")),
        (9, ip("240e:1::1")),
    ];
    for dual in [false, true, false] {
        if dual {
            sources.push((4, ip("240e:2::1")));
        }
        for policy in ["auto", "prefer_ipv6"] {
            for (name, first_v6) in [("node.test", dual), ("node.localhost", true)] {
                let chosen = effective(policy, name, || {
                    only_v4(sources.iter().copied(), |i| i == 9)
                });
                let mut attempts = Vec::new();
                let result = family_race::sequential(chosen, |v6| {
                    attempts.push(v6);
                    std::future::ready(Ok::<_, anyhow::Error>(v6))
                })
                .await
                .unwrap();
                assert_eq!(result, first_v6, "{policy}, {name}, dual={dual}");
                assert_eq!(attempts, [first_v6], "{policy}, {name}, dual={dual}");
            }
        }
        if dual {
            sources.pop();
        }
    }
}

#[cfg(windows)]
#[test]
fn windows_ip_helper_snapshot_is_usable() {
    // No assumptions about the CI runner's external address families.
    let _ = win_family::probe(|_| false);
    assert!(!win_family::probe(|_| true));
}
