#![feature(ip)]
#[path = "../vendor/clash-lib/src/hotspot_policy.rs"]
mod policy;
use policy::{Binding, internet_address};

#[test]
fn ap_is_not_assumed_to_be_dot_one() {
    let b = Binding::parse("10.23.45.240/24 7890 17 *").unwrap();
    assert_eq!(b.net.addr().to_string(), "10.23.45.240");
    for ip in ["10.23.45.5", "10.23.45.57"] {
        assert!(b.allows(ip.parse().unwrap()));
    }
    for ip in [
        "10.23.45.0",
        "10.23.45.240",
        "10.23.45.255",
        "10.23.44.1",
        "10.0.0.1",
        "127.0.0.1",
        "::1",
        "::ffff:10.23.45.5",
    ] {
        assert!(!b.allows(ip.parse().unwrap()), "{ip}");
    }
}
#[test]
fn allowlist_is_intersected_with_real_interface_prefix() {
    let b = Binding::parse("192.168.43.17/28 65535 1 192.168.43.18,192.168.43.27").unwrap();
    for i in 0..=255 {
        assert_eq!(
            b.allows(format!("192.168.43.{i}").parse().unwrap()),
            i == 18 || i == 27
        );
    }
    for s in [
        "",
        "-",
        "0.0.0.0/0 7890 3 *",
        "10.1.1.1/8 7890 3 *",
        "172.32.1.1/24 7890 3 *",
        "172.16.1.1/31 7890 3 *",
        "127.0.0.1/24 7890 3 *",
        "192.168.1.0/24 7890 3 *",
        "192.168.1.1/24 0 3 *",
        "192.168.1.1/24 65536 3 *",
        "192.168.1.1/24 7890 0 *",
        "10.0.0.1/24 7890 3 ",
        "10.0.0.1/24 7890 3 10.0.1.2",
        "10.0.0.1/24 7890 3 10.0.0.5,",
        "10.0.0.1/24 7890 3 10.0.0.5,10.0.0.5",
        "10.0.0.1/24 7890 3 * more",
    ] {
        assert!(Binding::parse(s).is_none(), "{s}");
    }
}
#[test]
fn shared_direct_does_not_reach_phone_or_lan() {
    for s in [
        "0.0.0.0",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "10.23.45.240",
        "192.168.0.1",
        "172.31.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(!internet_address(s.parse().unwrap()), "{s}");
    }
    for s in ["1.1.1.1", "2606:4700:4700::1111", "64:ff9b::101:101"] {
        assert!(internet_address(s.parse().unwrap()), "{s}");
    }
}
