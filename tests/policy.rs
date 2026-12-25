use clash_lib::sb_dns::{family, suppress_public_aaaa};
use sb_rust::config::translate;
use serde_json::{Value, json};
fn example() -> Value {
    serde_json::from_str(include_str!("../examples/r52-tun.json")).unwrap()
}
#[test]
fn physical_interface_only() {
    let v4 = Some("192.168.0.10".parse().unwrap());
    let v6 = Some("240e:1::1".parse().unwrap());
    assert_eq!(family("WLAN", "sing-box", v4, None), 1);
    assert_eq!(
        family("WLAN", "sing-box", v4, Some("fe80::1".parse().unwrap())),
        1
    );
    assert_eq!(family("WLAN", "sing-box", v4, v6), 3);
    assert_eq!(family("WLAN", "sing-box", None, v6), 2);
    assert_eq!(
        family("WLAN", "sing-box", v4, Some("fd00::11".parse().unwrap())),
        0
    );
    assert_eq!(family("SING-BOX", "sing-box", v4, v6), 0);
    assert_eq!(family("WLAN", "sing-box", None, None), 0);
}
#[test]
fn direct_aaaa_exceptions() {
    let global = "240e:1::abcd".parse().unwrap();
    let local = "fd00::11".parse().unwrap();
    for flags in 0..32 {
        assert_eq!(
            suppress_public_aaaa(
                flags & 1 != 0,
                flags & 2 != 0,
                flags & 4 != 0,
                flags & 8 != 0,
                flags & 16 != 0,
                &[global]
            ),
            flags == 19
        );
    }
    for ips in [vec![], vec![local], vec![global, local]] {
        assert!(!suppress_public_aaaa(true, true, false, false, true, &ips));
    }
}
#[test]
fn network_does_not_rewrite_tun_or_the_policy() {
    for physical in [true, false] {
        for cfg in [
            include_str!("../examples/r52-tun.json"),
            include_str!("../examples/r52-android.json"),
        ] {
            let r = serde_json::from_str(cfg).unwrap();
            for fd in [None, Some(3)] {
                let plan = translate(&r, fd, physical).unwrap();
                assert_eq!(plan.tun_dns.len(), 2);
                assert_eq!(
                    plan.runtime["tun"]["gateway-v6"],
                    "fd00:ffff:ffff:ffff::1/126"
                );
                let spec = plan.dns.unwrap();
                assert_eq!(spec.servers.len(), 3);
                assert_eq!(spec.rules.len(), 9);
                assert!(spec.servers[spec.fallback].direct && spec.optimistic && spec.reverse);
                assert_eq!(spec.hosts["dns.alidns.com"].len(), 4);
                assert_eq!(spec.nodes["node.example.org"], spec.fallback);
                assert_eq!(plan.runtime["rule-providers"].as_object().unwrap().len(), 8);
            }
        }
    }
}
#[test]
fn reject_unknown_references_and_conflicting_addresses() {
    for (pointer, value) in [
        ("/dns/rules/1/server", json!("missing")),
        ("/dns/rules/2/rule_set", json!(["missing"])),
        ("/dns/servers/2/detour", json!("missing")),
        ("/dns/servers/3/domain_resolver", json!("dns_netflix")),
        ("/dns/rules/6", json!({"action":"respond"})),
        ("/dns/rules/3/rule_set", json!([])),
        ("/route/rules/2/rule_set", json!(["missing"])),
        ("/dns/servers/4/inet4_range", json!("172.18.0.0/16")),
        ("/inbounds/0/dns_address", json!(["10.9.1.1"])),
        ("/inbounds/0/dns_address", json!(["172.18.0.1"])),
        ("/outbounds/0/domain_resolver/server", json!("dns_netflix")),
    ] {
        let mut r = example();
        *r.pointer_mut(pointer).unwrap() = value;
        assert!(translate(&r, None, true).is_err(), "{pointer}");
    }
}
#[test]
fn nonfinal_rules_are_indexed_after_dns_hijack() {
    let mut r = example();
    r["route"]["rules"] = json!([
        {"port":53,"action":"hijack-dns"},
        {"action":"sniff","sniffer":["tls"],"timeout":"150ms"},
        {"domain":"block.test","action":"reject"},
        {"domain_suffix":"example.org","action":"resolve","server":"dns_direct","route_only":true,"strategy":"ipv4_only"},
        {"ip_cidr":["192.0.2.0/24"],"outbound":"local"}
    ]);
    let spec = translate(&r, None, true).unwrap().dns.unwrap();
    let sniff = spec.sniff.unwrap();
    assert!(sniff.tls && !sniff.http && sniff.ms == 150);
    let resolve = &spec.resolve[&1];
    assert!(resolve.route_only && resolve.server == Some(spec.fallback));
    assert_eq!(resolve.strategy, "ipv4_only");
    r["route"]["rules"][1]["sniffer"] = json!(["quic"]);
    assert!(translate(&r, None, true).is_err());
}

#[test]
fn per_exchange_dns_timeout_is_optional_and_checked() {
    let mut v = example();
    for (value, ms) in [(Value::Null, None), (json!("0s"), None), (json!("3s"), Some(3000u64)),
                        (json!("350ms"), Some(350)), (json!("60s"), Some(60_000))] {
        v["dns"]["timeout"] = value;
        let plan = translate(&v, None, true).unwrap().dns.unwrap();
        assert_eq!(plan.timeout, ms.map(std::time::Duration::from_millis));
    }
    for bad in [json!(12), json!(""), json!("-3s"), json!("2ss"), json!("61s"),
                json!("4m"), json!("18446744073709551615s")] {
        v["dns"]["timeout"] = bad.clone();
        assert!(translate(&v, None, true).is_err(), "{bad}");
    }
}
