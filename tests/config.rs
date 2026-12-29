use sb_rust::config::translate;
use serde_json::{Value, json};
fn profile() -> Value {
    serde_json::from_str(include_str!("../examples/client.json")).unwrap()
}
#[test]
fn does_not_substitute() {
    for (i, k, value) in [
        (0, "encryption", json!("unsupported")),
        (1, "type", json!("naive")),
        (2, "congestion_control", json!("not-bbr")),
    ] {
        let mut r = profile();
        r["outbounds"][i][k] = value;
        assert!(translate(&r, None, true).is_err())
    }
    let mut r = profile();
    r["outbounds"][0]["transport"]["mode"] = json!("cdn");
    assert!(translate(&r, None, true).is_err());
    let mut r = profile();
    r["outbounds"][2]["tls"]["insecure"] = json!(true);
    assert!(translate(&r, None, true).is_err());
    let mut r = profile();
    r["route"]["rules"][0]["network"] = json!("tcp");
    assert!(
        translate(&r, None, true).unwrap().runtime["rules"][0]
            .as_str()
            .unwrap()
            .starts_with("AND,")
    );
    r["route"]["rules"][0]["network"] = json!("bogus");
    assert!(translate(&r, None, true).is_err());
}
#[test]
fn profiles() {
    for ipv6 in [true, false] {
        let p = translate(&profile(), None, ipv6).unwrap();
        assert_eq!(p.runtime["proxies"][0]["xhttp-opts"]["mode"], "sb-direct");
        assert_eq!(p.runtime["proxies"][2]["congestion-controller"], "bbr3");
        assert_eq!(p.runtime["proxies"][2]["udp-relay-mode"], "uot-v2");
        assert_eq!(p.runtime["dns"]["ipv6"], ipv6);
        assert_eq!(p.runtime["proxies"][1]["up"], 50);
        let r = serde_json::from_str(include_str!("../examples/android.json")).unwrap();
        let p = translate(&r, Some(42), ipv6).unwrap();
        assert_eq!(p.runtime["tun"]["device-id"], "fd://42");
        assert!(p.runtime["tun"]["gateway-v6"].is_string());
    }
}

#[test]
fn lan_controller_is_opt_in_and_sets_the_origin() {
    let mut cfg = profile();
    let ctl = "192.168.10.2:9999";
    cfg["experimental"]["clash_api"] = json!({
        "external_controller": ctl,
        "external_ui": "yacd",
        "secret": "local-test-credentials"
    });
    let parsed = translate(&cfg, None, true);
    if cfg!(any(target_os = "linux", windows)) {
        let plan = parsed.unwrap();
        assert_eq!(plan.runtime["external-controller"], ctl);
        assert_eq!(
            plan.runtime["external-controller-cors"]["allow-origins"],
            json!(["http://192.168.10.2:9999"])
        );
        let yaml = serde_yaml::to_string(&plan.runtime).unwrap();
        let runtime = clash_lib::Config::Str(yaml).try_parse().unwrap();
        assert_eq!(
            runtime.general.controller.cors_allow_origins.unwrap(),
            vec!["http://192.168.10.2:9999".to_owned()]
        );
    } else {
        assert!(parsed.is_err());
    }
    if cfg!(any(target_os = "linux", windows)) {
        cfg["experimental"]["clash_api"]["external_controller"] = json!("[::]:9999");
        cfg["experimental"]["clash_api"]["external_ui"] = json!("../ui");
        let plan = translate(&cfg, None, true).unwrap();
        assert_eq!(plan.runtime["external-ui"], "../ui");
        let yaml = serde_yaml::to_string(&plan.runtime).unwrap();
        let ctl = clash_lib::Config::Str(yaml)
            .try_parse()
            .unwrap()
            .general
            .controller;
        assert_eq!(ctl.cors_allow_origins, Some(Vec::new()));
        assert!(translate(&cfg, Some(42), true).is_err());
        cfg["experimental"]["clash_api"]["external_ui"] = json!("yacd");
    }
    for a in ["0.0.0.0:9999", "1.1.1.1:9999"] {
        cfg["experimental"]["clash_api"]["external_controller"] = json!(a);
        assert!(translate(&cfg, None, true).is_err());
    }
    cfg["experimental"]["clash_api"]["external_controller"] = json!(ctl);
    cfg["experimental"]["clash_api"]["secret"] = json!("short");
    assert!(translate(&cfg, None, true).is_err());
}

#[test]
fn local_dns_listeners_are_explicit_and_loopback_only() {
    let v4 = "127.0.0.1:15353";
    let v6 = "[::1]:15354";
    let mut cfg = profile();
    for (value, udp, tcp) in [
        (Value::Null, None, None),
        (json!(v4), Some(v4), None),
        (json!({"udp": v6}), Some(v6), None),
        (json!({"tcp": v6}), None, Some(v6)),
        (json!({"udp": v4, "tcp": v4}), Some(v4), Some(v4)),
        (json!({"udp": v4, "tcp": v6}), Some(v4), Some(v6)),
    ] {
        cfg["dns"]["listen"] = value;
        let plan = translate(&cfg, None, true).unwrap();
        let yaml = serde_yaml::to_string(&plan.runtime).unwrap();
        let runtime = clash_lib::Config::Str(yaml).try_parse().unwrap();
        let listen = &runtime.dns.listen;
        assert_eq!(
            listen.udp,
            udp.map(|s| s.parse::<std::net::SocketAddr>().unwrap())
        );
        assert_eq!(
            listen.tcp,
            tcp.map(|s| s.parse::<std::net::SocketAddr>().unwrap())
        );
    }
    for invalid in [
        json!({}),
        json!("0.0.0.0:53"),
        json!({"udp": v4, "tcp": "[::]:53"}),
        json!({"udp": "192.168.1.1:53", "tcp": v6}),
        json!({"tcp": "127.0.0.1:0"}),
        json!({"udp": null}),
        json!({"tcp": 53}),
        json!({"udp": v4, "dot": v6}),
    ] {
        cfg["dns"]["listen"] = invalid;
        assert!(
            translate(&cfg, None, true).is_err(),
            "{}",
            cfg["dns"]["listen"]
        );
    }
}

#[test]
fn lan_dns_is_explicit_and_router_only() {
    let mut profile: Value =
        serde_json::from_str(include_str!("../examples/linux-lan-dns-test.json")).unwrap();
    let plan = translate(&profile, None, true);
    #[cfg(target_os = "linux")]
    assert!(plan.unwrap().lan_dns.is_some());
    #[cfg(not(target_os = "linux"))]
    assert!(plan.is_err());
    assert!(translate(&profile, Some(42), true).is_err());
    profile["inbounds"][0]["auto_route"] = json!(false);
    assert!(translate(&profile, None, true).is_err());
    profile["inbounds"][0]["auto_route"] = json!(true);
    profile["inbounds"][0]["auto_redirect"] = json!(false);
    let ordinary = translate(&profile, None, true).unwrap();
    assert!(ordinary.tun);
    #[cfg(target_os = "linux")]
    assert!(ordinary.lan_dns.is_none());
}

#[test]
fn android_sharing_does_not_relax_imported_listeners() {
    let mut r: serde_json::Value =
        serde_json::from_str(include_str!("../examples/android.json")).unwrap();
    for ty in ["http", "socks", "mixed"] {
        let arr = r["inbounds"].as_array_mut().unwrap();
        let i = arr.len();
        arr.push(json!({"type":ty,"tag":"imported","listen":"127.0.0.1","listen_port":27890}));
        assert!(translate(&r, Some(42), true).is_ok());
        for ip in ["0.0.0.0", "::", "10.23.45.240", "192.168.43.1"] {
            r["inbounds"][i]["listen"] = json!(ip);
            assert!(translate(&r, Some(42), true).is_err(), "{ty} {ip}");
        }
        r["inbounds"].as_array_mut().unwrap().pop();
    }
}

#[test]
fn fec_requires_an_explicit_direct_profile() {
    let mut node = serde_json::json!({"transport":{"type":"sbxhttp"}});
    for mode in ["off", "xor-2+1", "auto"] {
        node["transport"]["fec"] = serde_json::json!(mode);
        assert!(sb_rust::config::direct(&node).is_ok());
    }
    for mode in [
        serde_json::json!("automatic"),
        serde_json::json!("xor-1+1"),
        serde_json::json!(true),
        serde_json::json!(null),
        serde_json::json!(1),
    ] {
        node["transport"]["fec"] = mode;
        assert!(sb_rust::config::direct(&node).is_err());
    }
    node["transport"]["fec"] = json!("auto");
    for invalid in [json!(null), json!(false), json!(2), json!("true")] {
        node["transport"]["xmux"] = invalid;
        assert!(sb_rust::config::direct(&node).is_err());
    }
    node["transport"]["xmux"] = json!(true);
    assert!(sb_rust::config::direct(&node).is_ok());
    node["transport"]["fec"] = serde_json::json!("xor-2+1");
    node["transport"]["mode"] = serde_json::json!("cdn");
    assert!(sb_rust::config::direct(&node).is_err());
}

#[test]
fn tun_bbrv3_needs_no_option_and_preserves_early_274_profiles() {
    for (json, fd) in [
        (include_str!("../examples/tun.json"), None),
        (include_str!("../examples/android.json"), Some(42)),
    ] {
        let mut v: Value = serde_json::from_str(json).unwrap();
        assert!(v["inbounds"][0].get("tcp_congestion_control").is_none());
        let implicit = translate(&v, fd, true).unwrap();
        assert_eq!(implicit.runtime["tun"]["enable"], true);
        for option in [json!("bbrv3"), Value::Null] {
            v["inbounds"][0]["tcp_congestion_control"] = option;
            let explicit = translate(&v, fd, true).unwrap();
            assert_eq!(explicit.runtime["tun"], implicit.runtime["tun"]);
        }
        for bad in [json!("cubic"), json!("typo"), json!(true), json!(0)] {
            v["inbounds"][0]["tcp_congestion_control"] = bad;
            let err = translate(&v, fd, true).err().expect("invalid TUN algorithm");
            assert!(err.to_string().contains("Remove tcp_congestion_control"));
        }
    }
}
