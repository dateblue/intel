use clash_lib::Hy2Ports;
use sb_rust::config::translate;
use serde_json::{Value, json};

fn profile() -> Value {
    serde_json::from_str(include_str!("../examples/client.json")).unwrap()
}

fn hopping(ports: Value) -> Value {
    let mut cfg = profile();
    let h = &mut cfg["outbounds"][1];
    h.as_object_mut().unwrap().remove("server_port");
    h["server_ports"] = ports;
    cfg
}

#[test]
fn fixed_hy2_is_unchanged() {
    let mut cfg = profile();
    cfg["outbounds"][1]["server_port"] = json!(2087);
    let p = translate(&cfg, None, true).unwrap();
    let hy = &p.runtime["proxies"][1];
    assert_eq!(hy["port"], 2087);
    assert!(hy.get("ports").is_none());
    assert!(hy.get("hop-interval").is_none());
    cfg["outbounds"][1]["hop_interval"] = json!("45s");
    assert!(translate(&cfg, None, false).is_err());
}

#[test]
fn old_go_profile_and_runtime_parse() {
    let mut cfg = hopping(json!(["30000:40000"]));
    cfg["outbounds"][1]["hop_interval"] = json!("45s");
    for v6 in [true, false] {
        let plan = translate(&cfg, None, v6).unwrap();
        let hy = &plan.runtime["proxies"][1];
        assert_eq!(hy["port"], 30000);
        assert_eq!(hy["ports"], "30000-40000");
        assert_eq!(hy["hop-interval"], 45);
        assert_eq!(hy["up"], 50);
        assert_eq!(hy["down"], 200);
        assert!(hy.get("hop-interval-max").is_none());
        let yaml = serde_yaml::to_string(&plan.runtime).unwrap();
        clash_lib::Config::Str(yaml).try_parse().unwrap();
    }
}

#[test]
fn same_loader_for_android_and_desktop() {
    let mut cfg: Value = serde_json::from_str(include_str!("../examples/r52-android.json")).unwrap();
    let h = cfg["outbounds"].as_array_mut().unwrap().iter_mut()
        .find(|n| n["type"] == "hysteria2").unwrap();
    h.as_object_mut().unwrap().remove("server_port");
    h["server_ports"] = json!(["30000:40000"]);
    h["hop_interval"] = json!("45s");
    for v6 in [true, false] {
        let plan = translate(&cfg, Some(42), v6).unwrap();
        let proxies = plan.runtime["proxies"].as_array().unwrap();
        assert!(proxies.iter().any(|p| p["ports"] == "30000-40000" && p["hop-interval"] == 45));
    }
}

#[test]
fn canonical_ports_and_bounds() {
    let mut cfg = hopping(json!(["31003:31004", 30000, "31001:31003", "30000"]));
    let p = translate(&cfg, None, false).unwrap();
    assert_eq!(p.runtime["proxies"][1]["ports"], "30000,31001-31004");
    assert_eq!(p.runtime["proxies"][1]["hop-interval"], 30);
    cfg["outbounds"][1]["hop_interval"] = json!("5s");
    cfg["outbounds"][1]["hop_interval_max"] = json!("1m30s");
    let p = translate(&cfg, None, true).unwrap();
    assert_eq!(p.runtime["proxies"][1]["hop-interval-max"], 90);
    let yaml = serde_yaml::to_string(&p.runtime).unwrap();
    clash_lib::Config::Str(yaml).try_parse().unwrap();
    let p = Hy2Ports::from_ranges(&["30000:40000".to_owned()]).unwrap();
    assert_eq!(p.count(), 10_001);
    assert!(p.contains(30000) && p.contains(40000) && !p.contains(2087));
    let all = Hy2Ports::from_ranges(&["1:65535".to_owned()]).unwrap();
    assert_eq!(all.count(), 65535);
    for n in 1..=u16::MAX {
        assert!(all.contains(n));
        assert_ne!(n, all.other(n));
    }
    let two = Hy2Ports::new(40000).parse_ports_str("30000,40000").unwrap();
    assert_eq!(two.count(), 2);
    assert_eq!(two.other(40000), 30000);
    assert_eq!(two.other(30000), 40000);
    for _ in 0..512 {
        assert!((30000..=40000).contains(&p.get()));
    }
}

#[test]
fn fail_closed_on_invalid_settings() {
    for bad in [
        json!([]), json!(0), json!(65536), json!(true), json!([null]), json!(""),
        json!(["1:2:3"]), json!(["0:5"]), json!(["5:2"]), json!(["4:65536"]),
        json!(["-1"]), json!([12.5]), json!(["1; flush ruleset"]),
    ] {
        assert!(translate(&hopping(bad.clone()), None, true).is_err(), "{bad}");
    }
    for changes in [
        json!({"server_port":2087}), json!({"hop_interval":"4s"}),
        json!({"hop_interval":"5ss"}), json!({"hop_interval":"99999999999999d"}),
        json!({"hop_interval":"1m","hop_interval_max":"20s"}),
        json!({"hop_interval_max":"40s"}), json!({"hop_interval":30}),
        json!({"hop_interval":"0s"}), json!({"hop_interval":""}),
    ] {
        let mut cfg = hopping(json!(["30000:40000"]));
        for (k,v) in changes.as_object().unwrap() {
            cfg["outbounds"][1][k.as_str()] = v.clone();
        }
        assert!(translate(&cfg, None, false).is_err(), "{changes}");
    }
    let mut cfg = profile();
    cfg["outbounds"][2]["server_ports"] = json!(["30000:40000"]);
    assert!(translate(&cfg, None, false).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn optional_server_ranges_never_shadow_a_listener() {
    let mut cfg: Value = serde_json::from_str(include_str!("../examples/server.json")).unwrap();
    cfg["inbounds"][1]["listen_port"] = json!(2087);
    cfg["inbounds"][1]["listen_ports"] = json!(["30000:40000"]);
    assert!(translate(&cfg, None, true).is_ok());
    for bad in [json!(["20:80"]), json!(["2087:30000"]), json!([]), json!(["1024:65535"])] {
        cfg["inbounds"][1]["listen_ports"] = bad;
        assert!(translate(&cfg, None, true).is_err());
    }
}

#[path="../vendor/clash-lib/src/proxy/hysteria2/gecko_fragments.rs"]
mod gecko_fragments;

#[test]
fn gecko_is_deliberate_and_orthogonal_to_hopping() {
    let obfs = json!({"type":"gecko","password":"local-unit-test"});
    for mut input in [profile(), hopping(json!(["30000:40000"]))] {
        input["outbounds"][1]["obfs"] = obfs.clone();
        let p = translate(&input, None, true).unwrap();
        let g = &p.runtime["proxies"][1]["gecko"];
        assert_eq!(g["min_packet_size"], 512);
        assert_eq!(g["max_packet_size"], 1200);
        let yaml = serde_yaml::to_string(&p.runtime).unwrap();
        clash_lib::Config::Str(yaml).try_parse().unwrap();
        for bad in [
            json!({"type":"gecko","password":""}),
            json!({"type":"gecko","password":"test","min_packet_size":0}),
            json!({"type":"gecko","password":"test","min_packet_size":1500,"max_packet_size":999}),
            json!({"type":"gecko","password":"test","max_packet_size":2049}),
            json!({"type":"gecko","password":"test","max_packet_size":"1024"}),
            json!({"type":"gecko","password":"test","unexpected":true}),
        ] {
            input["outbounds"][1]["obfs"] = bad;
            assert!(translate(&input, None, false).is_err());
        }
    }
    let mut srv: Value = serde_json::from_str(include_str!("../examples/server.json")).unwrap();
    srv["inbounds"][1]["obfs"] = obfs.clone();
    let p = translate(&srv, None, true).unwrap();
    assert_eq!(p.runtime["listeners"][0]["gecko"]["password"], obfs["password"]);
    srv["inbounds"][1]["obfs"]["max_packet_size"] = json!(0);
    assert!(translate(&srv, None, true).is_err());
}

#[test]
fn gecko_reassembly_is_per_peer_bounded_and_order_independent() {
    use gecko_fragments::Reassembler;
    use std::time::{Duration, Instant};
    let a = "127.0.0.1:31000".parse().unwrap();
    let b = "127.0.0.1:31001".parse().unwrap();
    let now = Instant::now();
    let mut rx = Reassembler::new();
    let head = [0x80, 9, 0x02, 0, 2, 77, 88, 0xc0, 42];
    let tail = [0x80, 9, 0x12, 0, 0, 3, 4];
    assert!(rx.insert(a, &tail, now).is_none());
    assert!(rx.insert(a, &tail, now).is_none());
    assert!(rx.insert(b, &head, now).is_none());
    assert_eq!(rx.insert(a, &head, now).unwrap(), vec![0xc0,42,3,4]);
    assert!(rx.insert(b, &tail, now + Duration::from_secs(9)).is_none());
    for broken in [
        &[0x80, 0][..],
        &[0x80, 3, 0x22, 0, 0, 5],
        &[0x80, 3, 0x01, 0, 0, 5],
        &[0x80, 3, 0x09, 0, 0, 5],
        &[0x80, 3, 0x02, 255, 255, 5],
    ] {
        assert!(rx.insert(a, broken, now).is_none());
    }
    let mut rx = Reassembler::new();
    for id in 0..8 {
        let mut h = head;
        h[1] = id;
        assert!(rx.insert(a, &h, now).is_none());
    }
    assert!(rx.insert(a, &head, now).is_none());
    assert!(rx.insert(a, &tail, now).is_none());
    let fresh = now + Duration::from_secs(9);
    assert!(rx.insert(a, &head, fresh).is_none());
    assert!(rx.insert(a, &tail, fresh).is_some());
    let mut large = vec![0x80, 7, 2, 0, 0];
    large.resize(1500, 0xc0);
    assert!(rx.insert(b, &large, fresh).is_none());
    large[2] = 0x12;
    assert!(rx.insert(b, &large, fresh).is_none());
}
