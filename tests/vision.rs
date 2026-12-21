use sb_rust::config::{direct, translate};
use serde_json::{Value, json};

#[path = "../vendor/clash-lib/src/proxy/vless/sb_vision_probe.rs"]
mod probe;

fn client() -> Value {
    serde_json::from_str(include_str!("../examples/vision-client.json")).unwrap()
}

#[test]
fn direct_pair_only() {
    for v6 in [false, true] {
        let p = translate(&client(), None, v6).unwrap();
        let node = &p.runtime["proxies"][0];
        assert_eq!(node["flow"], "xtls-rprx-vision");
        assert_eq!(node["network"], "xhttp");
        assert_eq!(node["xhttp-opts"]["mode"], "sb-direct");
        let yaml = serde_yaml::to_string(&p.runtime).unwrap();
        clash_lib::Config::Str(yaml).try_parse().unwrap();
    }
    for (pointer, bad) in [
        ("/flow", json!("")), ("/flow", json!("unsupported")),
        ("/transport/vision_inner_tls", json!(false)),
        ("/transport/vision_inner_tls", json!("true")),
        ("/tls/reality/enabled", json!(false)), ("/transport/type", json!("http")),
    ] {
        let mut cfg = client();
        *cfg["outbounds"][0].pointer_mut(pointer).unwrap() = bad;
        assert!(translate(&cfg, None, true).is_err(), "{pointer}");
    }
    let mut cfg = client();
    cfg["outbounds"][0]["transport"]["reliable"] = json!(true);
    assert!(translate(&cfg, None, true).is_err());
    let mut cfg = client();
    cfg["outbounds"][0]["encryption"] = json!("extra");
    assert!(translate(&cfg, None, true).is_err());
    let mut server: Value = serde_json::from_str(include_str!("../examples/vision-server.json")).unwrap();
    let direct_in = &mut server["inbounds"][0];
    assert!(direct(direct_in).is_ok());
    direct_in["users"].as_array_mut().unwrap().push(json!({"name":"other"}));
    assert!(direct(direct_in).is_err());
}

#[test]
fn mode_headers_are_exact_and_unambiguous() {
    let mut h = http::HeaderMap::new();
    assert!(sb_h2::matches_vision(&h, false));
    assert!(!sb_h2::matches_vision(&h, true));
    h.insert(sb_h2::VISION_HEADER, http::HeaderValue::from_static(sb_h2::VISION_MODE));
    assert!(sb_h2::matches_vision(&h, true));
    assert!(!sb_h2::matches_vision(&h, false));
    h.append(sb_h2::VISION_HEADER, http::HeaderValue::from_static(sb_h2::VISION_MODE));
    assert!(!sb_h2::matches_vision(&h, true));
    assert!(!sb_h2::matches_vision(&h, false));
}

fn hello() -> Vec<u8> {
    let mut b = vec![22,3,3,0,50,2,0,0,46,3,3];
    b.extend_from_slice(&[0xa5;32]);
    b.extend_from_slice(&[0,0x13,1,0,0,6,0,43,0,2,3,4]);
    b
}

#[test]
fn tls13_detection_requires_an_actual_server_hello() {
    let mut packet = hello();
    let mut app = vec![23,3,3,0,17];
    app.extend_from_slice(&[0;17]);
    assert!(!probe::application_record(&packet));
    for i in 0..packet.len() {
        let mut p = probe::Hello::default();
        assert!(!p.feed(&packet[..i]));
        assert!(p.feed(&packet[i..]));
    }
    packet.extend_from_slice(&[20,3,3,0,1,1]);
    packet.extend_from_slice(&app);
    assert!(probe::application_record(&packet));
    assert!(probe::Hello::default().feed(&packet));
    assert!(!probe::Hello::default().feed(&app));
    assert!(!probe::application_record(b"noise\x17\x03\x03\x00\x20"));
    for index in [0, 2, 3, 5, 8, 43, 44, 45, 46, 48, 50, 52, 54] {
        let mut bad = hello();
        bad[index] = 0xff;
        assert!(!probe::Hello::default().feed(&bad), "{index}");
    }
    let mut oversized = vec![0; 16_384];
    oversized[..5].copy_from_slice(&[22,3,3,0x3f,0xff]);
    assert!(!probe::Hello::default().feed(&oversized));
}
