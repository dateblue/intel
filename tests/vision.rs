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
    assert_eq!(probe::Records::default().consume(&packet, true), None);
    for i in 0..packet.len() {
        let mut p = probe::Hello::default();
        assert!(!p.feed(&packet[..i]));
        assert!(p.feed(&packet[i..]));
    }
    packet.extend_from_slice(&[20,3,3,0,1,1]);
    packet.extend_from_slice(&app);
    assert_eq!(probe::Records::default().consume(&packet, true), Some(packet.len()));
    assert!(probe::Hello::default().feed(&packet));
    assert!(!probe::Hello::default().feed(&app));
    assert_eq!(probe::Records::default().consume(b"noise\x17\x03\x03\x00\x20", true), None);
    for index in [0, 2, 3, 5, 8, 43, 44, 45, 46, 48, 50, 52, 54] {
        let mut bad = hello();
        bad[index] = 0xff;
        assert!(!probe::Hello::default().feed(&bad), "{index}");
    }
    let mut retry = hello();
    retry[11..43].copy_from_slice(&probe::RETRY_RANDOM);
    let mut retry_hello = probe::Hello::default();
    assert!(!retry_hello.feed(&retry) && retry_hello.rejected());
    let mut oversized = vec![0; 16_384];
    oversized[..5].copy_from_slice(&[22,3,3,0x3f,0xff]);
    assert!(!probe::Hello::default().feed(&oversized));
}

fn application(n: u16) -> Vec<u8> {
    let mut v = vec![23, 3, 3];
    v.extend_from_slice(&n.to_be_bytes());
    v.resize(5 + usize::from(n), 0xab);
    v
}

#[test]
fn complete_record_across_every_header_and_body_split() {
    let mut flight = hello();
    flight.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    flight.extend_from_slice(&application(16_401));
    let boundary = flight.len();
    flight.extend_from_slice(&application(32));
    for cut in 0..boundary {
        let mut records = probe::Records::default();
        let mut hello = probe::Hello::default();
        assert_eq!(records.consume(&flight[..cut], hello.feed(&flight[..cut])), None);
        assert_eq!(records.consume(&flight[cut..], hello.feed(&flight[cut..])),
                   Some(boundary - cut), "cut {cut}");
        assert!(records.tracking());
    }
    let mut records = probe::Records::default();
    let mut hello = probe::Hello::default();
    for (i, b) in flight[..boundary].chunks(1).enumerate() {
        assert_eq!(records.consume(b, hello.feed(b)), (i + 1 == boundary).then_some(1));
    }
}

#[test]
fn headers_and_payload_lookalikes_never_trigger_early() {
    let app = application(300);
    let mut records = probe::Records::default();
    assert_eq!(records.consume(&[22, 3, 1, 0, 1, 1], false), None);
    assert_eq!(records.consume(&app, false), None);
    assert_eq!(records.consume(&app[..5], true), None);
    assert_eq!(records.consume(&application(17), true), None);
    assert_eq!(records.consume(&app[27..], true), Some(278));
    for prefix in [&[23,3,3,0,16][..], &[23,3,3,65,1], &[23,3,1,0,17],
                   &[20,3,3,0,1,2], &[22,3,3,0,0], b"noise"] {
        let mut records = probe::Records::default();
        assert_eq!(records.consume(prefix, true), None);
        assert!(!records.tracking());
        assert_eq!(records.consume(&app, true), None);
    }
}

#[test]
fn automatic_and_fixed_windows_share_the_same_json() {
    for (size, ok) in [(0u64, true), (1, false), (1 << 20, true),
                       (16 << 20, true), ((16 << 20) + 1, false), (1 << 32, false)] {
        let mut cfg = client();
        let node = &mut cfg["outbounds"][0];
        node["transport"]["direct_receive_window"] = json!(size);
        assert_eq!(direct(node).is_ok(), ok, "window {size}");
    }
}
