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
