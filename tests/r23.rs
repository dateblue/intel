// Exercise exactly the helper called by the production transports.
#[path="../vendor/clash-lib/src/proxy/utils/family_race.rs"]
mod family_race;
use serde_json::{Value,json};
use sb_rust::config::translate;
fn config()->Value {
    let mut root:Value=serde_json::from_str(include_str!("../examples/client.json")).unwrap();
    let (_,public)=sb_cdn::generate().unwrap();
    let node=&mut root["outbounds"][0];
    node["tls"]=json!({"enabled":true,"server_name":"edge.example.org","alpn":["h2"]});
    node["transport"]=json!({"type":"sbxhttp","path":"/cdn","mode":"cdn"});
    node["encryption"]=json!(public);
    root
}
#[test]
fn cdn_requires_verified_tls_and_enc(){
    let input=config();
    let plan=translate(&input,None,false).unwrap();
    assert_eq!(plan.runtime["proxies"][0]["network"],"sb-enc-cdn");
    assert_eq!(plan.runtime["proxies"][0]["sb-cdn"]["protocol"],"h2");
    for (field,bad) in [
        ("/encryption",json!("none")),("/encryption",Value::Null),
        ("/tls/enabled",json!(false)),("/tls/server_name",json!("127.0.0.1")),
        ("/transport/path",json!("/x/../y")),("/transport/path",json!("/x?debug=1")),
    ] {
        let mut r=input.clone();
        *r["outbounds"][0].pointer_mut(field).unwrap()=bad;
        assert!(translate(&r,None,true).is_err(),"{field}");
    }
    for name in ["h2","h3","auto","h1","ws"] {
        let mut r=input.clone();
        r["outbounds"][0]["transport"]["cdn_protocol"]=json!(name);
        if name!="h2" { assert!(translate(&r,None,true).is_err()); }
        r["outbounds"][0]["tls"].as_object_mut().unwrap().remove("alpn");
        assert_eq!(translate(&r,None,true).is_ok(),name!="h1");
    }
    for name in ["insecure","reality"] {
        let mut r=input.clone();
        r["outbounds"][0]["tls"][name]=json!(true);
        assert!(translate(&r,None,true).is_err());
    }
    let mut r=input;
    r["outbounds"][0]["flow"]=json!("xtls-rprx-vision");
    assert!(translate(&r,None,true).is_err());
}

#[test]
fn cdn_single_edge_uses_server_and_preserves_sni() {
    let mut cfg = config();
    for addr in ["192.0.2.9", "2001:db8::9"] {
        cfg["outbounds"][0]["server"] = json!(addr);
        for enabled in [true, false] {
            cfg["outbounds"][0]["transport"]["xmux"] = json!(enabled);
            let plan = translate(&cfg, None, false).unwrap();
            let out = &plan.runtime["proxies"][0];
            assert_eq!(out["server"], addr);
            assert_eq!(out["servername"], "edge.example.org");
            assert_eq!(out["sb-cdn"]["xmux"], enabled);
            assert!(out["sb-cdn"].get("ips").is_none());
            assert!(translate(&cfg, None, true).is_ok());
        }
    }
    cfg["outbounds"][0]["transport"]["xmux"] = json!(true);
    for list in [json!([]), json!(["192.0.2.9"]), json!(["192.0.2.9", "2001:db8::9"])] {
        cfg["outbounds"][0]["transport"]["cdn_ips"] = list;
        let err = translate(&cfg, None, true).err().expect("retired option must fail validation");
        assert!(format!("{err:#}").contains("remove transport.cdn_ips"));
    }
}

#[test]
fn websocket_requires_verified_tls_and_a_single_edge() {
    let mut cfg = config();
    cfg["outbounds"][0]["transport"]["cdn_protocol"] = json!("ws");
    cfg["outbounds"][0]["tls"]["alpn"] = json!(["http/1.1"]);
    for addr in ["192.0.2.6", "2001:db8::6"] {
        cfg["outbounds"][0]["server"] = json!(addr);
        let plan = translate(&cfg, None, false).unwrap();
        let out = &plan.runtime["proxies"][0];
        assert_eq!(out["sb-cdn"]["protocol"], "ws");
        assert_eq!(out["server"], addr);
        assert_eq!(out["servername"], "edge.example.org");
    }
    cfg["outbounds"][0]["tls"]["insecure"] = json!(true);
    assert!(translate(&cfg, None, true).is_err());
    cfg["outbounds"][0]["tls"]["insecure"] = json!(false);
    cfg["outbounds"][0]["transport"]["cdn_ips"] = json!(["192.0.2.6", "2001:db8::6"]);
    assert!(translate(&cfg, None, true).is_err());
}
