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
    for name in ["h2","h3","auto","h1"] {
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
fn cdn_edge_list_is_explicit_and_canonical() {
    let mut cfg = config();
    cfg["outbounds"][0]["transport"]["xmux"] = json!(true);
    for bad in [
        json!([]),
        json!(["192.0.2.1"]),
        json!(["192.0.2.1","192.0.2.1"]),
        json!(["2001:db8::1","2001:0db8:0::1"]),
        json!(["2001:db8::1","192.0.2.1","2001:db8::2"]),
        json!(["192.0.2.1","::ffff:192.0.2.1"]),
        json!(["192.0.2.1:443","192.0.2.2"]),
        json!(["example.net","192.0.2.2"]),
        json!(["192.0.2.1","0.0.0.0"]),
        json!(["192.0.2.1","ff02::1"]),
        json!(["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4"]),
        Value::Null,
    ] {
        cfg["outbounds"][0]["transport"]["cdn_ips"] = bad;
        assert!(translate(&cfg,None,true).is_err());
    }
    for pair in [
        json!(["192.0.2.1","192.0.2.2"]),
        json!(["2001:db8::1","2001:db8::2"]),
        json!(["192.0.2.1","2001:db8::1"]),
        json!(["2001:db8::1","192.0.2.1"]),
    ] {
        cfg["outbounds"][0]["transport"]["cdn_ips"] = pair.clone();
        let plan = translate(&cfg,None,false).unwrap();
        // Preserve the configured slot order regardless of the address family.
        assert_eq!(plan.runtime["proxies"][0]["sb-cdn"]["ips"],pair);
        assert!(translate(&cfg,None,true).is_ok());
    }
    cfg["outbounds"][0]["transport"]["cdn_ips"] = json!(["192.0.2.1","::ffff:192.0.2.2"]);
    let plan = translate(&cfg,None,false).unwrap();
    assert_eq!(plan.runtime["proxies"][0]["sb-cdn"]["ips"],json!(["192.0.2.1","192.0.2.2"]));
    cfg["outbounds"][0]["transport"]["xmux"] = json!(false);
    assert!(translate(&cfg,None,true).is_err());
}
