//! Exercise the same sequential family policy used by the runtime.
#[path="../vendor/clash-lib/src/proxy/utils/family_race.rs"]
mod family_race;
use sb_rust::config::translate;
use serde_json::{Value,json};
use std::time::Duration;

#[tokio::test]
async fn slow_ipv6_success_never_constructs_ipv4() {
    for policy in ["prefer_ipv6", "auto"] {
        let mut seen = Vec::new();
        let result = family_race::sequential(policy, |v6| {
            seen.push(v6);
            async move {
                if v6 {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }
                Ok(v6)
            }
        }).await.unwrap();
        assert!(result);
        assert_eq!(seen, [true]);
    }
}

#[tokio::test]
async fn missing_aaaa_falls_back_immediately_and_does_not_stick() {
    let mut seen = Vec::new();
    for up in [false, true] {
        let chosen = tokio::time::timeout(Duration::from_secs(1),
            family_race::sequential("prefer_ipv6", |v6| {
                seen.push(v6);
                async move {
                    anyhow::ensure!(!v6 || up, "no AAAA");
                    Ok(v6)
                }
            })).await.unwrap().unwrap();
        assert_eq!(chosen, up);
    }
    assert_eq!(seen, [true, false, true]);
}

#[test]
fn default_node_family_is_independent_of_application_dns() {
    let mut cfg:Value=serde_json::from_str(include_str!("../examples/r52-tun.json")).unwrap();
    cfg["dns"]["strategy"]=json!("prefer_ipv4");
    for n in cfg["outbounds"].as_array_mut().unwrap(){n.as_object_mut().unwrap().remove("domain_resolver");}
    cfg["route"].as_object_mut().unwrap().remove("default_domain_resolver");
    let plan=translate(&cfg,None,true).unwrap().dns.unwrap();
    assert_eq!(plan.strategy,"prefer_ipv4");
    for node in ["SB","HY","TU"] {assert_eq!(plan.node_strategy(node),"prefer_ipv6");}
}

#[test]
fn same_host_different_transports_have_distinct_preferences() {
    let mut cfg:Value=serde_json::from_str(include_str!("../examples/r52-tun.json")).unwrap();
    let host=cfg["outbounds"][0]["server"].clone();
    cfg["outbounds"][1]["server"]=host.clone();
    cfg["outbounds"][2]["server"]=host;
    cfg["outbounds"][1]["domain_resolver"]["strategy"]=json!("prefer_ipv4");
    cfg["outbounds"][2]["domain_resolver"]["strategy"]=json!("ipv4_only");
    let dns=translate(&cfg,None,true).unwrap().dns.unwrap();
    assert_eq!(dns.node_strategy("SB"),"prefer_ipv6");
    assert_eq!(dns.node_strategy("HY"),"prefer_ipv4");
    assert_eq!(dns.node_strategy("TU"),"ipv4_only");
    cfg["outbounds"][1]["domain_resolver"]["strategy"]=json!("unknown");
    assert!(translate(&cfg,None,true).is_err());
}

#[cfg(any(target_os="linux",windows))]
#[test]
fn split_routes_and_incomplete_source_evidence() {
    use clash_lib::sb_dns::combined;
    assert_eq!(combined(Some(1),Some(2)),3);
    assert_eq!(combined(Some(1),None),1);
    assert_eq!(combined(None,Some(2)),2);
    assert_eq!(combined(Some(3),None),0);
    assert_eq!(combined(Some(1),Some(0)),0);
}
