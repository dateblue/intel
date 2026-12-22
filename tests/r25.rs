//! Exercise the same race and framing logic used by the runtime.
#[path="../vendor/clash-lib/src/proxy/utils/family_race.rs"]
mod family_race;
use sb_rust::config::translate;
use serde_json::{Value,json};
use std::{sync::atomic::{AtomicBool,Ordering},time::Duration};

#[tokio::test]
async fn successful_first_candidate_does_not_start_second() {
    let started=AtomicBool::new(false);
    let result=family_race::race(async{Ok(6)},async{
        started.store(true,Ordering::Relaxed);
        Ok(4)
    },Duration::from_millis(200)).await.unwrap();
    assert_eq!(result,6);
    assert!(!started.load(Ordering::Relaxed));
}

#[tokio::test]
async fn loser_is_dropped_before_return() {
    struct Lease<'a>(&'a AtomicBool);
    impl Drop for Lease<'_> {fn drop(&mut self){ self.0.store(true,Ordering::Relaxed); }}
    let stopped=AtomicBool::new(false);
    let result=family_race::race(async {
        let _keep=Lease(&stopped);
        std::future::pending::<anyhow::Result<u8>>().await
    },async{Ok(4)},Duration::ZERO).await.unwrap();
    assert_eq!(result,4);
    assert!(stopped.load(Ordering::Relaxed));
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
