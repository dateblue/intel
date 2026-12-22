// Run the Android dashboard state machine in the standard Linux tests job.
// Keep all stateful cases in one test because the production app has one VPN.
#[path="../vendor/clash-lib/src/dashboard.rs"]
mod dashboard;

use dashboard::{configure, measure, mode, selected, snapshot, track, transport, Peer};
use serde_json::{Value,json};

fn state(epoch:u64) -> Value { serde_json::from_str(&snapshot(epoch)).unwrap() }

fn chain(names:&[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

async fn sample(epoch:u64,tag:&str,remote:&str) -> Option<Peer> {
    let f=measure(async {
        transport(epoch,tag,remote.parse().unwrap());
        tokio::task::yield_now().await;
    });
    fn require_send<T:Send>(_:&T) {}
    require_send(&f);
    f.await.1
}

#[tokio::test]
async fn main_group_follows_traffic_not_tests_or_other_selectors() {
    let profile=json!({
      "proxy-groups":[{"name":"NETFLIX"},{"name":"节点选择"},{"name":"自动选择"},{"name":"漏网之鱼"}],
      "rules":["MATCH,漏网之鱼"]
    });
    let v4="192.0.2.7:443";
    let v6="[2001:db8::7]:443";
    configure(&profile,1);
    selected("NETFLIX","KR-xhttp");
    selected("漏网之鱼","节点选择");
    selected("节点选择","KR-xhttp");
    let kr=chain(&["KR-xhttp","节点选择","国外直连"]);
    let media=chain(&["KR-xhttp","NETFLIX"]);
    assert_eq!(state(1)["node"],"KR-xhttp");
    assert_eq!(state(1)["group"],"节点选择");
    transport(1,"SG-hy2",v6.parse().unwrap());
    assert!(measure(async {}).await.1.is_none());
    assert!(track(false,1,&kr,sample(1,"KR-xhttp",v4).await).is_none());
    assert!(track(true,1,&media,sample(1,"KR-xhttp",v6).await).is_none());
    assert_eq!(state(1)["seen"],0);
    let (a,b)=tokio::join!(sample(1,"KR-xhttp",v4),sample(1,"KR-xhttp",v6));
    let first=track(true,1,&kr,a).unwrap();
    let second=track(true,1,&kr,b).unwrap();
    assert_eq!(state(1)["active"],3);
    drop(second);
    assert_eq!(state(1)["active"],1);
    drop(first);
    assert_eq!(state(1)["active"],0);
    assert_eq!(state(1)["last"],2);

    let old=track(true,1,&kr,sample(1,"KR-xhttp",v4).await).unwrap();
    selected("节点选择","自动选择");
    assert!(state(1)["node"].is_null());
    selected("自动选择","SG-hy2");
    assert_eq!(state(1)["last"],0);
    let sg=chain(&["SG-hy2","自动选择","节点选择","漏网之鱼"]);
    let live=track(true,1,&sg,sample(1,"SG-hy2","[::ffff:192.0.2.7]:2087").await).unwrap();
    drop(old);
    assert_eq!(state(1)["active"],1);
    assert!(track(true,1,&kr,sample(1,"KR-xhttp",v6).await).is_none());
    assert_eq!(state(1)["node"],"SG-hy2");
    assert_eq!(state(2)["seen"],0);
    assert_eq!(state(2)["last"],0);
    assert!(track(true,2,&sg,sample(1,"SG-hy2",v4).await).is_none());
    let now=track(true,2,&sg,sample(2,"SG-hy2",v4).await).unwrap();
    drop(live);
    assert_eq!(state(2)["active"],1);
    drop(now);
    mode(Some("DIRECT"));
    assert_eq!(state(2)["node"],"DIRECT");
    selected("GLOBAL","KR-tu5");
    mode(Some("GLOBAL"));
    assert_eq!(state(2)["node"],"KR-tu5");
    mode(None);
    assert_eq!(state(2)["node"],"SG-hy2");
    selected("自动选择","节点选择");
    assert!(state(2)["node"].is_null());
    configure(&json!({"rules":["MATCH,KR-xhttp"]}),3);
    assert_eq!(state(3)["node"],"KR-xhttp");
    assert_eq!(state(3)["seen"],0);
}
