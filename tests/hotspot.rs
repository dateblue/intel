#![feature(ip)]
#[path = "../vendor/clash-lib/src/hotspot_policy.rs"]
mod policy;
use policy::{Binding, internet_address};

#[test]
fn ap_is_not_assumed_to_be_dot_one() {
    let b = Binding::parse("10.23.45.240/24 7890 17 *").unwrap();
    assert_eq!(b.net.addr().to_string(), "10.23.45.240");
    for ip in ["10.23.45.5", "10.23.45.57"] {
        assert!(b.allows(ip.parse().unwrap()));
    }
    for ip in [
        "10.23.45.0",
        "10.23.45.240",
        "10.23.45.255",
        "10.23.44.1",
        "10.0.0.1",
        "127.0.0.1",
        "::1",
        "::ffff:10.23.45.5",
    ] {
        assert!(!b.allows(ip.parse().unwrap()), "{ip}");
    }
}
#[test]
fn allowlist_is_intersected_with_real_interface_prefix() {
    let b = Binding::parse("192.168.43.17/28 65535 1 192.168.43.18,192.168.43.27").unwrap();
    for i in 0..=255 {
        assert_eq!(
            b.allows(format!("192.168.43.{i}").parse().unwrap()),
            i == 18 || i == 27
        );
    }
    for s in [
        "",
        "-",
        "0.0.0.0/0 7890 3 *",
        "10.1.1.1/8 7890 3 *",
        "172.32.1.1/24 7890 3 *",
        "172.16.1.1/31 7890 3 *",
        "127.0.0.1/24 7890 3 *",
        "192.168.1.0/24 7890 3 *",
        "192.168.1.1/24 0 3 *",
        "192.168.1.1/24 65536 3 *",
        "192.168.1.1/24 7890 0 *",
        "10.0.0.1/24 7890 3 ",
        "10.0.0.1/24 7890 3 10.0.1.2",
        "10.0.0.1/24 7890 3 10.0.0.5,",
        "10.0.0.1/24 7890 3 10.0.0.5,10.0.0.5",
        "10.0.0.1/24 7890 3 * more",
    ] {
        assert!(Binding::parse(s).is_none(), "{s}");
    }
}
#[test]
fn shared_direct_does_not_reach_phone_or_lan() {
    for s in [
        "0.0.0.0",
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "10.23.45.240",
        "192.168.0.1",
        "172.31.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(!internet_address(s.parse().unwrap()), "{s}");
    }
    for s in ["1.1.1.1", "2606:4700:4700::1111", "64:ff9b::101:101"] {
        assert!(internet_address(s.parse().unwrap()), "{s}");
    }
}

#[path = "../vendor/clash-lib/src/hotspot_stats.rs"]
mod stats;

#[test]
fn hotspot_counts_are_scoped_to_allowed_devices_and_one_listener() {
    let clients = [
        "10.23.45.5".parse().unwrap(),
        "10.23.45.57".parse().unwrap(),
    ];
    let m = stats::Metrics::new(&clients);
    let tv = clients[1].into();
    let laptop = clients[0].into();
    assert!(m.device("10.23.45.80".parse().unwrap()).is_none());
    m.blocked();
    m.busy();
    let t = m.accept(tv);
    for code in [200, 400, 403, 502, 504] {
        t.connect_start();
        t.connect_result(code);
    }
    t.upload(1024);
    t.download(2048);
    let pc = m.accept(laptop);
    pc.http();
    pc.socks();
    let report = m.snapshot(false);
    assert!(report.contains("来源被拒 1    并发已满 1"));
    let (pc_report, tv_report) = report.split_once("10.23.45.57").unwrap();
    assert!(pc_report.contains("HTTP 1    SOCKS5 1"));
    assert!(pc_report.contains("CONNECT 请求 0    成功 0"));
    for field in [
        "TCP 1",
        "CONNECT 请求 5    成功 1",
        "400 格式错误  1",
        "403 拒绝  1",
        "502 连接失败  1",
        "504 超时  1",
        "上传 1.0 KiB    下载 2.0 KiB",
    ] {
        assert!(tv_report.contains(field), "{tv_report}");
    }
    assert_eq!(
        m.snapshot(true),
        stats::Metrics::new(&clients).snapshot(false)
    );
    t.download(7);
    assert!(m.snapshot(false).contains("下载 7 B"));
    assert!(
        !stats::Metrics::new(&clients)
            .snapshot(false)
            .contains("下载 7 B")
    );
}

#[test]
fn hotspot_metrics_never_grow_beyond_their_bound() {
    let m = stats::Metrics::default();
    for i in 1..=64 {
        m.accept(format!("10.23.45.{i}").parse().unwrap());
    }
    let report = m.snapshot(false);
    assert_eq!(report.matches("10.23.45.").count(), 32);
    assert!(report.contains("其他设备    TCP 32"));
}
