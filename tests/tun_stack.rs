//! Raw IP injected at the TUN netstack boundary. The kernel driver and
//! device provisioning are outside the scope of these tests.
#![cfg(all(debug_assertions, target_os = "linux"))]
use sb_rust::config::translate;
use serde_json::json;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::time::timeout;
fn sum(bytes: &[u8]) -> [u8; 2] {
    let mut total = 0u32;
    for b in bytes.chunks(2) {
        total += (b[0] as u32) << 8 | b.get(1).copied().unwrap_or(0) as u32
    }
    while total > 65535 {
        total = (total >> 16) + (total & 65535)
    }
    (!(total as u16)).to_be_bytes()
}
fn packet(v6: bool, blocked: bool, options: Option<&[u8]>) -> Vec<u8> {
    let mut udp = vec![
        0xb2, 0x33, 0, 53, 0, 0, 0, 0, 0xfe, 0x11, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
    ];
    udp.extend(if blocked {
        b"\x03ads\x04test\0"
    } else {
        b"\x03app\x04test\0"
    });
    udp.extend([0, if v6 { 28 } else { 1 }, 0, 1]);
    if let Some(opts) = options {
        udp[19] = 1; // ARCOUNT
        udp.extend([0, 0, 41, 4, 208, 0, 0, 0, 0]);
        udp.extend((opts.len() as u16).to_be_bytes());
        udp.extend_from_slice(opts);
    }
    let n = udp.len() as u16;
    udp[4..6].copy_from_slice(&n.to_be_bytes());
    let mut p = vec![];
    if v6 {
        p.extend([0x60, 0, 0, 0]);
        p.extend(n.to_be_bytes());
        p.extend([17, 64]);
        for s in ["fd00:ffff:ffff:ffff::1", "fd00:ffff:ffff:ffff::2"] {
            p.extend(s.parse::<Ipv6Addr>().unwrap().octets());
        }
        let mut pseudo = p[8..].to_vec();
        pseudo.extend((n as u32).to_be_bytes());
        pseudo.extend([0, 0, 0, 17]);
        pseudo.extend(&udp);
        udp[6..8].copy_from_slice(&sum(&pseudo));
    } else {
        p.extend([0x45, 0]);
        p.extend((n + 20).to_be_bytes());
        p.extend([0, 1, 0, 0, 64, 17, 0, 0]);
        for s in ["172.18.0.1", "172.18.0.2"] {
            p.extend(s.parse::<Ipv4Addr>().unwrap().octets())
        }
        let check = sum(&p);
        p[10..12].copy_from_slice(&check);
    }
    p.extend(udp);
    p
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_virtual_gateways_intercept_dns() {
    clash_lib::setup_default_crypto_provider();
    let fd = 42; // parsed only, never opened
    let cfg = json!({
       "inbounds":[{"type":"tun","address":["172.18.0.1/30","fd00:ffff:ffff:ffff::1/126"],"dns_mode":"hijack","dns_address":["172.18.0.2","fd00:ffff:ffff:ffff::2"]}],
       "outbounds":[{"type":"direct","tag":"local"}],
       "route":{"rules":[{"action":"hijack-dns","port":53}],"final":"local"},
       "dns":{"strategy":"prefer_ipv6","servers":[{"tag":"dns_direct","type":"udp","server":"127.0.0.1","server_port":9},
           {"tag":"hosts","type":"hosts","predefined":{"app.test":["192.0.2.41","fd11::44"]}}],
           "rules":[{"domain":"ads.test","action":"predefined","rcode":"NXDOMAIN"},{"preferred_by":"hosts","server":"hosts"}],"final":"dns_direct"}
    });
    let p = translate(&cfg, Some(fd), false).unwrap();
    let mut conf = clash_lib::Config::Str(serde_yaml::to_string(&p.runtime).unwrap())
        .try_parse()
        .unwrap();
    assert_eq!(conf.tun.device_id, format!("fd://{fd}"));
    assert!(!conf.tun.auto_route);
    conf.tun.sb_dns_addresses = p.tun_dns;
    conf.dns.sb = p.dns;
    let dir = std::env::temp_dir().join(format!("sb-tun-test-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut inputs = Vec::new();
    for v6 in [false, true] {
        for blocked in [false, true] {
            inputs.push(packet(v6, blocked, None));
        }
    }
    // Reuse the same TCP session, mixing normal, invalid, and omitted
    // options. The in-memory fixture checks TCP and UDP independently.
    let options: &[&[u8]] = &[
        &[0, 11, 0, 0],
        &[],
        &[0, 11, 0, 2, 0, 100],
        &[0, 11, 0, 0, 0, 11, 0, 0],
        &[0, 11, 0, 0, 0xfd, 0xe9, 0, 1, 9],
    ];
    for v6 in [false, true] {
        for opts in options {
            inputs.push(packet(v6, false, Some(*opts)));
        }
    }
    let result = timeout(
        Duration::from_secs(10),
        clash_lib::check_tun_packets(conf, dir.clone(), inputs),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.len(), 4 + 2 * options.len());
    let mut responses = result.iter();
    for v6 in [false, true] {
        for blocked in [false, true] {
            let buf = responses.next().unwrap();
            let n = buf.len();
            let start = if v6 { 40 } else { 20 };
            let dns = &buf[start + 8..n];
            assert_eq!(&buf[start..start + 4], &[0, 53, 0xb2, 0x33]);
            assert_eq!(&dns[..2], &[0xfe, 0x11]);
            assert_eq!(dns[3] & 15, if blocked { 3 } else { 0 });
            assert_eq!(dns[7], u8::from(!blocked));
            if !blocked && v6 {
                assert!(dns.ends_with(&"fd11::44".parse::<Ipv6Addr>().unwrap().octets()));
            }
            if !blocked && !v6 {
                assert!(dns.ends_with(&[192, 0, 2, 41]));
            }
        }
    }
    for _ in 0..2 {
        for opts in options {
            let packet = responses.next().unwrap();
            assert!(packet.ends_with(if opts.ends_with(&[0xfd, 0xe9, 0, 1, 9]) {
                &[0, 5, 0xfd, 0xe9, 0, 1, 9][..]
            } else {
                &[0, 0][..]
            }));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
