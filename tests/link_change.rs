//! Switch link masks with one live resolver. All packets stay on loopback.
#![cfg(target_os = "linux")]
use sb_rust::config::translate;
use serde_json::json;
use std::{
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
const LOCAL: &str = "127.0.0.1:0";
async fn request(sock: &UdpSocket, dst: SocketAddr, host: &str) -> Option<Vec<u8>> {
    let mut q = vec![0x34, 0x21, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 28, 0, 1]);
    sock.send_to(&q, dst).await.unwrap();
    let mut reply = [0u8; 1500];
    let (n, src) = timeout(Duration::from_millis(250), sock.recv_from(&mut reply))
        .await
        .ok()?
        .ok()?;
    assert_eq!(src, dst);
    assert!(n >= 12 && reply[..2] == q[..2] && reply[3] & 15 == 0);
    Some(reply[..n].to_vec())
}
async fn expect(sock: &UdpSocket, dst: SocketAddr, host: &str, expected: &str) {
    for _ in 0..40 {
        if let Some(reply) = request(sock, dst, host).await {
            if reply[6..8] == [0, 0] {
                if expected.is_empty() {
                    return;
                }
            } else {
                let addr =
                    Ipv6Addr::from(<[u8; 16]>::try_from(&reply[reply.len() - 16..]).unwrap());
                if expected == "fake" && addr.segments()[..2] == [0x2001, 0xdb8] {
                    return;
                }
                if addr.to_string() == expected {
                    return;
                }
            }
        }
        sleep(Duration::from_millis(25)).await;
    }
    panic!("no expected response for {host} -> {expected:?}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switching_only_changes_direct_public_aaaa() {
    clash_lib::setup_default_crypto_provider();
    let responder = UdpSocket::bind(LOCAL).await.unwrap();
    let port = responder.local_addr().unwrap().port();
    let mock = tokio::spawn(async move {
        let mut q = [0u8; 2048];
        loop {
            let (n, src) = responder.recv_from(&mut q).await.unwrap();
            let end = 12 + q[12..n].iter().position(|c| *c == 0).unwrap() + 5;
            let mut a = q[..end].to_vec();
            a[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            let data: Ipv6Addr = if &q[13..16] == b"lan" {
                "fd11::44"
            } else {
                "240e:1::44"
            }
            .parse()
            .unwrap();
            a.extend([0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
            a.extend(data.octets());
            responder.send_to(&a, src).await.unwrap();
        }
    });
    let client = UdpSocket::bind(LOCAL).await.unwrap();
    let addr = UdpSocket::bind(LOCAL).await.unwrap().local_addr().unwrap();
    let socks = std::net::TcpListener::bind(LOCAL)
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = json!({
      "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":socks}],
      "outbounds":[{"type":"direct","tag":"local"}],
      "dns":{"listen":addr.to_string(),"strategy":"prefer_ipv6","optimistic":true,"final":"dns_direct",
        "servers":[{"type":"udp","tag":"dns_direct","server":"127.0.0.1","server_port":port},
                   {"type":"udp","tag":"alt","server":"127.0.0.1","server_port":port},
                   {"type":"fakeip","tag":"fake","inet4_range":"28.0.0.0/8","inet6_range":"2001:db8::/32"}],
        "rules":[{"domain_suffix":"fake.test","server":"fake"},{"domain_suffix":"alt.test","server":"alt"}]}
    });
    let p = translate(&config, None, false).unwrap();
    let (change, events) = tokio::sync::watch::channel(1u8);
    let mut spec = p.dns.unwrap();
    spec.events = Some(events);
    let mut conf = clash_lib::Config::Str(serde_yaml::to_string(&p.runtime).unwrap())
        .try_parse()
        .unwrap();
    conf.dns.sb = Some(spec);
    let logs = tokio::sync::broadcast::channel(256).0;
    let quit = CancellationToken::new();
    let dir = std::env::temp_dir().join(format!("sb-dns-{}-{}", std::process::id(), socks));
    std::fs::create_dir(&dir).unwrap();
    let worker = tokio::spawn(clash_lib::start(
        conf,
        dir.to_str().unwrap().to_owned(),
        None,
        logs,
        quit.clone(),
        Default::default(),
    ));
    // Include duplicate family events (two distinct IPv4 Wi-Fi networks)
    // and brief periods without an assigned address during a handoff.
    for mask in [1, 0, 3, 1, 2, 0, 1, 3, 0, 1, 1, 3, 1] {
        change.send_replace(mask);
        expect(
            &client,
            addr,
            "www.test",
            if mask == 1 { "" } else { "240e:1::44" },
        )
        .await;
        expect(&client, addr, "lan.test", "fd11::44").await;
        expect(&client, addr, "alt.test", "240e:1::44").await;
        expect(&client, addr, "fake.test", "fake").await;
        assert!(!worker.is_finished());
    }
    quit.cancel();
    mock.abort();
    let _ = timeout(Duration::from_secs(5), worker).await;
    std::fs::remove_dir_all(dir).unwrap();
}
