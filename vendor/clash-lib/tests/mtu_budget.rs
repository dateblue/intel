//! Real Quinn endpoints on ::1. An ordinary UDP forwarder measures each
//! outbound datagram *before* the optional eight-byte HY2 wrapper.
//! Linux CI also exercises the Windows policy; no external address is used.
#[path = "../src/proxy/hysteria2/outbound/mtu_budget.rs"]
mod budget;
#[path = "../src/proxy/hysteria2/congestion.rs"]
mod congestion;

use std::{
    net::SocketAddr,
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
    time::Duration,
};
use tokio::{net::UdpSocket, time::{sleep, timeout}};

async fn trial(salted: bool, disabled: bool) {
    let local: SocketAddr = "[::1]:0".parse().unwrap();
    let id = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let der = id.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(id.signing_key.serialize_der()).unwrap();
    let config = quinn::ServerConfig::with_single_cert(vec![der.clone()], key).unwrap();
    let server = quinn::Endpoint::server(config, local).unwrap();
    let peer = server.local_addr().unwrap();
    let relay = UdpSocket::bind(local).await.unwrap();
    let proxy = relay.local_addr().unwrap();
    let max = Arc::new(AtomicUsize::new(0));
    let seen = max.clone();
    let forward = tokio::spawn(async move {
        let mut client: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, from) = relay.recv_from(&mut buf).await.unwrap();
            let to = if from == peer {
                client.unwrap()
            } else {
                assert_eq!(from.ip(), peer.ip());
                seen.fetch_max(n, Ordering::Relaxed);
                client = Some(from);
                peer
            };
            relay.send_to(&buf[..n], to).await.unwrap();
        }
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let mut config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let cap = budget::upper_bound(true, proxy, salted).unwrap();
    let mut transport = quinn_proto::TransportConfig::default();
    budget::configure(&mut transport, disabled, Some(cap));
    config.transport_config(Arc::new(transport));
    // Endpoint::client tries to enable dual-stack even on ::1. Use the
    // same native loopback bind as Endpoint::server, keeping IPv6 coverage.
    let socket = std::net::UdpSocket::bind(local)
        .expect("bind the QUIC client to IPv6 loopback");
    socket.set_nonblocking(true).expect("set the client socket nonblocking");
    let mut client = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    ).expect("wrap the IPv6 client socket in Quinn");
    let bound = client.local_addr().expect("read the bound client address");
    assert_eq!(bound.ip(), local.ip());
    assert_ne!(bound.port(), 0);
    client.set_default_client_config(config);
    let connect = client.connect(proxy, "localhost").unwrap();
    let (out, inbound) = tokio::join!(connect, async {
        server.accept().await.unwrap().await.unwrap()
    });
    let out = out.unwrap();
    let data: Vec<u8> = (0..65537).map(|i| (i % 251) as u8).collect();
    let tx = async {
        let mut stream = out.open_uni().await.unwrap();
        stream.write_all(&data).await.unwrap();
        stream.finish().unwrap();
    };
    let rx = async {
        let mut stream = inbound.accept_uni().await.unwrap();
        assert_eq!(stream.read_to_end(data.len()).await.unwrap(), data);
    };
    tokio::join!(tx, rx);
    sleep(Duration::from_millis(350)).await;
    assert!(!forward.is_finished());
    forward.abort();
    let _ = forward.await;
    let n = max.load(Ordering::Relaxed);
    let limit = if disabled { 1200 } else { usize::from(cap) };
    assert!((1200..=limit).contains(&n), "unexpected QUIC payload {n}, limit {limit}");
    assert!(n + (if salted { 8 } else { 0 }) <= 1232);
    eprintln!("IPv6 loopback, salt={salted}, disabled={disabled}, maximum QUIC payload={n}");
}

#[tokio::test]
async fn quinn_respects_the_outbound_size_budget() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for (salted, disabled) in [(false, false), (true, false), (true, true)] {
        timeout(Duration::from_secs(15), trial(salted, disabled)).await.unwrap();
    }
}
