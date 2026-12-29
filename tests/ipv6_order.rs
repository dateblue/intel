//! Real SB-XHTTP over IPv4/IPv6 loopback, independent of the runner's WAN.
#![cfg(target_os = "linux")]
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use sb_rust::{config::translate, server::Server};
use serde_json::{Value, json};
use std::{net::SocketAddr, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

const LOCAL: &str = "127.0.0.1:0";

async fn dns(socket: UdpSocket, seen: tokio::sync::mpsc::UnboundedSender<u8>) -> Result<()> {
    let sock = Arc::new(socket);
    let mut q = [0; 2048];
    loop {
        let (n, src) = sock.recv_from(&mut q).await?;
        let end = 12 + q[12..n].iter().position(|c| *c == 0).unwrap() + 5;
        let kind = q[end - 3];
        seen.send(kind)?;
        let mut a = q[..end].to_vec();
        a[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        let ip = match kind {
            28 => std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
            1 => vec![127, 0, 0, 1],
            _ => continue,
        };
        a.extend([0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 60, 0, ip.len() as u8]);
        a.extend(ip);
        let sock = sock.clone();
        tokio::spawn(async move {
            if kind == 28 {
                sleep(Duration::from_millis(450)).await;
            }
            sock.send_to(&a, src).await.unwrap();
        });
    }
}

async fn transfer(local: SocketAddr, echo: SocketAddr) -> Result<()> {
    let mut s = BufReader::new(TcpStream::connect(local).await?);
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await?;
    let mut line = String::new();
    ensure!(
        s.read_line(&mut line).await? > 0 && line.contains(" 200 "),
        "{line:?}"
    );
    loop {
        line.clear();
        ensure!(s.read_line(&mut line).await? > 0);
        if line == "\r\n" {
            break;
        }
    }
    s.write_all(b"ordered").await?;
    let mut data = [0; 7];
    s.read_exact(&mut data).await?;
    ensure!(&data == b"ordered");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_ipv6_then_failure_then_recovery() -> Result<()> {
    clash_lib::setup_default_crypto_provider();
    let v4 = TcpListener::bind(LOCAL).await?;
    let node_port = v4.local_addr()?.port();
    let v6 = TcpListener::bind(("::1", node_port)).await?;
    let echo = TcpListener::bind(LOCAL).await?;
    let target = echo.local_addr()?;
    let local_port = TcpListener::bind(LOCAL).await?;
    let local = local_port.local_addr()?;
    let responder = UdpSocket::bind(LOCAL).await?;
    let dns_port = responder.local_addr()?.port();
    let (seen, mut questions) = tokio::sync::mpsc::unbounded_channel();
    let mock = tokio::spawn(dns(responder, seen));
    let echoer = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    // Temporary local TLS fixture. No external DNS, credentials or server.
    let dir = std::env::temp_dir().join(format!("sb-order-{}-{node_port}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let cover_port = TcpListener::bind(LOCAL).await?;
    let cover = cover_port.local_addr()?;
    let origin_port = TcpListener::bind(LOCAL).await?;
    let server_addr = origin_port.local_addr()?;
    drop(cover_port);
    let status = Command::new("openssl")
        .current_dir(&dir)
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-x509",
            "-subj",
            "/CN=localhost",
            "-days",
            "1",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .stderr(Stdio::null())
        .status()
        .await?;
    ensure!(status.success());
    let mut tls = Command::new("openssl")
        .current_dir(&dir)
        .args([
            "s_server",
            "-quiet",
            "-www",
            "-accept",
            &cover.to_string(),
            "-alpn",
            "h2",
            "-tls1_3",
            "-cert",
            "cert.pem",
            "-key",
            "key.pem",
        ])
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let (sk, pk) = core_reality::generate_x25519_keypair()?;
    let mut srv =
        serde_json::from_str::<Value>(include_str!("../examples/server.json"))?["inbounds"][0]
            .take();
    let mut node =
        serde_json::from_str::<Value>(include_str!("../examples/client.json"))?["outbounds"][0]
            .take();
    srv["listen"] = json!("127.0.0.1");
    srv["listen_port"] = json!(server_addr.port());
    srv["tls"]["server_name"] = json!("localhost");
    srv["tls"]["reality"]["private_key"] = json!(B64.encode(sk));
    srv["tls"]["reality"]["handshake"] = json!({"server":"127.0.0.1","server_port":cover.port()});
    // The two listeners live on loopback, even if the physical uplink is
    // IPv4-only. Use the existing local-name policy. Keep the UDP resolver
    // below, so AAAA delay and the order of A/AAAA queries are exercised.
    node["server"] = json!("node.localhost");
    node["server_port"] = json!(node_port);
    node["tls"]["server_name"] = json!("localhost");
    node["tls"]["reality"]["public_key"] = json!(B64.encode(pk));
    let quit = CancellationToken::new();
    drop(origin_port);
    let server = tokio::spawn(Server::parse(&srv)?.run(quit.clone()));
    let root = json!({
        "inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":local.port()}],
        "outbounds":[node,{"type":"direct","tag":"local"}],
        "route":{"final":"SB"},
        "dns":{"strategy":"prefer_ipv6","final":"dns_direct","servers":[
            {"type":"udp","tag":"dns_direct","server":"127.0.0.1","server_port":dns_port}
        ]}
    });
    let p = translate(&root, None, true)?;
    let mut conf = clash_lib::Config::Str(serde_yaml::to_string(&p.runtime)?).try_parse()?;
    conf.dns.sb = p.dns;
    drop(local_port);
    let worker = tokio::spawn(clash_lib::start(
        conf,
        dir.to_str().unwrap().to_owned(),
        None,
        tokio::sync::broadcast::channel(256).0,
        quit.clone(),
        Default::default(),
    ));
    let outcome = timeout(Duration::from_secs(34), async {
        while TcpStream::connect(local).await.is_err() {
            ensure!(!server.is_finished() && !worker.is_finished());
            sleep(Duration::from_millis(25)).await;
        }
        // Slow DNS + slow handshake, explicit EOF, silent peer, then healthy IPv6.
        // Both listeners stay available. IPv4 could answer immediately if contacted.
        for case in ["slow", "eof", "timeout", "recovered"] {
            let started = Instant::now();
            let exchange = tokio::spawn(transfer(local, target));
            let (six, _) = timeout(Duration::from_secs(3), v6.accept())
                .await
                .with_context(|| {
                    format!(
                        "{case}: no IPv6 connection on [::1]:{node_port} in 3s, next DNS type {:?} (28=AAAA, 1=A)",
                        questions.try_recv().ok()
                    )
                })??;
            let mut inbound = match case {
                "slow" => {
                    ensure!(
                        questions.try_recv().ok() == Some(28),
                        "slow: expected the mock resolver to receive AAAA first"
                    );
                    sleep(Duration::from_millis(3350)).await;
                    // A delayed UDP answer may cause an AAAA retransmission.
                    // No A question is permitted before an IPv6 failure.
                    while let Ok(record) = questions.try_recv() {
                        ensure!(record == 28, "speculative A lookup");
                    }
                    six
                }
                "eof" => {
                    drop(six);
                    let (four, _) = timeout(Duration::from_secs(2), v4.accept())
                        .await
                        .context("eof: IPv4 fallback missing after the IPv6 peer closed")??;
                    loop {
                        match questions.recv().await {
                            Some(28) => continue,
                            Some(1) => break,
                            other => anyhow::bail!("expected fallback A, got {other:?}"),
                        }
                    }
                    four
                }
                "timeout" => {
                    let (four, _) = timeout(Duration::from_secs(11), v4.accept())
                        .await
                        .context("timeout: IPv4 fallback missing after a silent IPv6 peer")??;
                    ensure!(
                        started.elapsed() >= Duration::from_millis(7900),
                        "early IPv4 attempt"
                    );
                    drop(six);
                    four
                }
                _ => six,
            };
            let mut origin = TcpStream::connect(server_addr).await?;
            let pump =
                tokio::spawn(async move { copy_bidirectional(&mut inbound, &mut origin).await });
            timeout(Duration::from_secs(5), exchange)
                .await
                .with_context(|| format!("{case}: timed out during the SB-XHTTP echo"))???;
            pump.abort();
            ensure!(
                timeout(Duration::from_millis(70), v4.accept())
                    .await
                    .is_err(),
                "{case}: unexpected IPv4 connection"
            );
            eprintln!("PASS {case} in {:?}", started.elapsed());
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    quit.cancel();
    mock.abort();
    echoer.abort();
    let _ = tls.kill().await;
    let _ = timeout(Duration::from_secs(4), worker).await;
    let _ = timeout(Duration::from_secs(4), server).await;
    std::fs::remove_dir_all(dir)?;
    outcome?
}
