//! Local kernel ABI test. Uses the production XMUX record layer over loopback.
//! No TLS, VLESS credentials, public interface or external network required.
#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    use sb_h2::link::{self, Io, Lane, Path};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Duration, sleep, timeout};

    async fn round(host: &str, r7: bool) {
        let port = TcpListener::bind((host, 0)).await.unwrap();
        let addr = port.local_addr().unwrap();
        let scope = link::listener_id();
        let path = Path::client("guest", scope, false, addr.is_ipv6());
        let mut streams = Vec::new();
        let mut headers = http::HeaderMap::new();
        headers.insert(link::HEADER, link::VERSION.parse().unwrap());
        assert!(link::offer_repair(&mut headers));
        for id in 1u8..=3 {
            let (client, peer) = tokio::join!(TcpStream::connect(addr), port.accept());
            let socket = peer.unwrap().0;
            let server = Lane::server(false).with_kernel(&socket);
            let lane = server.server_repair(&headers, scope);
            let mut a = Io::new(client.unwrap(), path.lane().client_repair(true));
            let mut b = Io::new(socket, lane.clone());
            a.write_all(&[id]).await.unwrap();
            assert_eq!(b.read_u8().await.unwrap(), id);
            // As in direct transport, authorize only after reading a preface.
            lane.authorize([0x27; 16]);
            streams.push((a, b, id));
        }
        sleep(Duration::from_millis(80)).await;
        for (mut a, mut b, id) in streams {
            let block = vec![id; 32768];
            let mut buf = vec![0; block.len()];
            let (write, read) = tokio::join!(a.write_all(&block), b.read_exact(&mut buf));
            write.unwrap();
            read.unwrap();
            assert_eq!(block, buf);
            b.write_all(&[id + 3]).await.unwrap();
            assert_eq!(a.read_u8().await.unwrap(), id + 3);
            a.shutdown().await.unwrap();
            assert_eq!(b.read(&mut buf).await.unwrap(), 0);
            b.shutdown().await.unwrap();
            assert_eq!(a.read(&mut buf).await.unwrap(), 0);
        }
        let counters = &link::snapshot(scope)[0].counters;
        assert_eq!(counters["repair_sessions"], 3);
        assert_eq!(counters["r7_joined"], if r7 { 3 } else { 0 });
        println!(
            "XMUX_SOCKET_PASS addr={host} sessions=3 r7_joined={}",
            counters["r7_joined"]
        );
    }
    let r7 = std::env::args().nth(1).as_deref() == Some("--require-r7");
    for host in ["127.0.0.1", "::1"] {
        timeout(Duration::from_secs(15), round(host, r7))
            .await
            .unwrap();
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux TCP_SBR7 probe requires Linux");
}
