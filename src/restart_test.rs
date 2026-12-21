//! Recreate the runtime as the Android host does, without a real VPN or network.
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

#[test]
fn restart_rebinds_controller_and_delivers_fresh_logs() {
    // An inherited RUST_LOG can hide even startup INFO. Isolate this
    // test instead of mutating the environment of concurrent tests.
    if std::env::var_os("RUST_LOG").is_some() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "restart_test::restart_rebinds_controller_and_delivers_fresh_logs",
            ])
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let api = listener.local_addr().unwrap();
    let dir = std::env::temp_dir().join(format!("sb-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let config = serde_json::to_vec(&serde_json::json!({
        "log":{"level":"info"},
        "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":socks.local_addr().unwrap().port()}],
        "outbounds":[{"type":"direct","tag":"local"}],
        "route":{"final":"local"},
        "experimental":{"clash_api":{"external_controller":api.to_string(),"external_ui":"yacd",
            "secret":uuid::Uuid::new_v4().to_string()}}
    })).unwrap();
    drop((listener, socks));
    for round in 1..=2 {
        let mut events = LOG_EVENTS.subscribe();
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        let token = CancellationToken::new();
        let worker = {
            let (dir, data, stop) = (dir.clone(), config.clone(), token.clone());
            std::thread::spawn(move || launch(&data, &dir, None, false, false, stop))
        };
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut page = String::new();
        while !worker.is_finished() && Instant::now() < deadline {
            if let Ok(mut stream) = TcpStream::connect_timeout(&api, Duration::from_millis(250)) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                write!(
                    stream,
                    "GET /ui/ HTTP/1.1\r\nHost: {api}\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                stream.read_to_string(&mut page).unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        token.cancel();
        worker.join().unwrap().unwrap();
        assert!(
            page.starts_with("HTTP/1.1 200"),
            "missing page on run {round}"
        );
        let mut listening = false;
        while let Ok(event) = events.try_recv() {
            listening |= event.msg.contains("API server is listening");
        }
        assert!(listening, "no fresh API log on run {round}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
