//! SB-Rust R2.7.9-fix1. The Android VpnService and the CLI use the same JSON loader.
#[cfg(any(target_os = "android", test))]
mod android;
pub mod config;
#[cfg(target_os = "linux")]
pub mod lan_dns;
#[cfg(target_os = "linux")]
mod hy2_redirect;
#[cfg(target_os = "linux")]
pub mod server;
use anyhow::{Context, Result, ensure};
use std::path::Path;
use tokio_util::sync::CancellationToken;
// clash-lib installs its log collector once per process. An Android VPN can
// restart many times inside that process. Each controller must subscribe to
// the same sender. New receivers start at the tail and never replay old logs.
static LOG_EVENTS: std::sync::LazyLock<tokio::sync::broadcast::Sender<clash_lib::LogEvent>> =
    std::sync::LazyLock::new(|| tokio::sync::broadcast::channel(256).0);

#[cfg(all(test, target_os = "linux"))]
mod restart_test;

pub fn ipv6_available() -> bool {
    // Route lookup only. No probe datagram leaves this machine.
    let Ok(s) = std::net::UdpSocket::bind("[::]:0") else {
        return false;
    };
    if s.connect("[2606:4700:4700::1111]:443").is_err() {
        return false;
    }
    matches!(s.local_addr(),Ok(std::net::SocketAddr::V6(a)) if a.ip().segments()[0]&0xe000==0x2000 && !(a.ip().segments()[0]==0x2001&&a.ip().segments()[1]==0xdb8))
}
pub fn launch(
    bytes: &[u8],
    dir: &Path,
    fd: Option<i32>,
    v6: bool,
    check: bool,
    stop: CancellationToken,
) -> Result<()> {
    ensure!(bytes.len() <= 4 * 1024 * 1024, "configuration too large");
    let root: serde_json::Value = serde_json::from_slice(bytes)?;
    if !check {
        ensure!(
            !root.to_string().contains("REPLACE_"),
            "replace sample credentials before starting"
        );
    }
    let plan = config::translate(&root, fd, v6)?;
    let cwd = dir.canonicalize()?.to_string_lossy().into_owned();
    clash_lib::setup_default_crypto_provider();
    let mut conf = clash_lib::Config::Str(serde_yaml::to_string(&plan.runtime)?)
        .try_parse()
        .map_err(|e| {
            let mut msg = e.to_string();
            fn scrub(x: &serde_json::Value, s: &mut String) {
                match x {
                    serde_json::Value::Object(m) => {
                        for (k, v) in m {
                            if matches!(
                                k.as_str(),
                                "password"
                                    | "uuid"
                                    | "private_key"
                                    | "encryption"
                                    | "decryption"
                                    | "secret"
                                    | "short_id"
                                    | "public_key"
                                    | "url"
                            ) {
                                if let Some(val) = v.as_str().filter(|s| !s.is_empty()) {
                                    *s = s.replace(val, "[redacted]");
                                }
                            }
                            scrub(v, s);
                        }
                    }
                    serde_json::Value::Array(a) => {
                        for v in a {
                            scrub(v, s)
                        }
                    }
                    _ => (),
                }
            }
            scrub(&root, &mut msg);
            anyhow::anyhow!(
                "invalid runtime profile: {}",
                msg.chars().take(280).collect::<String>()
            )
        })?;
    conf.tun.sb_dns_addresses = plan.tun_dns;
    #[cfg(target_os = "linux")]
    if let Some(redirect) = plan.lan_dns {
        // Only full policy routing has a dedicated bypass mark. Take it from
        // the converted TUN config, exactly as routes/linux.rs does.
        let mark = conf.tun.so_mark.map(u32::from)
            .filter(|m| *m != 0 && conf.tun.auto_route && conf.tun.route_all);
        conf.tun.sb_lan_dns = Some(std::sync::Arc::new(move || redirect.install(mark)));
    }
    if let Some(mut spec) = plan.dns {
        #[cfg(not(target_os = "android"))]
        {
            let detected = clash_lib::sb_dns::current_family(&spec.tun_name);
            if detected != 0 {
                spec.family = detected
            }
        }
        #[cfg(target_os = "android")]
        {
            spec.events = Some(android::network_events());
        }
        conf.dns.sb = Some(spec);
    }
    #[cfg(target_os = "linux")]
    let servers = plan
        .servers
        .iter()
        .map(server::Server::parse)
        .collect::<Result<Vec<_>>>()?;
    if check {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let hy2_redirects = plan.hy2_redirects;
    #[cfg(target_os = "android")]
    clash_lib::sb_dns::configure_panel(&plan.runtime);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("sb-rust")
        .build()?;
    let result = rt.block_on(async move {
        let logs = LOG_EVENTS.clone();
        clash_lib::setup_logging(
            conf.general.log_level,
            clash_lib::EventCollector::new(vec![logs.clone()]),
            &cwd,
            None,
        );
        // Lifetime covers every active listener. check mode never invokes nft.
        #[cfg(target_os = "linux")]
        let _redirects = hy2_redirects.into_iter()
            .map(hy2_redirect::Redirect::install)
            .collect::<Result<Vec<_>>>()?;
        // Register SIGTERM synchronously before any listener or SRS worker
        // becomes visible to procd. A spawned registration can lose a restart.
        #[cfg(not(target_os = "android"))]
        {
            #[cfg(unix)]
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let quit = stop.clone();
            tokio::spawn(async move {
                #[cfg(unix)]
                tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
                #[cfg(not(unix))]
                let _ = tokio::signal::ctrl_c().await;
                quit.cancel();
            });
        }
        let mut tasks = tokio::task::JoinSet::<Result<()>>::new();
        #[cfg(target_os = "linux")]
        for srv in servers {
            tasks.spawn(srv.run(stop.child_token()));
        }
        let active = plan.tun
            || !conf.listeners.is_empty()
            || plan.runtime.get("external-controller").is_some();
        if active {
            let end = stop.child_token();
            tasks.spawn(async move {
                clash_lib::start(conf, cwd, None, logs, end, Default::default()).await?;
                Ok(())
            });
        }
        ensure!(!tasks.is_empty(), "no enabled runtime");
        let result = tokio::select! {
            _=stop.cancelled()=>Ok(()),
            r=tasks.join_next()=>r.context("missing runner")?.context("runner failed")?,
        };
        stop.cancel();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(8), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        result
    });
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
    result
}
