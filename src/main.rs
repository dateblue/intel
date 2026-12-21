use anyhow::{Result, ensure};
fn main() {
    if let Err(e) = cli() {
        eprintln!("sb-rust: {e:#}");
        std::process::exit(1)
    }
}
fn cli() -> Result<()> {
    let a = std::env::args().skip(1).collect::<Vec<_>>();
    if a == ["version"] || a == ["--version"] {
        println!(
            "SB-Rust {} ({}/{})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if a == ["generate", "enc-keypair"] {
        let (sk,pk)=sb_cdn::generate()?;
        println!("decryption: {sk}\nencryption: {pk}");
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if a == ["generate", "reality-keypair"] {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        let (k, p) = core_reality::generate_x25519_keypair()?;
        println!(
            "PrivateKey: {}\nPublicKey: {}",
            B64.encode(k),
            B64.encode(p)
        );
        return Ok(());
    }
    ensure!(
        a.len() == 3 && matches!(a[0].as_str(), "run" | "check") && a[1] == "-c",
        "usage: sb-rust version | check -c config.json | run -c config.json"
    );
    let path = std::path::Path::new(&a[2]).canonicalize()?;
    ensure!(
        path.metadata()?.len() <= 4 * 1024 * 1024,
        "configuration too large"
    );
    let dir = path.parent().unwrap();
    std::env::set_current_dir(dir)?;
    let check = a[0] == "check";
    sb_rust::launch(
        &std::fs::read(&path)?,
        dir,
        None,
        sb_rust::ipv6_available(),
        check,
        Default::default(),
    )?;
    if check {
        println!("SB-Rust {} configuration accepted", env!("CARGO_PKG_VERSION"))
    }
    Ok(())
}
