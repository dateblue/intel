fn main() {
    // Build scripts run on the host, but the native shim belongs to the target.
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if !matches!(os.as_str(), "freebsd" | "openbsd" | "netbsd") {
        return;
    }

    let dir = std::path::Path::new("src/platform/bsd/native");
    println!("cargo:rerun-if-changed={}", dir.display());
    cc::Build::new()
        .include(dir)
        .file(dir.join("common.c"))
        .file(dir.join(format!("{os}.c")))
        .compile("bsd_native_lib");
}
