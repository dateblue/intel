// Exercise the actual production policy without requiring unused clash features.
#[path = "../vendor/clash-lib/src/proxy/vless/xmux/quality.rs"]
mod quality;

#[test]
fn expansion_uses_recent_transport_samples_only() {
    use std::time::{Duration, Instant};
    let mut observed = quality::Quality::default();
    let start = Instant::now();
    assert_eq!(observed.recent_rtt(start), None);
    observed.observe(0, 44, start);
    observed.observe(1, 700, start + Duration::from_secs(1));
    assert_eq!(observed.recent_rtt(start + Duration::from_secs(2)), Some(44));
    assert_eq!(observed.recent_rtt(start + Duration::from_secs(60)), None);
    observed.observe(0, 145, start + Duration::from_secs(61));
    assert_eq!(observed.recent_rtt(start + Duration::from_secs(61)), Some(145));
}
