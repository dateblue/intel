//! Exercise the production codecs in the Linux test profile only.
#![cfg(all(debug_assertions, target_os = "linux"))]

#[test]
fn hy2_fragmented_handshakes_preserve_payload_and_replace_stale_bytes() {
    clash_lib::check_tcp_frames().unwrap();
}

#[tokio::test]
async fn vision_writes_the_declared_padding_inside_the_frame() {
    clash_lib::sb_vision::check_frame_padding();
}

#[test]
fn hy2_datagram_limits_remaining_count_and_reassembly() {
    clash_lib::check_udp_frames();
}
