#!/usr/bin/env python3
"""Static source/profile guard usable without a Go compiler (Go 1.27 on user host)."""
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parent.parent
errors = []

def check(cond, message):
    if not cond:
        errors.append(message)

def source(path):
    return (root / path).read_text(encoding="utf-8")

registry = source("include/registry.go")
quic = source("include/quic.go")
libbox = source("cmd/internal/build_libbox/main.go")
workflow = source(".github/workflows/build-slim.yml")

for marker in [
    "tun.RegisterInbound(registry)",
    "redirect.RegisterRedirect(registry)",
    "redirect.RegisterTProxy(registry)",
    "socks.RegisterInbound(registry)",
    "socks.RegisterOutbound(registry)",
    "vless.RegisterInbound(registry)",
    "vless.RegisterOutbound(registry)",
    "naive.RegisterInbound(registry)",
    "registerNaiveOutbound(registry)",
    "registerQUICInbounds(registry)",
    "registerQUICOutbounds(registry)",
    "fakeip.RegisterTransport(registry)",
    "group.RegisterSelector(registry)",
    "group.RegisterURLTest(registry)",
]:
    check(registry.count(marker) == 1, f"inbound/outbound or infrastructure registration: {marker}")

for marker in [
    "hysteria2.RegisterInbound(registry)",
    "hysteria2.RegisterOutbound(registry)",
    "tuic.RegisterInbound(registry)",
    "tuic.RegisterOutbound(registry)",
]:
    check(quic.count(marker) == 1, f"QUIC registration missing: {marker}")

for line in (registry + "\n" + quic).splitlines():
    if re.search(r"\b(?:hysteria|shadowsocks|snell|vmess|trojan|tor|ssh|shadowtls|anytls|mixed|http|masque)\.Register(?:In|Out)bound\(", line):
        errors.append("unexpected protocol registration: " + line.strip())
check("hysteria.RegisterInbound" not in quic and "hysteria.RegisterOutbound" not in quic,
      "Hysteria v1 should not be registered")

for path in [
    "option/v2ray_xhttp.go", "option/v2ray_xhttp_xmux_range.go",
    "transport/v2ray/client_xhttp_enabled.go", "transport/v2ray/client_xhttp_disabled.go",
    "transport/v2rayxhttp", "common/badh2/stream_error.go",
]:
    check(not (root / path).exists(), f"XHTTP file remains: {path}")
# Distinguish removed legacy Xray XHTTP from the new, independent SB-XHTTP.
# A plain substring search for "xhttp" would incorrectly reject "sbxhttp".
legacy_xhttp = re.compile(
    r"(?i)(?<![A-Za-z0-9_])xhttp(?![A-Za-z0-9_])|"
    r"v2rayxhttp|"
    r"(?<![A-Za-z0-9_])V2RayTransportTypeXHTTP(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])XHTTPOptions(?![A-Za-z0-9_])"
)
for path in ["constant/v2ray.go", "option/v2ray_transport.go", "transport/v2ray/transport.go"]:
    check(not legacy_xhttp.search(source(path)), f"Legacy XHTTP reference remains: {path}")

# Ensure BOTH ends of the private SB-XHTTP transport remain in this profile.
for path in [
    "transport/sbxhttp/client.go", "transport/sbxhttp/server.go",
    "transport/sbxhttp/conn.go", "transport/sbxhttp/conn_test.go",
]:
    check((root / path).is_file(), f"SB-XHTTP source missing: {path}")
for path, marker in [
    ("constant/v2ray.go", "V2RayTransportTypeSBXHTTP"),
    ("option/v2ray_transport.go", "V2RaySBXHTTPOptions"),
    ("transport/v2ray/transport.go", "sbxhttp.NewClient"),
    ("transport/v2ray/transport.go", "sbxhttp.NewServer"),
    ("protocol/vless/inbound.go", "V2RayTransportTypeSBXHTTP"),
    ("protocol/vless/outbound.go", "V2RayTransportTypeSBXHTTP"),
]:
    check(marker in source(path), f"SB-XHTTP registration missing: {path}: {marker}")
check("with_xhttp" not in workflow.split("BASE_TAGS:",1)[-1].split("\n",1)[0], "XHTTP build tag remains")
check("with_xhttp" not in libbox, "XHTTP libbox build tag remains")

# alpha14 already implements the standard ML-KEM hybrid TLS curve and uTLS.
# Reject accidental reintroduction of our redundant, fork-specific overrides.
check("X25519MLKEM768" in source("option/tls.go"), "official hybrid TLS curve missing")
check("MlkemEcdhe" in source("common/tls/reality_client.go"), "Reality hybrid-only auth key fallback missing")
check("KeyShare string" not in source("option/tls.go"), "duplicate Reality key_share option reintroduced")
check(not (root / "common/tls/utls_randomized_lx.go").exists(), "duplicate randomized uTLS override reintroduced")
check("lxRandomFingerprints" not in source("common/tls/utls_client.go"), "duplicate random-fingerprint patch reintroduced")

for tag in ["with_quic", "with_utls", "with_naive_outbound", "with_clash_api"]:
    check(tag in workflow, f"CLI tag missing: {tag}")
    check(tag in libbox, f"libbox tag missing: {tag}")
shared_line = next((line for line in libbox.splitlines() if line.strip().startswith('sharedTags = append(sharedTags, "with_quic"')), "")
for tag in ["with_wireguard", "with_openvpn", "with_openconnect", "with_usbip", "with_tailscale", "with_xhttp"]:
    check(tag not in shared_line, f"unwanted libbox shared tag: {tag}")
check(workflow.count("go-version: '1.27.5'") == 2, "R5.2 requires Go 1.27.5 for both build jobs")
check(workflow.count("1.15.0-alpha18-sbxhttp-recovery-r5.2") == 2, "wrong R5.2 version")
for flags_file in ["release/LDFLAGS", "cmd/internal/build_shared/flags.go", ".github/workflows/build-slim.yml"]:
    check("tlssha1=1" not in source(flags_file), "legacy TLS SHA-1 enabled in " + flags_file)

for path, marker in [
    ("option/tun.go", 'SniffOverrideDestination bool `json:"sniff_override_destination'),
    ("route/route.go", "metadata.SniffOverrideDestination"),
    ("protocol/tun/inbound.go", "sniffOverrideDestination"),
]:
    check(marker not in source(path), f"deprecated custom sniff shim remains: {path}")
# Guard the R5.2 core, including the registry ABI used by private Vision.
mod = source("go.mod")
for marker in ["sing-vmess v0.2.9-0.20261215040148-b26a184b5b73",
               "sing-tun v0.9.7-0.20261217114808-61fe5bd47106",
               "github.com/sagernet/sing v0.9.7-0.20261219001901-c2d2d0790875",
               "sing-quic v0.7.2-0.20261207120018-5d931954bd65",
               "golang.org/x/net v0.65.0", "github.com/andybalholm/brotli v1.3.0"]:
    check(marker in mod and marker in source("test/go.mod"), "incorrect R5.2 dependency: " + marker)
check('directMaxFrame = 64 << 10' in source('transport/sbxhttp/direct_window.go'), "direct frame policy changed")
check('h2.MaxReadFrameSize = directMaxFrame' in source('transport/sbxhttp/server.go'), "missing direct server frame limit")
check('tr.NewClientConn(raw)' in source('transport/sbxhttp/client.go'), "missing direct session ownership")
check('--client "$bin" --server "$bin"' in workflow and 'direct-fast direct-enc' in workflow, "missing same-version CLI loopback test")
check('stage_cronet_windows.py' in workflow and 'cronet-go/lib/windows_amd64' in mod, "Windows Cronet payload missing")
check(source(".github/CRONET_GO_VERSION").strip()[:12] in mod, "Cronet version mismatch")
check(source("dns/r4_direct_ipv6_adaptive.go").count("func (r *Router) r4AdaptDirectAAAA") == 1 and
      source("dns/router.go").count("r.r4AdaptDirectAAAA(") == 2, "Windows adaptive DNS missing")
check("go 1.26.11" in mod and "github.com/sagernet/quic-go v0.66.0-sing-box-mod.1" in mod,
      "official alpha14 Go/QUIC dependencies missing")
check("func (h *Inbound) References() ([]string, []string)" in source("protocol/vless/inbound.go"),
      "alpha14 inbound reference API regressed")
check('"__VLESS_UUID__"' in source("cdn-deployment/config/kr-server-inbound.template.json"),
      "CDN server template contains an unsanitized UUID")
check('"__VLESS_UUID__"' in source("cdn-deployment/config/wrt-client-outbound.template.json"),
      "CDN client template contains an unsanitized UUID")
check("replace github.com/sagernet/sing-quic => ./third_party/sing-quic" in mod and
      "replace github.com/sagernet/sing-quic => ../third_party/sing-quic" in source("test/go.mod"), "R5.2 QUIC module not selected")
for name in ["go.mod", "LICENSE", "bbr3/LICENSE", "bbr3/LICENSE.bbr3", "bbr3/sagernet.go",
             "bbr3/bbr_sender.go", "tuic/congestion.go", "hysteria2/packet.go", "internal/datagram/budget.go"]:
    check((root / "third_party/sing-quic" / name).is_file(), "missing R5.2 source or license: " + name)
check("hy2-bbr3 tuic-bbr3" in workflow and "github.com/sagernet/sing-quic/bbr3" in workflow, "missing BBRv3 test matrix")
check("bbr3.New(initialPacketSize)" in source("third_party/sing-quic/tuic/congestion.go"), "missing TUIC BBRv3 implementation")
check("bbr3.New(initialMaxDatagramSize)" in source("third_party/sing-quic/congestion_meta2/bbr_sender.go"), "missing HY2 BBRv3 implementation")
if errors:
    print("FAIL: PQC slim source/profile consistency")
    for error in errors:
        print("  -", error)
    sys.exit(1)
print("PASS: PQC Slim + private SB-XHTTP in/out; official sniff route actions restored")
