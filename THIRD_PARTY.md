# Source, licenses and changes

SB-Rust R2 is a new Rust integration and a partial reimplementation of the user-supplied SB-XHTTP R5.2 direct and selected CDN profiles. Original SB-Rust glue and transport are provided under GPL-3.0-or-later. The separate components below retain their respective licenses. Keep source and notices with any distributed build. No user keys, node addresses or original client profiles are provided.

| Component | Upstream and revision | Local scope |
|---|---|---|
| WebSocket framing | [tokio-tungstenite 0.30.0](https://github.com/snapview/tokio-tungstenite), MIT | Existing locked dependency used by the optional CDN client and Linux origin. The binary stream adapter is local. |
| R5.2 reference | sb-R5.2-fixed.zip, SHA-256 bd2d3e1faf253f2aa7550fd82e2dc47b8ff2bd0417599ec14f35f17c06253f89 | Port of the direct transport behavior and selected JSON semantics. No Go binary or source used at runtime. |
| Rust networking libraries | [oxi-proxy/clash-rs v0.13.0](https://github.com/oxi-proxy/clash-rs/tree/v0.13.0), Apache-2.0, see vendor/LICENSE | Selected clash-lib, clash-dns and clash-netstack library sources. Standalone CLI, dashboard build, optional protocols and upstream test targets omitted or disabled. Modified VLESS, Reality ALPN, XHTTP path, HY2 Brutal, custom CA, UoT, SRS, ordered DNS policy, address family monitoring, DoQ detour, rule actions, HTTP/TLS sniffing, controller and TUN descriptor handling. The library still contains some general-purpose protocol modules outside the public R2 profile. |
| Server transport | [WutherCore core-reality](https://github.com/MiChongs/WutherCore/tree/cb8789df7d6610ee6c1f31caefc72b66af3b01a5/crates/core-reality), MIT | Server portion only. Client exports and dependencies removed. AWS-LC imports adjusted. Only clients offering h2 are accepted for SB-XHTTP. The server explicitly selects h2 via ALPN. Retains WutherCore and Shoes licensing, see vendor/core-reality/NOTICE.md and LICENSE-SHOES. |
| SRS | [WutherCore core-ruleset](https://github.com/MiChongs/WutherCore/tree/cb8789df7d6610ee6c1f31caefc72b66af3b01a5/crates/core-ruleset), MIT | Parser and matching IR only, new standalone manifest and error module. Data loading and refresh are provided by the separate networking library. |
| TUIC v5 | [Wind](https://github.com/rust-proxy/wind), wind-tuic 0.2.1, MPL-2.0 | Locked Cargo dependency. Quinn backend. The server assembly is adapted from the clash-rs Wind integration. The UoT v2 endpoint is local to this project. |
| Yacd | [haishanh/yacd v0.3.8](https://github.com/haishanh/yacd/releases/tag/v0.3.8), MIT | Public release static files. Original archive SHA-256 d5d7ecde91a708a79386116753e32a59f32c8cb8eec80ded56c3ab94e511ba50. License in yacd/LICENSE. R2.2 also embeds an allowlisted gzip copy of the dashboard and its license in the Rust binary. |

## R2.3 transport dependencies

The optional `vendor/sb-cdn` transport uses the RustCrypto [ML-KEM](https://docs.rs/ml-kem/0.3.2/ml_kem/) library, [x25519-dalek](https://docs.rs/x25519-dalek/2.0.1/x25519_dalek/), AWS-LC, RustCrypto AES and CTR, [BLAKE3](https://docs.rs/blake3/1.8.5/blake3/), rustls, h2, h3 and Quinn. Keep the upstream licenses and corresponding sources with redistributed builds. The R5.2 reference is used for the native one-round-trip profile and split HTTP framing. Public interoperability has not been asserted.

The resolve job creates the shared registry lock for this build. Preserve the lock artifact with the commit. The per-runner preparation script copies the Cargo-verified BLAKE3 1.8.5 source under target, adds a byte-slice entry to the context API for binary Go strings, and uses a temporary Cargo path override. The registry source remains unchanged. This interface adaptation is specific to SB-Rust. Its source is in `scripts/prepare_r23.py`.

## Pinned build dependencies

The external directory contains build sources for the original Git patches in clash-rs Cargo.lock, with development-only material and unused workspace members trimmed. Cargo uses local paths. It does not follow development branches. Registry sources and checksums are captured in the resolved Cargo.lock.

- [oxi-proxy/rustls](https://github.com/oxi-proxy/rustls/tree/194ced9447541db91eccf7d87eb50825f1648196)
- [oxi-proxy/tokio-rustls](https://github.com/oxi-proxy/tokio-rustls/tree/b26e3e2b7a0161d505fd12d6e545b16463f1a45f)
- [oxi-proxy/libyaml-rs](https://github.com/oxi-proxy/libyaml-rs/tree/957b6b9749b1d0c713663aa21d50ed9c19272740)
- [oxi-proxy/listeners](https://github.com/oxi-proxy/listeners/tree/30ff235494856724674a794d67d49c6303908f66)
- [bluecatengineering/dhcproto](https://github.com/bluecatengineering/dhcproto/tree/eece41c9a13b0e4912fb9a8f08401ab01b4123d4)

The Rust service uses native crypto and compression dependencies including AWS-LC and zstd. The Android host uses Java for Android APIs. This is not a claim that all transitive dependencies are implemented entirely in Rust.

## R2.4 transport references

The port range, hop timing and Gecko packet layout follow the supplied R5.2 sing-quic reference in third_party/sing-quic/hysteria2 and the published Hysteria 2 protocol. The Rust code uses the existing clash-lib packet socket, Salamander, Quinn and BLAKE2 dependencies. The Vision profile follows the supplied R5.2 transport/sbxhttp and VLESS framing conventions, with an explicit certificate-bound response. It uses clash-lib record readers, rcgen, rustls and tokio-rustls. There is no Go runtime and no added third-party binary. WutherCore was reviewed for scope, see docs/WutherCore.md.

## R2.7.4 user-space TCP congestion control

- [smoltcp 0.14.0](https://crates.io/crates/smoltcp/0.14.0), 0BSD. Vendored Rust library sources, build script and license in `vendor/smoltcp`. The manifest omits development targets. SB-Rust provides the default BBRv3 controller for TUN sockets, data emission and reset hooks, plus pacing in socket dispatch and polling. The vendored fork removes the CUBIC module and feature. Original notice follows.
- [bbr 0.2.1](https://docs.rs/crate/bbr/0.2.1), MIT OR Apache-2.0, locked Cargo dependency. The TUN adapter uses the Rust v3 implementation. The third-party reference C test oracle is excluded from the product. The MIT notice follows.

```text
Copyright (C) smoltcp contributors

Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

MIT License

Copyright (c) 2025-2026 Zk2u

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
