# BBRv3 for SagerNet QUIC

Modified for SB-XHTTP R5.2 on 2026-12-19. Based on the [Kaguya Go BBRv3 implementation](https://github.com/LostAttractor/kaguya/tree/3b56eada416fccfc03aedb56668892936aeb4b9f/pkg/outbound/protocol/tuic/congestion/bbr) at commit 3b56eada416fccfc03aedb56668892936aeb4b9f. Original design notes are in UPSTREAM.md. This directory includes the original AGPL-3.0 license in LICENSE and the IETF Trust notice in LICENSE.bbr3. Keep these notices with redistributions. In the R5.2 CLI packages these files are named AGPL-3.0.txt and IETF-BBR3.txt.

The adapter in sagernet.go uses SagerNet/quic-go 65dfae751cb1. It converts monotonic timestamps, handles ACK/loss batches once, retires invalidated or obsolete samples and maps application-limited notifications. This transport filters lost MTU probes out of congestion-loss batches. The corresponding loss test uses a sample retirement event. The original transport-specific compile-time interface checks were replaced by an assertion against SagerNet CongestionControlEx.

Select bbr3 or bbrv3 in the TUIC congestion_control field or the HY2 bbr_profile field. The latter affects the BBR path only. The existing bbr option retains its original controller. This is an independent Go implementation of the experimental BBRv3 design, separate from Wind Bbr3Lfn. No Rust library is required.

R5.2 source is distributed with this notice. For a binary built from the project workflow, the corresponding source can be located by the recorded commit at https://github.com/dateblue/intel . If you redistribute a modified build, provide the corresponding source for that build and retain the notices.
