//! Hysteria2 protocol support: outbound client and inbound server, plus the
//! shared QUIC framing/codec, congestion control, and UDP fragmentation used by
//! both sides.

mod codec;
mod congestion;
mod datagram;
mod gecko;
mod gecko_fragments;
mod salamander;
mod udp_hop;

pub mod inbound;
pub mod outbound;

// Re-export the outbound surface at the module root for existing call sites
// (e.g. `hysteria2::Handler`, `hysteria2::HystOption`).
pub use outbound::{Handler, HystOption, Obfs, SalamanderObfs};

#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub fn check_tcp_frames() -> std::io::Result<()> {
    use self::codec::{Hy2TcpCodec, Hy2TcpReqCodec, Hy2TcpResp, Hy2TcpRespEncoder};
    use crate::session::SocksAddr;
    use bytes::{Buf, BytesMut};
    use quinn_proto::{VarInt, coding::Codec};
    use tokio_util::codec::{Decoder, Encoder};

    let addr = SocksAddr::Domain("fragment.test".to_owned(), 443);
    for request in [true, false] {
        let mut buf = BytesMut::from(&[0xff; 4096][..]);
        buf.clear();
        if request {
            Hy2TcpCodec.encode(&addr, &mut buf)?;
        } else {
            let reply = Hy2TcpResp { status: 1, msg: "denied".into() };
            Hy2TcpRespEncoder.encode(reply, &mut buf)?;
        }
        let mut cursor = &buf[..];
        if request {
            assert_eq!(VarInt::decode(&mut cursor).unwrap().into_inner(), 0x401);
        } else {
            assert_eq!(cursor.get_u8(), 1);
        }
        let len = VarInt::decode(&mut cursor).unwrap().into_inner() as usize;
        cursor.advance(len);
        let pad = VarInt::decode(&mut cursor).unwrap().into_inner() as usize;
        assert!((64..=512).contains(&pad));
        assert_eq!(cursor.len(), pad);
        assert!(cursor.iter().all(u8::is_ascii_alphanumeric));

        for split in 0..buf.len() {
            let mut head = BytesMut::from(&buf[..split]);
            if request {
                assert!(Hy2TcpReqCodec.decode(&mut head)?.is_none());
            } else {
                assert!(Hy2TcpCodec.decode(&mut head)?.is_none());
            }
            assert_eq!(&head[..], &buf[..split]);
        }
        let body = [0x5a; 16384];
        buf.extend_from_slice(&body);
        if request {
            assert_eq!(Hy2TcpReqCodec.decode(&mut buf)?.unwrap().addr, addr);
        } else {
            let reply = Hy2TcpCodec.decode(&mut buf)?.unwrap();
            assert_eq!((reply.status, reply.msg.as_str()), (1, "denied"));
        }
        assert_eq!(&buf[..], &body[..]);
    }
    Ok(())
}
