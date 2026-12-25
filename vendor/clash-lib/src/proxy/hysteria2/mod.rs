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

#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub fn check_udp_frames() {
    use self::codec::{Defragger, Fragments, HysUdpPacket};
    use crate::session::SocksAddr;
    use bytes::BytesMut;

    let addr = SocksAddr::Ip(([192, 0, 2, 10], 443).into());
    let mtu = addr.to_string().len() + 10;
    let make = |n: usize, size: usize| Fragments::new(1, 7, addr.clone(), size, vec![0xabu8; n]);
    assert_eq!(make(1, mtu - 1).count(), 0);
    assert_eq!(make(256, mtu).count(), 0);
    let mut parts = make(255, mtu);
    assert_eq!(parts.len(), 255);
    assert!(parts.next().is_some());
    assert_eq!(parts.size_hint(), (254, Some(254)));
    assert!(parts.all(|b| b.len() <= mtu));
    let mut q = Defragger::default();
    let mut small: Vec<_> = make(3, mtu).map(|wire| {
        HysUdpPacket::decode(&mut BytesMut::from(&wire[..])).unwrap()
    }).collect();
    for (i, item) in small.iter_mut().enumerate() {
        item.data[0] = i as u8;
    }
    assert!(q.feed(small[2].clone()).is_none());
    let mut other = small[0].clone();
    other.addr = SocksAddr::Domain("other.test".into(), 80);
    assert!(q.feed(other).is_none());
    let mut inconsistent = small[0].clone();
    inconsistent.frag_count = 2;
    assert!(q.feed(inconsistent).is_none());
    assert!(q.feed(small[0].clone()).is_none());
    assert!(q.feed(small[0].clone()).is_none());
    assert_eq!(q.feed(small[1].clone()).unwrap().data, vec![0, 1, 2]);
    let mut oversized = small[1].clone();
    oversized.data.resize(65535, 1);
    assert!(q.feed(oversized).is_none());
    assert!(q.feed(small[0].clone()).is_none());
    // The over-limit group was discarded. Subsequent fragments of the
    // same id cannot complete without a fresh first fragment.
    assert!(q.feed(small[2].clone()).is_none());
    assert!(q.feed(small[1].clone()).is_none());
    assert_eq!(q.feed(small[0].clone()).unwrap().data, vec![0, 1, 2]);
    for (i, n) in [(0, 0), (1, 1), (2, 2)] {
        let mut wire = BytesMut::from(&make(1, mtu).next().unwrap()[..]);
        wire[6] = i;
        wire[7] = n;
        assert!(HysUdpPacket::decode(&mut wire).is_err());
    }
}
