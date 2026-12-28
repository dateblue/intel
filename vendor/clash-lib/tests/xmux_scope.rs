//! Exercise the production pool key and mark on each desktop CI target.
#[path = "../src/common/socket_mark.rs"]
mod socket_mark;
use socket_mark::SocketMark;
#[path = "../src/proxy/vless/xmux/scope.rs"]
mod scope;
use scope::Scope;

fn key(mark: Option<SocketMark>) -> Scope {
    Scope {
        peer: "[::1]:443".parse().unwrap(),
        epoch: 7,
        interface: None,
        mark,
    }
}

#[test]
fn marks_preserve_identity_including_explicit_zero() {
    let marks = [
        None,
        Some(SocketMark::from(0)),
        Some(SocketMark::from(0x2000_0000)),
        Some(SocketMark::from(0x4000_0000)),
    ];
    for a in marks {
        for b in marks {
            assert_eq!(key(a) == key(b), a == b);
        }
    }
}

#[test]
fn peer_generation_and_binding_are_part_of_the_key() {
    let original = key(None);
    let mut other = key(None);
    other.peer.set_port(8443);
    assert!(original != other);
    other = key(None);
    other.epoch += 1;
    assert!(original != other);
    other = key(None);
    other.interface = Some((false, "uplink".to_owned(), 1, None, None));
    assert!(original != other);
    let mut bound = key(None);
    bound.interface = Some((true, "uplink".to_owned(), 1, None, None));
    assert!(bound != other);
}
