//! Reuse only within the same peer, network generation and routing policy.
use super::SocketMark;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Scope {
    pub(super) peer: SocketAddr,
    pub(super) epoch: u64,
    pub(super) interface: Option<(bool, String, u32, Option<Ipv4Addr>, Option<Ipv6Addr>)>,
    // Equality is portable. Converting a mark back to u32 is Linux-only,
    // and an absent mark must remain distinct from an explicit zero.
    pub(super) mark: Option<SocketMark>,
}
