//! Run the vendored rtnetlink codec's own tests in the SB-Rust CI suite.
//! No netlink socket, host route changes or elevated privileges required.
#![cfg(target_os = "linux")]

#[path = "../vendor/clash-lib/src/app/net/sys/link_event.rs"]
pub(crate) mod link_event;

mod app {
    pub mod net {
        pub(crate) use crate::link_event as sys;
    }
}

#[allow(dead_code)]
#[path = "../vendor/clash-lib/src/app/net/sys/linux/netlink_msg.rs"]
mod netlink_msg;
