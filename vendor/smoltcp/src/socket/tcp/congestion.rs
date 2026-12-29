use crate::time::Instant;

use super::RttEstimator;

#[cfg(feature = "socket-tcp-bbr3")]
pub(super) mod bbr3;

pub(super) mod no_control;


#[cfg(feature = "socket-tcp-reno")]
pub(super) mod reno;

#[allow(unused_variables)]
pub(super) trait Controller {
    /// Returns the number of bytes that can be sent.
    fn window(&self) -> usize;

    /// SB-Rust: data only. ACK/FIN and recovery remain independent.
    fn pace_at(&self, now: Instant) -> Option<Instant> { None }
    fn on_data(&mut self, now: Instant, offset: usize, len: usize, mss: usize, more: bool) {}
    fn reset_flow(&mut self) {}

    /// Set the remote window size.
    fn set_remote_window(&mut self, remote_window: usize) {}

    fn on_ack(&mut self, now: Instant, len: usize, in_flight: usize, rtt: &RttEstimator) {}

    /// Fired on each duplicate ack received, after `on_loss` has been called.
    fn on_dup_ack(&mut self, now: Instant, len: usize, in_flight: usize) {}

    /// Fired on a retransmission timeout.
    fn on_rto(&mut self, now: Instant, in_flight: usize) {}

    /// Fired after an inferred loss via three duplicate acks.
    fn on_loss(&mut self, now: Instant, in_flight: usize) {}

    fn pre_transmit(&mut self, now: Instant) {}

    fn post_transmit(&mut self, now: Instant, len: usize) {}

    /// Set the maximum segment size.
    fn set_mss(&mut self, mss: usize) {}
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum AnyController {
    None(no_control::NoControl),
    #[cfg(feature = "socket-tcp-bbr3")]
    Bbr3(alloc::boxed::Box<bbr3::Bbr3>),

    #[cfg(feature = "socket-tcp-reno")]
    Reno(reno::Reno),

}

impl AnyController {
    /// The TUN build enables BBRv3. Initialize it once, before listen().
    #[allow(unreachable_code)]
    #[inline]
    pub fn new() -> Self {
        #[cfg(feature = "socket-tcp-bbr3")]
        {
            return AnyController::Bbr3(alloc::boxed::Box::new(bbr3::Bbr3::new()));
        }

        #[cfg(feature = "socket-tcp-reno")]
        {
            return AnyController::Reno(reno::Reno::new());
        }

        AnyController::None(no_control::NoControl)
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut dyn Controller {
        match self {
            AnyController::None(n) => n,
            #[cfg(feature = "socket-tcp-bbr3")]
            AnyController::Bbr3(b) => &mut **b,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

        }
    }

    #[inline]
    pub fn inner(&self) -> &dyn Controller {
        match self {
            AnyController::None(n) => n,
            #[cfg(feature = "socket-tcp-bbr3")]
            AnyController::Bbr3(b) => &**b,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

        }
    }
}
