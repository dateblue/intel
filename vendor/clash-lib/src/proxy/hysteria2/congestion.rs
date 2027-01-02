use std::{
    sync::{Arc, RwLock},
    time::Instant,
};

use quinn_proto::congestion::{Bbr, BbrConfig, Controller, ControllerFactory};

#[allow(dead_code)]
pub struct DynCongestion;

impl ControllerFactory for DynCongestion {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bbr = Bbr::new(Arc::new(BbrConfig::default()), current_mtu);
        Box::new(DynController(Arc::new(RwLock::new(State {
            cc: Box::new(bbr),
            startup: Some(Default::default()),
        }))))
    }
}

const SLOT_COUNT: u64 = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
// 1.25 (not apernet's 2.0): quinn's built-in pacer derives its refill rate
// from the window (1.25 * window / RTT), so a 2x window would let the sender
// sustain well above the declared rate. 1.25 just compensates the ACK-delay
// stretch (smoothed RTT excludes the peer's max_ack_delay), which otherwise
// caps a BDP-exact window at ~80% of the declared rate (measured on-device).
const CONGESTION_WINDOW_MULTIPLIER: f64 = 1.25;
const INITIAL_PACKET_SIZE_IPV4: u64 = 1252;

#[derive(Copy, Clone)]
struct SlotInfo {
    time: u64,
    lost: u64,
    ack: u64,
}

// Faithful port of hysteria's Brutal congestion control
// (apernet/hysteria core/internal/congestion/brutal), adapted to quinn.
// quinn has no separate pacer hook, but its built-in pacer refills at
// 1.25 * window / RTT and the in-flight gate is the window itself, so a
// window of bps * RTT / ackRate yields an average send rate of
// ~bps / ackRate. The previous port truncated RTT and elapsed time to
// whole seconds (as_secs()), pinning the window at the 10240-byte
// initial value; it was also never installed (see outbound/mod.rs).
pub struct Brutal {
    bps: u64,
    ack_rate: f64,
    /// smoothed RTT in fractional seconds
    rtt: f64,
    max_datagram_size: u64,
    slots: [SlotInfo; SLOT_COUNT as usize],
    start: Instant,
}

impl Brutal {
    pub fn new(bps: u64) -> Self {
        Self {
            bps,
            ack_rate: 1.0,
            rtt: 0.0,
            max_datagram_size: INITIAL_PACKET_SIZE_IPV4,
            slots: [SlotInfo {
                time: 0,
                lost: 0,
                ack: 0,
            }; SLOT_COUNT as usize],
            start: Instant::now(),
        }
    }

    fn get_bandwidth(&self) -> f64 {
        self.bps as f64 / self.ack_rate
    }

    fn current_slot(&mut self, now: Instant) -> &mut SlotInfo {
        let t = now.duration_since(self.start).as_secs();
        let idx = (t % SLOT_COUNT) as usize;
        let slot = &mut self.slots[idx];
        if slot.time != t {
            slot.time = t;
            slot.ack = 0;
            slot.lost = 0;
        }
        slot
    }

    fn update_ack_rate(&mut self, now: Instant) {
        let t = now.duration_since(self.start).as_secs();
        let (mut ack, mut lost) = (0u64, 0u64);
        for s in self.slots.iter() {
            if t >= s.time && t - s.time < SLOT_COUNT {
                ack += s.ack;
                lost += s.lost;
            }
        }
        self.ack_rate = if ack + lost < MIN_SAMPLE_COUNT {
            1.0
        } else {
            (ack as f64 / (ack + lost) as f64).max(MIN_ACK_RATE)
        };
    }
}

impl Controller for Brutal {
    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn window(&self) -> u64 {
        if self.rtt <= 0.0 {
            return 10240;
        }
        let w = self.get_bandwidth() * self.rtt * CONGESTION_WINDOW_MULTIPLIER;
        // Keep the floor above one datagram plus quinn's untracked
        // bytes so a tiny negotiated rate cannot stall the sender.
        (w as u64).max(self.max_datagram_size * 2 + 1)
    }

    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {}

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.max_datagram_size = new_mtu as u64;
    }

    fn on_end_acks(
        &mut self,
        _now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 {
            return;
        }
        let n = (lost_bytes / self.max_datagram_size.max(1)).max(1);
        self.current_slot(now).lost += n;
        self.update_ack_rate(now);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get().as_secs_f64();
        let n = (bytes / self.max_datagram_size.max(1)).max(1);
        self.current_slot(now).ack += n;
        self.update_ack_rate(now);
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Brutal {
            bps: self.bps,
            ack_rate: self.ack_rate,
            rtt: self.rtt,
            max_datagram_size: self.max_datagram_size,
            slots: self.slots,
            start: self.start,
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

// A receiver can emit thousands of small ACK/control packets before its
// first upload. Do not count those ACK rounds towards a full-bandwidth
// plateau. Preserve Quinn's RTT and bandwidth samples and its loss response.
#[derive(Default)]
struct Startup {
    last_data: Option<Instant>,
    burst: u64,
}

impl Startup {
    fn sending_data(&mut self, now: Instant, bytes: u64) -> bool {
        if bytes < 512 {
            return false;
        }
        if self
            .last_data
            .is_none_or(|t| now.saturating_duration_since(t).as_millis() > 250)
        {
            self.burst = 0;
        }
        self.last_data = Some(now);
        self.burst = self.burst.saturating_add(bytes);
        self.burst >= 8 * 1024
    }
}

struct State {
    cc: Box<dyn Controller>,
    startup: Option<Startup>,
}

pub struct DynController(Arc<RwLock<State>>);
impl DynController {
    pub fn set_controller(&self, controller: Box<dyn Controller>) {
        *self.0.write().unwrap() = State {
            cc: controller,
            startup: None,
        };
    }
}

impl Controller for DynController {
    fn initial_window(&self) -> u64 {
        self.0.read().unwrap().cc.initial_window()
    }

    fn window(&self) -> u64 {
        self.0.read().unwrap().cc.window()
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let mut state = self.0.write().unwrap();
        if state
            .startup
            .as_mut()
            .is_some_and(|s| s.sending_data(now, bytes))
        {
            state.startup = None;
        }
        state.cc.on_sent(now, bytes, last_packet_number)
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.0.write().unwrap().cc.on_mtu_update(new_mtu)
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let mut state = self.0.write().unwrap();
        if state.startup.is_some() && in_flight >= state.cc.window() / 2 {
            state.startup = None;
        }
        let limited = app_limited || state.startup.is_some();
        state
            .cc
            .on_end_acks(now, in_flight, limited, largest_packet_num_acked)
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let mut state = self.0.write().unwrap();
        state.startup = None;
        state
            .cc
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes)
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.0
            .write()
            .unwrap()
            .cc
            .on_ack(now, sent, bytes, app_limited, rtt)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(DynController(self.0.clone()))
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_reverse_traffic_is_not_an_upload_plateau() {
        let mut startup = Startup::default();
        let now = Instant::now();
        for _ in 0..4000 {
            assert!(!startup.sending_data(now, 79));
        }
        assert!(!startup.sending_data(now, 6000));
        let later = now + std::time::Duration::from_secs(1);
        assert!(!startup.sending_data(later, 4000));
        assert!(startup.sending_data(later, 4800));
    }

    #[test]
    fn switching_to_brutal_disables_startup_guard() {
        let cc = Arc::new(DynCongestion).build(Instant::now(), 1200);
        let dyn_cc = cc.into_any().downcast::<DynController>().ok().unwrap();
        assert!(dyn_cc.0.read().unwrap().startup.is_some());
        dyn_cc.set_controller(Box::new(Brutal::new(100_000)));
        assert!(dyn_cc.0.read().unwrap().startup.is_none());
        assert_eq!(dyn_cc.window(), 10240);
    }
}
