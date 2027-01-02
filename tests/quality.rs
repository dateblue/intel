// Exercise the actual admission policy, without a network or wall-clock delays.
#[path = "../vendor/clash-lib/src/proxy/vless/xmux/quality.rs"]
mod quality;
use quality::*;
use std::time::{Duration, Instant};

#[test]
fn expansion_uses_recent_transport_samples_only() {
    let mut q = Quality::default();
    let t = Instant::now();
    assert_eq!(q.recent_rtt(t), None);
    q.observe(44, t);
    q.ping((1, 188), t);
    q.ping((1, 188), t + Duration::from_millis(200));
    assert!(!q.impaired(t + Duration::from_millis(200)));
    q.ping((2, 188), t + Duration::from_millis(210));
    assert!(q.impaired(t + Duration::from_millis(211)));
    assert!(!q.impaired(t + Duration::from_secs(2)));
    q.observe(700, t + Duration::from_secs(3));
    assert!(q.impaired(t + Duration::from_secs(3)));
    q.observe(50, t + Duration::from_secs(3));
    assert!(!q.impaired(t + Duration::from_secs(3)));
    assert_eq!(q.recent_rtt(t + Duration::from_secs(60)), None);
    q.observe(300, t + Duration::from_secs(61));
    q.observe(350, t + Duration::from_secs(62));
    assert!(!q.impaired(t + Duration::from_secs(62)));
}

#[test]
fn concurrent_burst_spreads_before_bulk_and_then_reuses() {
    for health in [Health::Cold, Health::Opening, Health::Warm] {
        let mut pool = Vec::<Load>::new();
        for _ in 0..(TCP_WIDTH * FLOWS) {
            let best = pool
                .iter()
                .enumerate()
                .filter(|(_, g)| g.active < FLOWS)
                .min_by_key(|(_, g)| g.score())
                .map(|(i, _)| i);
            if let Some(i) = best.filter(|&i| !pool[i].grow(pool.len(), false)) {
                pool[i].active += 1;
            } else {
                pool.push(Load {
                    active: 1,
                    health,
                    bulk: 0,
                });
            }
            assert!(pool.len() <= TCP_WIDTH);
        }
        assert_eq!(
            pool.iter().map(|g| g.active).collect::<Vec<_>>(),
            [8, 8, 8, 8]
        );
    }
    assert!(MAX_GROUPS >= TCP_WIDTH);
}

#[test]
fn bulk_budget_is_not_a_reason_to_split_short_requests() {
    let spare = Load {
        active: 2,
        health: Health::Warm,
        bulk: 0,
    };
    let bulk = Load { bulk: 2, ..spare };
    assert!(!spare.grow_with_budget(TCP_WIDTH + 1, false, BUSY_WIDTH));
    assert!(bulk.grow_with_budget(TCP_WIDTH + 1, false, BUSY_WIDTH));
    assert!(!bulk.grow_with_budget(2, false, 2));
    assert!(bulk.grow_with_budget(BUSY_WIDTH, false, MAX_GROUPS));
    assert!(!bulk.grow_with_budget(UDP_WIDTH, true, MAX_GROUPS));
}

#[test]
fn avoid_only_the_busy_socket_and_keep_short_flows_together() {
    let good = Load {
        active: 1,
        health: Health::Warm,
        bulk: 0,
    };
    assert!(!good.grow(1, false));
    for bulk in 1..=3 {
        let hot = Load { bulk, ..good };
        assert!(hot.grow(1, false));
        assert!(hot.grow(TCP_WIDTH, false));
        assert!(!hot.grow(BUSY_WIDTH, false));
        assert!(hot.score() > good.score());
    }
    for health in [Health::Stalled, Health::Delayed] {
        assert!(Load { health, ..good }.score() > good.score());
    }
    assert!(Load { active: 2, ..good }.grow(3, true));
    assert_eq!(wait_budget(Some(5000), 1, true), Duration::from_millis(68));
    assert_eq!(wait_budget(None, 4, true), Duration::from_millis(8));
}

#[test]
fn pending_tcp_handshakes_spread_only_with_room_and_no_idle_slot() {
    for health in [Health::Cold, Health::Opening, Health::Warm, Health::Stalled] {
        let load = Load { active: 1, health, bulk: 0 };
        let pending = matches!(health, Health::Cold | Health::Opening);
        assert_eq!(load.spread_opening(1, TCP_WIDTH), pending);
        assert_eq!(load.spread_opening(3, TCP_WIDTH), pending);
        assert!(!load.spread_opening(2, 2));
        assert!(!load.spread_opening(TCP_WIDTH, BUSY_WIDTH));
        assert!(!Load { active: 0, ..load }.spread_opening(2, TCP_WIDTH));
    }
}

#[test]
fn idle_cdn_get_budget_is_bounded_and_forgets_stale_samples() {
    let t = Instant::now();
    let mut q = Quality::default();
    assert_eq!(q.idle_cdn_budget(t), Duration::from_secs(3));
    q.observe(1200, t);
    assert_eq!(q.idle_cdn_budget(t), Duration::from_secs(3));
    q.observe(400, t);
    assert_eq!(q.idle_cdn_budget(t), Duration::from_millis(1800));
    q.observe(20, t);
    assert_eq!(q.idle_cdn_budget(t), Duration::from_secs(1));
    assert_eq!(q.idle_cdn_budget(t + Duration::from_secs(61)), Duration::from_secs(3));
}

#[test]
fn idle_latency_sample_does_not_expand_a_sequential_pool() {
    let idle = Load { active: 0, health: Health::Delayed, bulk: 0 };
    assert!(!idle.avoid());
    assert!(!idle.grow_with_budget(1, false, BUSY_WIDTH));
    assert!(idle.score() > Load { health: Health::Warm, ..idle }.score());
    assert!(Load { active: 1, ..idle }.grow_with_budget(1, false, BUSY_WIDTH));
    assert!(Load { health: Health::Stalled, ..idle }.avoid());
}
