//! Per-profile DNS path shared by TUN hijack and the local DNS listeners.
use super::*;
use crate::app::dns::sb::{self, Action, Plan, Target};
use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, RecordType},
};
use lru_time_cache::LruCache;
use std::{collections::HashMap, net::IpAddr, sync::Mutex};
type Key = (usize, String, u16);
type SharedAnswer = std::result::Result<Message, Arc<str>>;
struct Entry {
    message: Message,
    at: Instant,
    ttl: u32,
    refresh: bool,
}
struct Cache {
    items: LruCache<Key, Entry>,
    epoch: u64,
}
pub(super) struct Ordered {
    reverse_map: Mutex<LruCache<IpAddr, (String, Instant)>>,
    pub plan: Plan,
    pub upstreams: Vec<Vec<ThreadSafeDNSClient>>,
    cache: Mutex<Cache>,
    // Only plain, cacheable A/AAAA misses. The cache epoch separates
    // lookups created on opposite sides of a link change.
    pending: SingleFlight<(u64, Key), SharedAnswer>,
    refresh: Arc<tokio::sync::Semaphore>,
}
fn secure(q: &Message) -> bool {
    q.edns.as_ref().is_some_and(|edns| edns.flags().dnssec_ok)
}
fn eligible(q: &Message) -> bool {
    q.queries.len() == 1
        && q.queries[0].query_class() == rr::DNSClass::IN
        && matches!(q.queries[0].query_type(), RecordType::A | RecordType::AAAA)
        && q.metadata.recursion_desired
        && !q.metadata.checking_disabled
        && !q.metadata.authentic_data
        && !secure(q)
        && q.edns
            .as_ref()
            .is_none_or(|e| e.options().options.is_empty())
}
impl Ordered {
    pub fn new(plan: Plan, upstreams: Vec<Vec<ThreadSafeDNSClient>>) -> Self {
        let capacity = plan.capacity;
        Self {
            reverse_map: Mutex::new(LruCache::with_capacity(capacity)),
            plan,
            upstreams,
            cache: Mutex::new(Cache {
                items: LruCache::with_capacity(capacity),
                epoch: 0,
            }),
            pending: SingleFlight::default(),
            refresh: Arc::new(tokio::sync::Semaphore::new(16)),
        }
    }
    pub fn reverse(&self, ip: IpAddr) -> Option<String> {
        let c = self.reverse_map.lock().unwrap();
        let (name, until) = c.peek(&ip)?;
        (Instant::now() < *until).then(|| name.clone())
    }
    pub fn clear(&self) {
        let mut c = self.cache.lock().unwrap();
        c.items.clear();
        c.epoch = c.epoch.wrapping_add(1);
        self.reverse_map.lock().unwrap().clear();
        self.pending.clear();
    }
    fn put(&self, key: Key, epoch: u64, reply: &Message, refreshing: Option<Instant>) {
        let mut c = self.cache.lock().unwrap();
        // Check and replace while holding one lock. A delayed refresh must
        // never overwrite a newer foreground answer.
        if c.epoch != epoch
            || refreshing.is_some_and(|at| c.items.peek(&key).is_none_or(|entry| entry.at != at))
        {
            return;
        }
        c.items.remove(&key);
        if reply.metadata.response_code != ResponseCode::NoError
            || reply.metadata.truncation
            || reply.metadata.authentic_data
            || reply.answers.is_empty()
        {
            return;
        }
        let ttl = reply.answers.iter().map(|a| a.ttl).min().unwrap_or(0);
        if ttl == 0 || reply.answers.len() > 128 {
            return;
        }
        let mut message = reply.clone();
        message.edns = None;
        message.authorities.clear();
        message.additionals.clear();
        c.items.insert(
            key,
            Entry {
                message,
                ttl,
                at: Instant::now(),
                refresh: false,
            },
        );
    }
    pub(super) async fn ask(
        self: &Arc<Self>,
        n: usize,
        q: &Message,
        cache: bool,
        optimistic: bool,
    ) -> Result<Message> {
        let clients = &self.upstreams[n];
        let valid = cache && !self.plan.disable_cache && eligible(q);
        if !valid {
            return EnhancedResolver::batch_exchange(clients, q).await;
        }
        let key = (
            n,
            q.queries[0].name().to_ascii().to_ascii_lowercase(),
            u16::from(q.queries[0].query_type()),
        );
        let epoch;
        {
            let mut c = self.cache.lock().unwrap();
            epoch = c.epoch;
            if let Some(e) = c.items.get_mut(&key) {
                let age = e.at.elapsed().as_secs();
                let stale = age >= e.ttl as u64;
                if !stale
                    || (optimistic && self.plan.optimistic && age < e.ttl as u64 + self.plan.stale)
                {
                    let mut out = e.message.clone();
                    out.metadata.id = q.metadata.id;
                    out.queries = q.queries.clone();
                    out.edns = q.edns.clone();
                    for a in &mut out.answers {
                        a.ttl = if stale {
                            1
                        } else {
                            a.ttl.saturating_sub(age as u32)
                        }
                    }
                    if stale
                        && !e.refresh
                        && let Ok(slot) = self.refresh.clone().try_acquire_owned()
                    {
                        e.refresh = true;
                        let this = self.clone();
                        let q = q.clone();
                        let at = e.at;
                        tokio::spawn(async move {
                            let _slot = slot;
                            let result =
                                EnhancedResolver::batch_exchange(&this.upstreams[n], &q).await;
                            let mut guard = this.cache.lock().unwrap();
                            if guard.epoch != epoch
                                || !guard.items.peek(&key).is_some_and(|entry| entry.at == at)
                            {
                                return;
                            }
                            if let Ok(response) = result
                                && !crate::app::dns::helper::is_server_failure(&response)
                            {
                                drop(guard);
                                this.put(key, epoch, &response, Some(at));
                            } else if let Some(entry) = guard.items.get_mut(&key) {
                                entry.refresh = false
                            }
                        });
                    }
                    return Ok(out);
                }
            }
        }
        // Never share a client's EDNS, authentication or extra records.
        let plain = q.edns.is_none()
            && q.additionals.is_empty()
            && q.authorities.is_empty()
            && q.answers.is_empty()
            && !q.metadata.truncation;
        if !plain {
            let out = EnhancedResolver::batch_exchange(clients, q).await?;
            self.put(key, epoch, &out, None);
            return Ok(out);
        }
        let mut out = self
            .pending
            .work((epoch, key.clone()), || async {
                match EnhancedResolver::batch_exchange(clients, q).await {
                    Ok(out) => {
                        self.put(key, epoch, &out, None);
                        Ok(out)
                    }
                    Err(err) => Err(Arc::<str>::from(err.to_string())),
                }
            })
            .await
            .map_err(|e| anyhow::anyhow!("{}", e))?;
        // The wire txid and original question (including its case) belong
        // to the individual caller, not to the first request in the group.
        out.metadata.id = q.metadata.id;
        out.queries.clone_from(&q.queries);
        Ok(out)
    }
}
impl EnhancedResolver {
    pub(super) fn native(&self) -> u8 {
        self.link.load(Relaxed)
    }
    pub(super) fn family_change(
        &self,
        name: &str,
        v4: Option<net::Ipv4Addr>,
        v6: Option<net::Ipv6Addr>,
    ) {
        if let Some(o) = &self.ordered {
            if name.eq_ignore_ascii_case(&o.plan.tun_name) {
                return;
            }
            // Android gets link events directly from VpnService.
            if o.plan.events.is_some() { return; }
            #[cfg(any(target_os="linux",windows))]
            let next = {
                let _ = (v4,v6);
                sb::current_family(&o.plan.tun_name)
            };
            #[cfg(not(any(target_os="linux",windows)))]
            let next = sb::family(name, &o.plan.tun_name, v4, v6);
            if self.link.swap(next, Relaxed) != next {
                o.clear();
                self.clear_answers()
            }
        }
    }
    pub(super) async fn ordered_answer(
        &self,
        o: &Arc<Ordered>,
        q: &Message,
        external: bool,
    ) -> Result<Message> {
        ensure!(q.queries.len() == 1, "exactly one DNS question required");
        let qr = &q.queries[0];
        let name = qr
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let ty = qr.query_type();
        let plan = &o.plan;
        let reverse_epoch = (external && plan.reverse).then(|| o.cache.lock().unwrap().epoch);
        let empty = || build_dns_response_message(q, true);
        let ips = plan.hosts.get(&name);
        let mut previous: HashMap<String, (usize, Message)> = HashMap::new();
        let mut target = Target::Real(plan.fallback);
        let mut source = None;
        let mut cache = true;
        let mut optimistic = true;
        let mut ttl = None;
        let skip_fake = self.is_proxy_server_domain(&name);
        if plan.legacy_fake && external && self.fake_dns_for(&name).is_some() {
            target = Target::Fake
        }
        if plan.rules.is_empty() && ips.is_some() {
            target = Target::Hosts
        }
        for rule in &plan.rules {
            if !rule
                .when
                .applies(&name, ty, ips.is_some(), &self.rule_sets, &previous)
            {
                continue;
            }
            match &rule.action {
                Action::Evaluate(index, key) => {
                    // Evaluation never commits an answer or reverse mapping.
                    previous.remove(key);
                    match o.ask(*index, q, rule.cache, rule.optimistic).await {
                        Ok(mut msg) => {
                            if let Some(n) = rule.ttl {
                                for a in &mut msg.answers {
                                    a.ttl = n
                                }
                            }
                            previous.insert(key.clone(), (*index, msg));
                        }
                        Err(e) => debug!("DNS evaluation failed: {e}"),
                    }
                    continue;
                }
                Action::Respond => {
                    let key = rule.when.response.as_deref().unwrap_or_default();
                    let (index, answer) = previous
                        .remove(key)
                        .ok_or_else(|| anyhow!("respond requires an evaluated response"))?;
                    source = Some(answer);
                    target = Target::Real(index)
                }
                Action::Code(code) => {
                    let mut out = empty();
                    out.metadata.response_code = *code;
                    return Ok(out);
                }
                Action::Route(Target::Fake) if !external || skip_fake => continue,
                Action::Route(t) => target = *t,
            }
            cache = rule.cache;
            optimistic = rule.optimistic;
            ttl = rule.ttl;
            break;
        }
        if (plan.strategy == "ipv4_only" && ty == RecordType::AAAA)
            || (plan.strategy == "ipv6_only" && ty == RecordType::A)
        {
            return Ok(empty());
        }
        if let Target::Hosts = target {
            let mut reply = empty();
            for ip in ips.into_iter().flatten() {
                if matches!(
                    (ty, ip),
                    (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                ) {
                    reply.add_answer(rr::Record::from_rdata(
                        qr.name().clone(),
                        ttl.unwrap_or(60),
                        RData::from(*ip),
                    ));
                }
            }
            return Ok(reply);
        }
        if let Target::Fake = target {
            if matches!(ty, RecordType::A | RecordType::AAAA) {
                let pool = self
                    .fake_dns
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing FakeIP pool"))?;
                let mut reply = empty();
                let ip = if ty == RecordType::A {
                    pool.lookup_v4(&name).await.map(IpAddr::V4)
                } else if self.ipv6() {
                    pool.lookup_v6(&name).await.map(IpAddr::V6)
                } else {
                    None
                };
                if let Some(ip) = ip {
                    reply.add_answer(rr::Record::from_rdata(
                        qr.name().clone(),
                        ttl.unwrap_or(60),
                        RData::from(ip),
                    ));
                }
                return Ok(reply);
            }
            if matches!(ty, RecordType::HTTPS | RecordType::SVCB) {
                return Ok(empty());
            }
            target = Target::Real(plan.fallback);
        }
        let Target::Real(index) = target else {
            unreachable!()
        };
        let mut reply = if let Some(a) = source {
            a
        } else {
            o.ask(index, q, cache, optimistic).await?
        };
        reply.metadata.id = q.metadata.id;
        let direct = plan.servers[index].direct;
        let ip_list = EnhancedResolver::ip_list_of_message(&reply);
        if external
            && ty == RecordType::AAAA
            && sb::suppress_public_aaaa(
                self.native() == 1,
                direct,
                secure(q),
                reply.metadata.authentic_data,
                reply.metadata.response_code == ResponseCode::NoError && !reply.metadata.truncation,
                &ip_list,
            )
        {
            return Ok(empty());
        }
        if let Some(n) = ttl
            && !reply.metadata.authentic_data
            && !secure(q)
        {
            for a in &mut reply.answers {
                a.ttl = n
            }
        }
        if let Some(epoch) = reverse_epoch
            && reply.metadata.response_code == ResponseCode::NoError
            && !reply.metadata.truncation
            && !ip_list.is_empty()
        {
            let lifetime = reply
                .answers
                .iter()
                .map(|a| a.ttl)
                .min()
                .unwrap_or(0)
                .min(3600);
            if lifetime > 0 {
                // Same lock order as clear(): network switches cannot reinsert
                // the old response into the new network's reverse map.
                let generation = o.cache.lock().unwrap();
                if generation.epoch == epoch {
                    let expiry = Instant::now() + Duration::from_secs(lifetime.into());
                    let mut map = o.reverse_map.lock().unwrap();
                    for ip in ip_list {
                        map.insert(ip, (name.clone(), expiry));
                    }
                }
            }
        }
        Ok(reply)
    }
}
