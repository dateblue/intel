//! Pure framing and per-peer reassembly for HY2 Gecko. UDP peers share the
//! server socket. Never join fragments from two different source endpoints.
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

pub(super) const MAX_PACKET: usize = 2048;
pub(super) const HEADER: usize = 5;
const EXPIRES: Duration = Duration::from_secs(8);
const GLOBAL_LIMIT: usize = 4096;
const PER_PEER: usize = 8;

#[derive(Debug)]
struct Assembly {
    expires: Instant,
    parts: [Option<Vec<u8>>; 8],
    total: usize,
    received: usize,
    bytes: usize,
}

type Key = (SocketAddr, u8);

pub(super) struct Reassembler {
    entries: HashMap<Key, Assembly>,
    per_peer: HashMap<SocketAddr, usize>,
    sweep_at: Instant,
}

impl Reassembler {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            per_peer: HashMap::new(),
            sweep_at: Instant::now(),
        }
    }

    fn remove(&mut self, key: Key) -> Option<Assembly> {
        let entry = self.entries.remove(&key)?;
        if let Some(n) = self.per_peer.get_mut(&key.0) {
            *n -= 1;
            if *n == 0 { self.per_peer.remove(&key.0); }
        }
        Some(entry)
    }

    fn sweep(&mut self, now: Instant) {
        if now < self.sweep_at { return; }
        self.sweep_at = now + Duration::from_secs(1);
        // Rebuild accounting in place without a second temporary list of
        // expired IDs or another hash lookup for every removal.
        let counts=&mut self.per_peer;
        self.entries.retain(|key,a|{
            if now<a.expires {return true;}
            if let Some(n)=counts.get_mut(&key.0) {
                *n-=1;
                if *n==0 {counts.remove(&key.0);}
            }
            false
        });
    }

    pub(super) fn insert(
        &mut self, peer: SocketAddr, frame: &[u8], now: Instant,
    ) -> Option<Vec<u8>> {
        if frame.len() < HEADER || frame.len() > MAX_PACKET - 8 || frame[0] != 0x80 {
            return None;
        }
        let index = usize::from(frame[2] >> 4);
        let total = usize::from(frame[2] & 15);
        if !(2..=8).contains(&total) || index >= total { return None; }
        let pad = usize::from(u16::from_be_bytes([frame[3], frame[4]]));
        let data = frame.get(HEADER + pad..)?;
        self.sweep(now);
        let key = (peer, frame[1]);
        if self.entries.get(&key).is_some_and(|a| now >= a.expires) {
            self.remove(key);
        }
        if !self.entries.contains_key(&key) {
            // When full, refuse new partial messages instead of evicting
            // legitimate ones or doing a linear search for every datagram.
            if self.entries.len() >= GLOBAL_LIMIT
                || self.per_peer.get(&peer).copied().unwrap_or_default() >= PER_PEER {
                return None;
            }
            self.entries.insert(key, Assembly {
                expires: now + EXPIRES,
                parts: Default::default(),
                total,
                received: 0,
                bytes: 0,
            });
            *self.per_peer.entry(peer).or_default() += 1;
        }
        let entry = self.entries.get_mut(&key)?;
        if total != entry.total || entry.parts[index].is_some() { return None; }
        if entry.bytes + data.len() > MAX_PACKET {
            self.remove(key);
            return None;
        }
        entry.parts[index] = Some(data.to_vec());
        entry.bytes += data.len();
        entry.received += 1;
        if entry.received != total { return None; }
        let complete = self.remove(key)?;
        let mut packet = Vec::with_capacity(complete.bytes);
        for fragment in complete.parts.into_iter().take(total) {
            packet.extend_from_slice(&fragment?);
        }
        if packet.first().is_some_and(|b| *b & 0x80 != 0) { Some(packet) } else { None }
    }
}
