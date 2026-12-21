//! Normalized, inclusive, disjoint port ranges. No per-hop expansion or sorting.
use std::{net::SocketAddr, sync::Arc};

#[derive(Clone, Copy, Debug)]
struct Span {
    first: u16,
    last: u16,
    // Exclusive cumulative end in the set of distinct ports.
    end: u32,
}

#[derive(Clone, Debug)]
pub struct PortGenerator {
    spans: Arc<[Span]>,
}

fn number(text: &str) -> Result<u16, &'static str> {
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(p @ 1..=65535) = text.parse::<u16>() {
            return Ok(p);
        }
    }
    Err("port must be a decimal integer in 1..65535")
}

impl PortGenerator {
    pub fn new(port: u16) -> Self {
        Self {
            spans: vec![Span { first: port, last: port, end: 1 }].into(),
        }
    }

    fn ranges(mut pairs: Vec<(u16, u16)>) -> Result<Self, &'static str> {
        if pairs.is_empty() {
            return Err("empty port set");
        }
        pairs.sort_unstable();
        let mut spans: Vec<Span> = Vec::new();
        for (first, last) in pairs {
            if first == 0 || first > last {
                return Err("zero or descending port range");
            }
            if let Some(prev) = spans.last_mut() {
                if first <= prev.last.saturating_add(1) {
                    if last > prev.last {
                        prev.end += u32::from(last - prev.last);
                        prev.last = last;
                    }
                    continue;
                }
            }
            let offset = spans.last().map_or(0, |s| s.end);
            spans.push(Span { first, last, end: offset + u32::from(last - first) + 1 });
        }
        Ok(Self { spans: spans.into() })
    }

    /// sing-box input syntax. Exclude the reserved UDP port zero even for open ranges.
    pub fn from_ranges(input: &[String]) -> Result<Self, &'static str> {
        let mut pairs = Vec::with_capacity(input.len());
        for part in input {
            let part = part.trim();
            let pair = match part.split_once(':') {
                Some((lo, hi)) => (
                    if lo.is_empty() { 1 } else { number(lo)? },
                    if hi.is_empty() { u16::MAX } else { number(hi)? },
                ),
                None => {
                    let p = number(part)?;
                    (p, p)
                }
            };
            pairs.push(pair);
        }
        Self::ranges(pairs)
    }

    // Internal clash-lib syntax. Include the anchor once, even when the range
    // also names it. The SB adapter always picks an anchor inside the pool.
    pub fn parse_ports_str(self, text: &str) -> Result<Self, &'static str> {
        if text.is_empty() {
            return Ok(self);
        }
        let mut pairs: Vec<_> = self.spans.iter().map(|s| (s.first, s.last)).collect();
        for part in text.split(',').map(str::trim) {
            if let Some((a, b)) = part.split_once('-') {
                pairs.push((number(a)?, number(b)?));
            } else {
                let p = number(part)?;
                pairs.push((p, p));
            }
        }
        Self::ranges(pairs)
    }

    pub fn first(&self) -> u16 { self.spans[0].first }

    pub fn count(&self) -> u32 { self.spans[self.spans.len() - 1].end }

    pub fn canonical(&self) -> String {
        self.spans.iter().map(|s| {
            if s.first == s.last { s.first.to_string() }
            else { format!("{}-{}", s.first, s.last) }
        }).collect::<Vec<_>>().join(",")
    }

    fn index(&self, port: u16) -> Option<u32> {
        let i = self.spans.partition_point(|s| s.last < port);
        let s = self.spans.get(i)?;
        if port < s.first { return None; }
        Some(s.end - 1 - u32::from(s.last - port))
    }

    pub fn contains(&self, port: u16) -> bool { self.index(port).is_some() }

    pub fn intersects(&self, other: &Self) -> bool {
        self.spans.iter().any(|s| {
            let i = other.spans.partition_point(|x| x.last < s.first);
            other.spans.get(i).is_some_and(|x| x.first <= s.last)
        })
    }

    fn at(&self, index: u32) -> u16 {
        let s = self.spans[self.spans.partition_point(|s| s.end <= index)];
        s.last - (s.end - 1 - index) as u16
    }

    pub fn get(&self) -> u16 {
        self.at(rand::random_range(0..self.count()))
    }

    /// Draw uniformly without replacement relative to the last port, even
    /// for just two candidates. No retry loop and no allocation.
    pub fn other(&self, current: u16) -> u16 {
        let n = self.count();
        if n == 1 { return self.first(); }
        let Some(skip) = self.index(current) else { return self.get() };
        let index = rand::random_range(0..n - 1);
        self.at(if index >= skip { index + 1 } else { index })
    }

    pub(crate) fn peer(&self, mut addr: SocketAddr, previous: Option<u16>) -> SocketAddr {
        addr.set_port(previous.map_or_else(|| self.get(), |port| self.other(port)));
        addr
    }

    #[cfg(test)]
    pub fn all_ports(&self) -> Vec<u16> {
        self.spans.iter().flat_map(|s| s.first..=s.last).collect()
    }
}
