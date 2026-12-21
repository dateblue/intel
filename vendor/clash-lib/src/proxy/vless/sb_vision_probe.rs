//! Bounded, passive classification of the destination's first ServerHello.
//! Parsing a response never changes endpoint certificate verification. Unknown,
//! malformed or fragmented-across-record handshakes keep using inner TLS.
const LIMIT: usize = 4096;

#[derive(Default)]
pub(super) struct Hello {
    first: Vec<u8>,
    result: Option<bool>,
}

fn word(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?])))
}

fn negotiated(s: &[u8]) -> Option<bool> {
    // One TLS handshake record containing ServerHello.
    if s.get(..3)? != [22, 3, 3] || s.get(5) != Some(&2)
        || s.get(6) != Some(&0) || word(s, 7)? + 9 != s.len()
        || s.get(9..11)? != [3, 3] { return None; }
    let session = usize::from(*s.get(43)?);
    if session > 32 { return None; }
    let suite = 44 + session;
    if !matches!(word(s, suite)?, 0x1301..=0x1304) || *s.get(suite + 2)? != 0 {
        return None;
    }
    let mut at = suite + 5;
    if at + word(s, suite + 3)? != s.len() { return None; }
    let mut selected = false;
    while at < s.len() {
        let kind = word(s, at)?;
        let length = word(s, at + 2)?;
        at += 4;
        let value = s.get(at..at + length)?;
        if kind == 43 {
            if selected || value != [3, 4] { return None; }
            selected = true;
        }
        at += length;
    }
    Some(selected)
}

impl Hello {
    pub(super) fn feed(&mut self, data: &[u8]) -> bool {
        if let Some(yes) = self.result { return yes; }
        self.first.extend_from_slice(&data[..data.len().min(LIMIT - self.first.len())]);
        if self.first.len() < 5 { return false; }
        let wanted = 5 + word(&self.first, 3).unwrap_or(0);
        let ok = if !self.first.starts_with(&[22, 3, 3]) || !(49..=LIMIT).contains(&wanted) {
            false
        } else if self.first.len() < wanted {
            return false;
        } else {
            negotiated(&self.first[..wanted]).unwrap_or(false)
        };
        self.first = Vec::new();
        self.result = Some(ok);
        ok
    }
}

/// Recognize application data at a record boundary, including a coalesced
/// ServerHello / ChangeCipherSpec / ApplicationData flight. No byte scanning.
pub(super) fn application_record(mut data: &[u8]) -> bool {
    while data.len() >= 5 && data[1..3] == [3, 3] {
        let n = word(data, 3).unwrap_or(0);
        if !(1..=16640).contains(&n) { return false; }
        if data[0] == 23 { return n >= 17; }
        if !matches!(data[0], 20 | 22) || n + 5 > data.len() { return false; }
        data = &data[n + 5..];
    }
    false
}
