//! Bounded, passive classification of the destination's first ServerHello.
//! Parsing a response never changes endpoint certificate verification. Unknown,
//! malformed or fragmented-across-record handshakes keep using inner TLS.
const LIMIT: usize = 4096;

// RFC 8446 section 4.1.3. A HelloRetryRequest uses the ServerHello
// structure, but the destination handshake is not confirmed yet.
pub(super) const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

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
    if s.get(11..43)? == RETRY_RANDOM { return None; }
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
    pub(super) fn rejected(&self) -> bool { self.result == Some(false) }

    pub(super) fn feed(&mut self, data: &[u8]) -> bool {
        if let Some(yes) = self.result { return yes; }
        // Retain only the handshake, never the rest of a coalesced download.
        let head = (5usize.saturating_sub(self.first.len())).min(data.len());
        self.first.extend_from_slice(&data[..head]);
        if self.first.len() < 5 { return false; }
        let tail = &data[head..];
        let wanted = 5 + word(&self.first, 3).unwrap_or(0);
        let ok = if !self.first.starts_with(&[22, 3, 3]) || !(49..=LIMIT).contains(&wanted) {
            false
        } else {
            let take = (wanted - self.first.len()).min(tail.len());
            self.first.extend_from_slice(&tail[..take]);
            if self.first.len() < wanted { return false; }
            negotiated(&self.first).unwrap_or(false)
        };
        self.first = Vec::new();
        self.result = Some(ok);
        ok
    }
}

/// Per direction. Only retain a header and counters, never scan a payload
/// for plausible headers. A malformed prefix permanently disables switching.
#[derive(Default)]
pub(super) struct Records {
    head: [u8; 5],
    filled: usize,
    remaining: usize,
    invalid: bool,
    first_done: bool,
}

impl Records {
    pub(super) fn tracking(&self) -> bool {
        !self.invalid && (self.filled > 0 || self.first_done)
    }

    /// Consume up to the first eligible complete record. The returned end
    /// is relative to this input only. The caller still owns every later byte.
    pub(super) fn consume(&mut self, buf: &[u8], confirmed: bool) -> Option<usize> {
        if self.invalid { return None; }
        let mut pos = 0;
        while pos < buf.len() {
            if self.filled < 5 {
                let count = (5 - self.filled).min(buf.len() - pos);
                self.head[self.filled..self.filled + count]
                    .copy_from_slice(&buf[pos..pos + count]);
                self.filled += count;
                pos += count;
                if self.filled < 5 { return None; }
                let [kind, major, minor, hi, lo] = self.head;
                let n = usize::from(u16::from_be_bytes([hi, lo]));
                // The initial ClientHello may use the legacy 0x0301 version.
                let version_ok = major == 3 &&
                    (minor == 3 || (!self.first_done && kind == 22 && minor == 1));
                let size_ok = match kind {
                    20 => n == 1,
                    22 => (1..=16384).contains(&n),
                    23 => (17..=16640).contains(&n),
                    _ => false,
                };
                if !version_ok || !size_ok {
                    self.invalid = true;
                    return None;
                }
                self.remaining = n;
            }
            let count = self.remaining.min(buf.len() - pos);
            if self.head[0] == 20 && count != 0 && buf[pos] != 1 {
                self.invalid = true;
                return None;
            }
            pos += count;
            self.remaining -= count;
            if self.remaining == 0 {
                self.first_done = true;
                self.filled = 0;
                if confirmed && self.head[0] == 23 {
                    return Some(pos);
                }
            }
        }
        None
    }
}
