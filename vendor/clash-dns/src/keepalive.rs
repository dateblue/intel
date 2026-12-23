//! Keep EDNS TCP Keepalive local to a single DNS hop (RFC 7828).
use crate::DEFAULT_DNS_SERVER_TIMEOUT;
use hickory_net::xfer::Protocol;
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode},
    rr::rdata::opt::{EdnsCode, EdnsOption},
};
use std::time::Duration;

enum Signal {
    Request,
    Timeout(Duration),
}

// Hickory stores option 11 as opaque bytes. Remove every instance, but
// interpret only an unambiguous EDNS(0) value of the correct length.
fn take(edns: &mut Option<Edns>) -> Option<Signal> {
    let edns = edns.as_mut()?;
    let mut values = edns.options().options.iter()
        .filter(|(code, _)| *code == EdnsCode::Keepalive);
    let (_, value) = values.next()?;
    let signal = match value {
        EdnsOption::Unknown(11, bytes) if edns.version() == 0 && values.next().is_none() => {
            match bytes.as_slice() {
                [] => Some(Signal::Request),
                [hi, lo] => Some(Signal::Timeout(Duration::from_millis(
                    u64::from(u16::from_be_bytes([*hi, *lo])) * 100,
                ))),
                _ => None,
            }
        }
        _ => None,
    };
    edns.options_mut().remove(EdnsCode::Keepalive);
    signal
}

/// A request's transport state stays outside the resolver, cache and shared replies.
#[derive(Clone, Copy)]
pub struct ClientHop {
    has_opt: bool,
    requested: bool,
    dnssec_ok: bool,
}

impl ClientHop {
    pub fn begin(query: &mut Message, protocol: Protocol) -> Self {
        // Always consume the option, including on UDP and HTTP requests.
        let signal = take(&mut query.edns);
        Self {
            has_opt: query.edns.is_some(),
            requested: matches!(protocol, Protocol::Tcp | Protocol::Tls)
                && matches!(signal, Some(Signal::Request))
                && query.metadata.message_type == MessageType::Query
                && query.metadata.op_code == OpCode::Query,
            dnssec_ok: query.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
        }
    }

    pub fn finish(self, answer: &mut Message) {
        if !self.has_opt {
            answer.edns = None;
            return;
        }
        strip(answer);
        if !self.requested {
            return;
        }
        let opt = answer.edns.get_or_insert_with(|| {
            let mut edns = Edns::new();
            edns.set_dnssec_ok(self.dnssec_ok);
            edns
        });
        let units = u16::try_from(DEFAULT_DNS_SERVER_TIMEOUT.as_millis() / 100)
            .unwrap_or(u16::MAX);
        opt.options_mut().insert(EdnsOption::Unknown(11, units.to_be_bytes().to_vec()));
    }
}

/// Also applied at the transport boundary for non-listener callers and retries.
pub fn strip(message: &mut Message) {
    if let Some(edns) = message.edns.as_mut() {
        edns.options_mut().remove(EdnsCode::Keepalive);
    }
}

/// Only TCP/DoT clients may use the value. No upstream may pass it downstream.
pub fn take_timeout(message: &mut Message) -> Option<Duration> {
    match take(&mut message.edns) {
        Some(Signal::Timeout(timeout)) => Some(timeout),
        _ => None,
    }
}
