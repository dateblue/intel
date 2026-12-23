use crate::{
    app::net::SharedOutboundInterface,
    common::socket_mark::SocketMark,
    config::internal::proxy::PROXY_DIRECT,
    dns::{
        ClashResolver, EdnsClientSubnet, RuleDispatch, ThreadSafeDNSClient,
        dns_client::{DNSNetMode, DnsClient, Opts},
    },
    proxy,
    proxy::utils::{OutboundHandlerRegistry, SharedOutboundHandler},
};
use hickory_proto::rr::rdata::opt::EdnsCode;
use std::sync::Arc;
use tracing::{debug, warn};

use super::config::NameServer;

pub async fn make_clients(
    servers: Vec<NameServer>,
    resolver: Option<Arc<dyn ClashResolver>>,
    outbounds: OutboundHandlerRegistry,
    edns_client_subnet: Option<EdnsClientSubnet>,
    fw_mark: Option<SocketMark>,
    rule_dispatch: Option<Arc<RuleDispatch>>,
    default_iface: Option<SharedOutboundInterface>,
) -> Vec<ThreadSafeDNSClient> {
    let mut rv = Vec::new();

    for s in servers {
        debug!("building nameserver: {}", s);

        let proxy_name = s.proxy.clone().unwrap_or(PROXY_DIRECT.to_string());
        let proxy: Arc<dyn proxy::OutboundHandler> =
            Arc::new(SharedOutboundHandler::new(proxy_name, outbounds.clone()));

        // An explicit `#proxy=...` always wins — rule-engine routing is only
        // applied to nameservers that opted into the default DIRECT path.
        let rd = if s.proxy.is_none() {
            rule_dispatch.clone()
        } else {
            None
        };

        let port = if s.net == DNSNetMode::Dhcp { 0 } else { s.port };

        match DnsClient::new_client(Opts {
            father: resolver.as_ref().cloned(),
            host: s.host.clone(),
            port,
            net: s.net.to_owned(),
            iface: s
                .interface
                .clone()
                .inspect(|x| debug!("DNS client interface: {:?}", x)),
            default_iface: default_iface.clone(),
            proxy,
            ecs: edns_client_subnet.clone(),
            fw_mark,
            rule_dispatch: rd,
        })
        .await
        {
            Ok(c) => rv.push(c),
            Err(e) => warn!("initializing DNS client {} with error {}", &s, e),
        }
    }

    rv
}

pub fn build_dns_response_message(
    req: &hickory_proto::op::Message,
    recursive_available: bool,
) -> hickory_proto::op::Message {
    let mut res =
        hickory_proto::op::Message::response(req.metadata.id, req.metadata.op_code);

    res.metadata.recursion_available = recursive_available;
    res.metadata.recursion_desired = req.metadata.recursion_desired;
    res.metadata.checking_disabled = req.metadata.checking_disabled;

    res.add_queries(req.queries.iter().cloned());

    if let Some(edns) = req.edns.clone() {
        res.set_edns(edns);
    }

    if let Some(edns) = res.edns.as_mut() {
        // Remove only padding options, keep everything else
        edns.options_mut().remove(EdnsCode::Padding);
    }

    res
}

/// Only ordinary recursive address queries can share work or be retried
/// on a stale stream. Callers remove hop-local Keepalive first.
pub(super) fn shareable_address_query(q: &hickory_proto::op::Message) -> bool {
    use hickory_proto::{
        op::{MessageType, OpCode, ResponseCode},
        rr::{DNSClass, RecordType},
    };
    q.metadata.message_type == MessageType::Query
        && q.metadata.op_code == OpCode::Query
        && q.metadata.response_code == ResponseCode::NoError
        && q.metadata.recursion_desired
        && !q.metadata.truncation
        && !q.metadata.checking_disabled
        && !q.metadata.authentic_data
        && !q.metadata.authoritative
        && !q.metadata.recursion_available
        && q.queries.len() == 1
        && q.queries[0].query_class() == DNSClass::IN
        && matches!(q.queries[0].query_type(), RecordType::A | RecordType::AAAA)
        && q.answers.is_empty()
        && q.authorities.is_empty()
        && q.additionals.is_empty()
        && q.signature.is_none()
        && q.edns.as_ref().is_none_or(|e| {
            e.version() == 0 && !e.flags().dnssec_ok && e.flags().z == 0
                && e.options().options.is_empty()
        })
}

/// Upstream replies that mean "this server could not answer", as opposed to a
/// real answer such as NOERROR or NXDOMAIN.
pub fn is_server_failure(msg: &hickory_proto::op::Message) -> bool {
    use hickory_proto::op::ResponseCode;
    matches!(
        msg.metadata.response_code,
        ResponseCode::ServFail | ResponseCode::Refused
    )
}
