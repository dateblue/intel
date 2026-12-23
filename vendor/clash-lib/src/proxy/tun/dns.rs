use crate::{app::dns::ThreadSafeDNSResolver, proxy::dns_hijack::exchange};
use hickory_net::xfer::Protocol;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) const MAX_TCP_SESSIONS: usize = 256;

pub(super) async fn serve_tcp(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    resolver: &ThreadSafeDNSResolver,
) -> io::Result<()> {
    // Reuse normal query buffers only inside this TCP session. Release
    // oversized frames after use, even when the client keeps the stream.
    let mut query = Vec::new();
    loop {
        tokio::time::timeout(watfaq_dns::DEFAULT_DNS_SERVER_TIMEOUT, async {
            let len = stream.read_u16().await?;
            query.resize(usize::from(len), 0);
            stream.read_exact(&mut query).await?;
            let response = exchange(resolver, &query, Protocol::Tcp).await?;
            if query.capacity() > 4096 {
                query = Vec::new();
            }
            stream
                .write_u16(u16::try_from(response.len()).map_err(io::Error::other)?)
                .await?;
            stream.write_all(&response).await?;
            stream.flush().await
        })
        .await??;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use hickory_proto::{
        op::{Message, OpCode, Query},
        rr::{Name, RecordType},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn tcp_dns_exchanges_multiple_frames_on_one_stream() {
        let (mut client, server) = tokio::io::duplex(128);
        let mut resolver = MockClashResolver::new();
        resolver.expect_local_response().return_const(None);
        resolver.expect_exchange().times(2).returning(|query| {
            let mut reply = Message::response(0, OpCode::Query);
            reply.add_queries(query.queries.clone());
            Ok(reply)
        });
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let exchange_frames = async {
            for id in [42, 43] {
                let mut query = Message::query();
                query.metadata.id = id;
                query.add_query(Query::query(
                    Name::from_ascii("example.test.").unwrap(),
                    RecordType::TXT,
                ));
                let wire = query.to_vec().unwrap();
                client
                    .write_u16(wire.len().try_into().unwrap())
                    .await
                    .unwrap();
                client.write_all(&wire).await.unwrap();
                let mut response = vec![0; client.read_u16().await.unwrap().into()];
                client.read_exact(&mut response).await.unwrap();
                let response = Message::from_vec(&response).unwrap();
                assert_eq!(response.metadata.id, id);
                assert_eq!(response.queries, query.queries);
            }
            client.shutdown().await.unwrap();
        };
        let (result, ()) =
            tokio::join!(serve_tcp(server, &resolver), exchange_frames);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
}
