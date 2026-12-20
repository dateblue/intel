//! In-memory input for integration tests without a kernel device. No listener,
//! route change or OS TUN. Exercise the production UDP dispatcher and TCP codec.
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use watfaq_netstack::{NetStack, Packet};
pub async fn check_tun_packets(
    config: crate::config::InternalConfig,
    cwd: std::path::PathBuf,
    packets: Vec<Vec<u8>>,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let hijack = config.tun.dns_interception.clone();
    let rt = crate::components::create_components(cwd, "cache.db", config, None).await?;
    let (stack, _listener, udp) = NetStack::new();
    let (mut writer, mut reader) = stack.split();
    let handler = super::datagram::handle_inbound_datagram(
        udp,
        rt.dispatcher.clone(),
        rt.dns_resolver.clone(),
        None,
        None,
        hijack.clone(),
    );
    let (mut tx, rx) = tokio::io::duplex(4096);
    let tcp = super::dns::serve_tcp(rx, &rt.dns_resolver);
    let checks = async move {
        let mut replies = Vec::new();
        for q in packets {
            let v6 = q[0] >> 4 == 6;
            let offset = if v6 { 48 } else { 28 };
            let endpoint = if v6 {
                "[fd00:ffff:ffff:ffff::2]:53"
            } else {
                "172.18.0.2:53"
            };
            anyhow::ensure!(hijack.matches(endpoint.parse()?, crate::session::Network::Tcp));
            tx.write_u16((q.len() - offset) as u16).await?;
            tx.write_all(&q[offset..]).await?;
            let mut frame = vec![0; tx.read_u16().await? as usize];
            tx.read_exact(&mut frame).await?;
            writer.send(Packet::new(q)).await?;
            let response = reader
                .next()
                .await
                .ok_or_else(|| anyhow::anyhow!("TUN stack stopped"))??;
            anyhow::ensure!(
                response.data().get(offset..) == Some(frame.as_slice()),
                "TCP/UDP DNS mismatch"
            );
            replies.push(response.into_bytes().to_vec());
        }
        Ok(replies)
    };
    tokio::select! {
        result=checks=>result,
        _=handler=>anyhow::bail!("UDP handler exited"),
        result=tcp=>anyhow::bail!("TCP handler exited {result:?}"),
    }
}
