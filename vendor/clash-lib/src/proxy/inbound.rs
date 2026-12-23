use async_trait::async_trait;

#[async_trait]
pub trait InboundHandlerTrait: Sync + Send {
    /// support tcp or not
    fn handle_tcp(&self) -> bool;
    /// support udp or not
    fn handle_udp(&self) -> bool;
    async fn listen_tcp(&self) -> std::io::Result<()>;
    /// Protocols with an explicit close handshake can finish it on SIGTERM.
    async fn listen_tcp_until(
        &self, stop: tokio_util::sync::CancellationToken,
    ) -> std::io::Result<()> {
        tokio::select! {
            biased;
            _ = stop.cancelled() => Ok(()),
            result = self.listen_tcp() => result,
        }
    }
    async fn listen_udp(&self) -> std::io::Result<()>;
}
