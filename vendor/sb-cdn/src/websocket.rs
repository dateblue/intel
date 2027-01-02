//! Optional WSS carrier. The edge handles exactly one HTTP/1.1 upgrade.
//! The endpoints run a framed HTTP/2 multiplexer inside it. Binary
//! messages carry an ordered byte stream, not application packet boundaries.
use anyhow::{Result, ensure};
use bytes::{Buf, Bytes};
use futures::{Sink, Stream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const CHUNK: usize = 32 * 1024;
fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(CHUNK)
        .write_buffer_size(0)
        .max_write_buffer_size(4 * CHUNK)
        .max_message_size(Some(4 * CHUNK))
        .max_frame_size(Some(4 * CHUNK))
}

pub(super) async fn client<T>(tls: T, host: &str, port: u16, path: &str) -> Result<BinaryIo<T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let uri = format!("wss://{host}:{port}{path}/ws");
    let (socket, response) =
        match tokio_tungstenite::client_async_with_config(uri, tls, Some(config())).await {
            Ok(pair) => pair,
            Err(tokio_tungstenite::tungstenite::Error::Http(reply)) => {
                let code = reply.status().as_u16();
                super::probe::status(code);
                anyhow::bail!("CDN WS upgrade HTTP {code}");
            }
            Err(e) => return Err(e.into()),
        };
    ensure!(
        response.status() == http::StatusCode::SWITCHING_PROTOCOLS,
        "CDN WS upgrade declined"
    );
    Ok(BinaryIo::new(socket))
}

#[cfg(target_os = "linux")]
pub(super) async fn server<T>(tls: T, base: &str) -> Result<BinaryIo<T>>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    let endpoint = format!("{base}ws");
    let accept = move |req: &Request, reply: Response| {
        if req.uri().path() != endpoint
            || req.uri().query().is_some()
            || req.headers().contains_key("origin")
        {
            let mut denied = http::Response::new(None);
            *denied.status_mut() = http::StatusCode::NOT_FOUND;
            return Err(denied);
        }
        Ok(reply)
    };
    let socket =
        tokio_tungstenite::accept_hdr_async_with_config(tls, accept, Some(config())).await?;
    Ok(BinaryIo::new(socket))
}

pub(super) struct BinaryIo<T> {
    socket: WebSocketStream<T>,
    remaining: Bytes,
    closed: bool,
}
impl<T> BinaryIo<T> {
    fn new(socket: WebSocketStream<T>) -> Self {
        Self {
            socket,
            remaining: Bytes::new(),
            closed: false,
        }
    }
}
impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for BinaryIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if s.closed || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Limit control frames processed per poll. Tungstenite answers Ping.
        for _ in 0..16 {
            if !s.remaining.is_empty() {
                let n = s.remaining.len().min(buf.remaining());
                buf.put_slice(&s.remaining[..n]);
                s.remaining.advance(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut s.socket).poll_next(cx))
                .transpose()
                .map_err(io::Error::other)?
            {
                Some(Message::Binary(bytes)) => s.remaining = bytes,
                Some(Message::Ping(_) | Message::Pong(_)) => continue,
                None | Some(Message::Close(_)) => {
                    s.closed = true;
                    return Poll::Ready(Ok(()));
                }
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected CDN binary message",
                    )));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for BinaryIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut wire = Pin::new(&mut self.get_mut().socket);
        ready!(wire.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let n = data.len().min(CHUNK);
        wire.start_send(Message::Binary(Bytes::copy_from_slice(&data[..n])))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
