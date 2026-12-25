//! Read a bounded prefix only when sniffing was explicitly requested.
//! The route can see the name, but forwarding preserves the actual destination.
use crate::app::dns::sb::Sniff;
use crate::proxy::{AnyStream, ProxyStream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

struct Replay {
    bytes: io::Cursor<Vec<u8>>,
    stream: AnyStream,
}
impl ProxyStream for Replay {}
impl AsyncRead for Replay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.bytes.position() < self.bytes.get_ref().len() as u64 {
            Pin::new(&mut self.bytes).poll_read(cx, b)
        } else {
            Pin::new(&mut self.stream).poll_read(cx, b)
        }
    }
}
impl AsyncWrite for Replay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
fn valid(host: &str) -> Option<String> {
    let s = host.trim_end_matches('.');
    (s.len() <= 253
        && s.parse::<std::net::IpAddr>().is_err()
        && s.split('.').all(|x| {
            !x.is_empty()
                && x.len() <= 63
                && x.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }))
    .then(|| s.to_ascii_lowercase())
}
#[path = "sb_http_host.rs"]
mod sb_http_host;
use sb_http_host::host_name;

fn http_host(data: &[u8]) -> Option<String> {
    let mut lines = std::str::from_utf8(data).ok()?.split("\r\n");
    let first = lines.next()?;
    if !first.ends_with(" HTTP/1.1") && !first.ends_with(" HTTP/1.0") {
        return None;
    }
    let mut names = lines
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"));
    let authority = names.next()?.1.trim();
    if names.next().is_some() {
        return None;
    }
    valid(host_name(authority)?)
}
pub(super) async fn read(mut stream: AnyStream, conf: &Sniff) -> (AnyStream, Option<String>) {
    let mut prefix = Vec::with_capacity(1024);
    let collect = async {
        // Retain one decoder across reads and record boundaries. Plain
        // HTTP and unknown first bytes never allocate TLS parsing state.
        let mut tls = None;
        let mut buf = [0u8; 2048];
        while prefix.len() < 16384 {
            let size = buf.len().min(16384 - prefix.len());
            let n = stream.read(&mut buf[..size]).await.ok()?;
            if n == 0 {
                break;
            }
            let before = prefix.len();
            prefix.extend_from_slice(&buf[..n]);
            if prefix[0] == 22 && conf.tls {
                let acceptor = tls.get_or_insert_with(rustls::server::Acceptor::default);
                let mut cursor = &buf[..n];
                while !cursor.is_empty() {
                    if acceptor.read_tls(&mut cursor).ok()? == 0 {
                        return None;
                    }
                    if let Some(accepted) = acceptor.accept().ok()? {
                        return valid(accepted.client_hello().server_name()?);
                    }
                }
            } else if conf.http && prefix[0].is_ascii_uppercase() {
                // Check only newly possible header boundaries, including
                // terminators that straddle two reads. The body is opaque.
                let start = before.saturating_sub(3);
                if let Some(end) = prefix[start..].windows(4).position(|b| b == b"\r\n\r\n") {
                    return http_host(&prefix[..start + end]);
                }
            } else {
                break;
            }
        }
        None
    };
    let name = tokio::time::timeout(Duration::from_millis(conf.ms), collect)
        .await
        .ok()
        .flatten();
    if prefix.is_empty() {
        return (stream, name);
    }
    (
        Box::new(Replay {
            bytes: io::Cursor::new(prefix),
            stream,
        }),
        name,
    )
}
