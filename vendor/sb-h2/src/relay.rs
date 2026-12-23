//! Time out only a continuously blocked destination write. Use Tokio's
//! bidirectional copier so an upload FIN still permits a download response.
use super::{AsyncRead, AsyncWrite, Context, Duration, Pin, Poll, ReadBuf, Sleep, io, sleep};
use std::future::Future;

struct Destination<'a, T> {
    inner: &'a mut T,
    stall: Duration,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Destination<'_, T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>)
        -> Poll<io::Result<()>>
    {
        Pin::new(&mut *self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Destination<'_, T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8])
        -> Poll<io::Result<usize>>
    {
        let this = self.get_mut();
        if data.is_empty() { return Poll::Ready(Ok(0)); }
        match Pin::new(&mut *this.inner).poll_write(cx, data) {
            Poll::Ready(result) => {
                this.timer = None;
                Poll::Ready(result)
            }
            Poll::Pending => {
                let stall = this.stall;
                let timer = this.timer.get_or_insert_with(|| Box::pin(sleep(stall)));
                if timer.as_mut().poll(cx).is_pending() { return Poll::Pending; }
                Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut,
                    "SB-XHTTP destination write stalled")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

pub async fn relay_guarded<S: AsyncRead + AsyncWrite + Unpin, T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, target: &mut T, stall: Duration,
) -> io::Result<(u64, u64)> {
    let mut dest = Destination { inner: target, stall, timer: None };
    tokio::io::copy_bidirectional_with_sizes(stream, &mut dest, 32768, 32768).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::timeout;

    #[tokio::test]
    async fn blocked_destination_is_reaped() {
        let (mut source, mut tunnel) = duplex(128);
        let (mut dest, _unread) = duplex(1);
        source.write_all(&[7; 64]).await.unwrap();
        let err = timeout(Duration::from_secs(2),
            relay_guarded(&mut tunnel, &mut dest, Duration::from_millis(30)))
            .await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn idle_and_half_close_preserve_reply() {
        let (mut caller, mut tunnel) = duplex(128);
        let (mut dest, mut target) = duplex(128);
        let transfer = relay_guarded(&mut tunnel, &mut dest, Duration::from_millis(20));
        let peers = async {
            sleep(Duration::from_millis(50)).await;
            caller.write_all(b"query").await.unwrap();
            caller.shutdown().await.unwrap();
            let mut data = vec![];
            target.read_to_end(&mut data).await.unwrap();
            assert_eq!(&data[..], b"query");
            sleep(Duration::from_millis(50)).await;
            target.write_all(b"answer").await.unwrap();
            target.shutdown().await.unwrap();
            data.clear();
            caller.read_to_end(&mut data).await.unwrap();
            assert_eq!(&data[..], b"answer");
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(transfer, peers)
        }).await.unwrap();
        assert_eq!(result.unwrap(), (5, 6));
    }
}
