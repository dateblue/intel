//! Bound a blocked write, flush or shutdown on either side. Use Tokio's
//! bidirectional copier so an upload FIN still permits a download response.
use super::{AsyncRead, AsyncWrite, Context, Duration, Pin, Poll, ReadBuf, WriteDeadline, io};

struct Destination<'a, T> {
    inner: &'a mut T,
    stall: Duration,
    timer: WriteDeadline,
}

impl<T: AsyncRead + Unpin> AsyncRead for Destination<'_, T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>)
        -> Poll<io::Result<()>>
    {
        Pin::new(&mut *self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T> Destination<'_, T> {
    fn progress<R>(&mut self, cx: &mut Context<'_>, result: Poll<io::Result<R>>)
        -> Poll<io::Result<R>>
    {
        if result.is_ready() {
            self.timer.clear();
            return result;
        }
        if self.timer.poll(cx, self.stall).is_pending() {
            return Poll::Pending;
        }
        Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut,
            "SB-XHTTP relay write, flush or shutdown stalled")))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Destination<'_, T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8])
        -> Poll<io::Result<usize>>
    {
        if data.is_empty() { return Poll::Ready(Ok(0)); }
        let this = self.get_mut();
        let result = Pin::new(&mut *this.inner).poll_write(cx, data);
        this.progress(cx, result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut *this.inner).poll_flush(cx);
        this.progress(cx, result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut *this.inner).poll_shutdown(cx);
        this.progress(cx, result)
    }
}

pub async fn relay_guarded<S: AsyncRead + AsyncWrite + Unpin, T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S, target: &mut T, stall: Duration,
) -> io::Result<(u64, u64)> {
    let mut dest = Destination { inner: target, stall, timer: WriteDeadline::default() };
    let mut source = Destination { inner: stream, stall, timer: WriteDeadline::default() };
    tokio::io::copy_bidirectional_with_sizes(&mut source, &mut dest, 32768, 32768).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::{sleep, timeout};

    #[tokio::test]
    async fn progress_disarms_deadline_and_reuses_allocation() {
        let mut timer = WriteDeadline::default();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(timer.poll(&mut cx, Duration::from_secs(1)).is_pending());
        let ptr = timer.0.as_ref().unwrap().as_ref().get_ref() as *const _;
        timer.clear();
        assert!(timer.0.as_ref().unwrap().is_none());
        assert!(timer.poll(&mut cx, Duration::from_secs(2)).is_pending());
        assert_eq!(ptr, timer.0.as_ref().unwrap().as_ref().get_ref() as *const _);
    }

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

    struct NeverFinishes;
    impl AsyncWrite for NeverFinishes {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, data: &[u8])
            -> Poll<io::Result<usize>> { Poll::Ready(Ok(data.len())) }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>)
            -> Poll<io::Result<()>> { Poll::Pending }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>)
            -> Poll<io::Result<()>> { Poll::Pending }
    }

    #[tokio::test]
    async fn stalled_flush_and_shutdown_are_bounded() {
        let mut never = NeverFinishes;
        let mut writer = Destination { inner: &mut never, stall: Duration::from_millis(20), timer: WriteDeadline::default() };
        for shutdown in [false, true] {
            writer.write_all(b"active").await.unwrap();
            let result = timeout(Duration::from_secs(2), async {
                if shutdown { writer.shutdown().await } else { writer.flush().await }
            }).await.unwrap();
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
    }

    #[tokio::test]
    async fn reverse_direction_also_has_a_write_deadline() {
        let (mut tunnel, _stalled_client) = duplex(1);
        let (mut dest, mut remote) = duplex(128);
        remote.write_all(&[3; 64]).await.unwrap();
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
