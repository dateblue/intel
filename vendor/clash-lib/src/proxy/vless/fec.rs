//! One authenticated SB-XHTTP TCP flow carried by three independent connections.
use crate::proxy::{AnyStream, ProxyStream};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    task::JoinHandle,
};

async fn register(lane: &mut AnyStream, mut ticket: [u8; 33], index: u8) -> io::Result<()> {
    ticket[32] = index;
    lane.write_all(&ticket).await?;
    lane.flush().await?;
    if lane.read_u8().await? != 0xa7 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SB-FEC readiness",
        ));
    }
    Ok(())
}

pub(super) async fn standby(mut lane: AnyStream, ticket: [u8; 33]) -> io::Result<()> {
    register(&mut lane, ticket, sb_h2::STANDBY_LANE).await?;
    lane.shutdown().await?;
    if lane.read(&mut [0; 1]).await? != 0 {
        return Err(io::Error::other("unexpected standby payload"));
    }
    Ok(())
}

pub(super) async fn client(lanes: [AnyStream; 3]) -> io::Result<AnyStream> {
    client_profile(lanes, None, None, None, None).await
}

pub(super) async fn client_profile(
    mut lanes: [AnyStream; 3],
    mode: Option<Arc<AtomicU8>>,
    slot: Option<super::xmux::Lease>,
    mut control: Option<AnyStream>,
    budget: Option<Arc<sb_h2::fec::Budget>>,
) -> io::Result<AnyStream> {
    let mut ticket = [0u8; 33];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut ticket[..32])
        .map_err(|_| io::Error::other("SB-FEC session randomness unavailable"))?;
    let [a, b, c] = &mut lanes;
    if let Some(ctrl) = control.as_mut() {
        tokio::try_join!(
            register(a, ticket, 0),
            register(b, ticket, 1),
            register(c, ticket, 2),
            register(ctrl, ticket, 3)
        )?;
    } else {
        tokio::try_join!(
            register(a, ticket, 0),
            register(b, ticket, 1),
            register(c, ticket, 2)
        )?;
    }
    let (local, mut bridge) = tokio::io::duplex(128 * 1024);
    let failed = Arc::new(AtomicBool::new(false));
    let flag = failed.clone();
    let worker = tokio::spawn(async move {
        // Keep the slot reserved until all three H2 streams finish, even
        // when the application has already observed both half-closes.
        let _slot = slot;
        let result = if let Some(ctrl) = control {
            sb_h2::fec::run_feedback(lanes, ctrl, &mut bridge, false, mode, budget).await
        } else if let Some(mode) = mode {
            sb_h2::fec::run_auto(lanes, &mut bridge, false, Some(mode)).await
        } else {
            sb_h2::fec::run(lanes, &mut bridge).await
        };
        if let Err(err) = result {
            flag.store(true, Ordering::Release);
            tracing::debug!(%err, "SB-FEC stopped");
        }
    });
    Ok(Box::new(FecStream {
        local,
        worker,
        failed,
        read_fin: false,
        write_fin: false,
    }))
}

// Streaming upgrade. The auxiliary POSTs are created only on a fresh
// path signal, and never before the primary has passed VLESS authentication.
pub(super) async fn elastic<F, Fut>(
    mut primary: AnyStream,
    mode: Arc<AtomicU8>,
    slot: super::xmux::Lease,
    budget: Option<Arc<sb_h2::fec::Budget>>,
    open: F,
) -> io::Result<AnyStream>
where
    F: FnOnce([u8; 33]) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = io::Result<[AnyStream; 3]>> + Send + 'static,
{
    let mut ticket = [0u8; 33];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut ticket[..32])
        .map_err(|_| io::Error::other("SB-FEC session randomness unavailable"))?;
    register(&mut primary, ticket, 0).await?;
    let (local, mut bridge) = tokio::io::duplex(128 * 1024);
    let failed = Arc::new(AtomicBool::new(false));
    let flag = failed.clone();
    let worker = tokio::spawn(async move {
        let _slot = slot;
        let attach = async move {
            let mut sides = open(ticket).await?;
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                let [b, c, ctrl] = &mut sides;
                tokio::try_join!(
                    register(b, ticket, 1),
                    register(c, ticket, 2),
                    register(ctrl, ticket, 3)
                )?;
                ctrl.write_u8(0x73).await?;
                ctrl.flush().await?;
                Ok::<_, io::Error>(sides)
            })
            .await?
        };
        if let Err(err) =
            sb_h2::fec::run_elastic(primary, &mut bridge, false, mode, budget, attach).await
        {
            flag.store(true, Ordering::Release);
            tracing::debug!(%err,"live SB-FEC stopped");
        }
    });
    Ok(Box::new(FecStream {
        local,
        worker,
        failed,
        read_fin: false,
        write_fin: false,
    }))
}

struct FecStream {
    local: DuplexStream,
    read_fin: bool,
    write_fin: bool,
    worker: JoinHandle<()>,
    failed: Arc<AtomicBool>,
}

impl ProxyStream for FecStream {}
impl Drop for FecStream {
    fn drop(&mut self) {
        // A clean local half-close can precede the wire FIN by an entire
        // duplex buffer. Let the timeout-bounded worker finish both FINs.
        // Cancellation before a normal shutdown still releases every lane.
        if !(self.read_fin && self.write_fin) {
            self.worker.abort();
        }
    }
}

impl AsyncRead for FecStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.local).poll_read(cx, buf) {
            Poll::Ready(Ok(()))
                if buf.filled().len() == before
                    && buf.remaining() > 0
                    && self.failed.load(Ordering::Acquire) =>
            {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "SB-FEC transfer failed",
                )))
            }
            Poll::Ready(Ok(())) if buf.filled().len() == before && buf.remaining() > 0 => {
                self.read_fin = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
impl AsyncWrite for FecStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.local).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.local).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.local).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = result {
            self.write_fin = true;
        }
        result
    }
}
