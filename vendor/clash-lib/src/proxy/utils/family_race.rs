use anyhow::{Context,Result};
use std::{future::Future,time::Duration};
use tokio::time::sleep;

pub(crate) async fn race<T>(a: impl Future<Output=Result<T>>, b: impl Future<Output=Result<T>>, wait: Duration) -> Result<T> {
    tokio::pin!(a);
    tokio::select! {
        biased;
        result = &mut a => return match result {
            Ok(t) => Ok(t),
            Err(e) => b.await.with_context(|| format!("first family: {e:#}")),
        },
        _ = sleep(wait) => {}
    }
    tokio::pin!(b);
    tokio::select! {
        biased;
        result = &mut a => match result {
            Ok(t) => Ok(t),
            Err(e) => b.await.with_context(|| format!("first family: {e:#}")),
        },
        result = &mut b => match result {
            Ok(t) => Ok(t),
            Err(e) => a.await.with_context(|| format!("alternate family: {e:#}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use tokio::time::timeout;
    #[tokio::test]
    async fn stalled_handshake_cannot_mask_other_family() {
        let a=std::future::pending::<Result<u8>>();
        let b=async { Ok(4u8) };
        assert_eq!(timeout(Duration::from_secs(2),race(a,b,Duration::from_millis(2))).await.unwrap().unwrap(),4);
    }
    #[tokio::test]
    async fn alternate_failure_keeps_first_attempt() {
        assert_eq!(race(async {sleep(Duration::from_millis(20)).await;Ok(6u8)},
            async {bail!("no IPv4")},Duration::ZERO).await.unwrap(),6);
        assert_eq!(race(async {bail!("no route")},async {Ok(4u8)},Duration::from_secs(10)).await.unwrap(),4);
    }
}
