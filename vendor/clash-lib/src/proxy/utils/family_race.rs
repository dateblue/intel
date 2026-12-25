//! Ordered family selection. The alternative must not even be constructed
//! while the preferred family is still resolving or establishing transport.
use anyhow::{Context, Result};
use std::{future::Future, time::Duration};
use tokio::time::timeout;

// Includes DNS and transport setup. Leaves 6s of the QUIC and 7s of the
// SB-XHTTP outer deadlines on a completely silent preferred family.
pub(crate) const PREFERRED_TIMEOUT: Duration = Duration::from_secs(8);

pub(crate) async fn sequential<T, F, Fut>(policy: &str, attempt: F) -> Result<T>
where
    F: FnMut(bool) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    with_budget(policy, PREFERRED_TIMEOUT, attempt).await
}

async fn with_budget<T, F, Fut>(policy: &str, budget: Duration, mut attempt: F) -> Result<T>
where
    F: FnMut(bool) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let first_v6 = match policy {
        "ipv4_only" => return attempt(false).await,
        "ipv6_only" => return attempt(true).await,
        "prefer_ipv4" => false,
        _ => true, // auto and prefer_ipv6
    };
    // The timeout owns the future. Drop it before constructing the next one,
    // including when an in-flight QUIC handshake needs cancelling.
    let first = timeout(budget, attempt(first_v6)).await;
    let failure = match first {
        Ok(Ok(value)) => return Ok(value),
        Ok(Err(error)) => error,
        Err(_) => anyhow::anyhow!("preferred family timed out after {budget:?}"),
    };
    let family = if first_v6 { "IPv6" } else { "IPv4" };
    attempt(!first_v6)
        .await
        .with_context(|| format!("{family} failed ({failure:#}), alternate family failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn timeout_releases_the_first_attempt_before_fallback() {
        struct Lease<'a>(&'a AtomicBool);
        impl Drop for Lease<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let stopped = AtomicBool::new(false);
        let result = with_budget("prefer_ipv6", Duration::from_millis(10), |v6| {
            assert_eq!(stopped.load(Ordering::SeqCst), !v6);
            let stopped = &stopped;
            async move {
                if v6 {
                    let _keep = Lease(stopped);
                    std::future::pending::<()>().await;
                }
                Ok(4)
            }
        })
        .await
        .unwrap();
        assert_eq!(result, 4);
    }

    #[tokio::test]
    async fn failure_order_and_strict_modes() {
        for (policy, expected) in [
            ("prefer_ipv6", &[true, false][..]),
            ("auto", &[true, false]),
            ("prefer_ipv4", &[false, true]),
            ("ipv4_only", &[false][..]),
            ("ipv6_only", &[true][..]),
        ] {
            let mut seen = Vec::new();
            let result = sequential(policy, |v6| {
                seen.push(v6);
                std::future::ready(Err::<(), _>(anyhow::anyhow!("no address")))
            })
            .await;
            assert!(result.is_err());
            assert_eq!(seen, expected);
        }
    }
}
