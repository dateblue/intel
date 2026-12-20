#![cfg(target_os = "linux")]
use anyhow::Result;
use sb_rust::server::serve_h2;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Duration, timeout},
};
use uuid::Uuid;

#[tokio::test]
async fn isolated_post_and_half_close() -> Result<()> {
    timeout(Duration::from_secs(12), async {
        let user = Uuid::from_bytes([17; 16]);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let echo = tokio::spawn(async move {
            let (mut io, _) = listener.accept().await?;
            let mut data = vec![];
            io.read_to_end(&mut data).await?;
            assert_eq!(data.len(), 2_200_000);
            assert!(data.iter().all(|x| *x == 23));
            io.write_all(b"received EOF").await?;
            io.shutdown().await
        });
        let (a, b) = tokio::io::duplex(16384);
        let srv =
            tokio::spawn(async move { serve_h2(b, "/test", 1 << 20, false, &[user].into()).await });
        let mut s = sb_h2::dial(
            a,
            "example.org",
            "/test",
            1 << 20,
            false,
            &Default::default(),
        )
        .await?;
        s.write_u8(0).await?;
        s.write_all(user.as_bytes()).await?;
        s.write_all(&[0, 1]).await?;
        s.write_u16(port).await?;
        s.write_all(&[1, 127, 0, 0, 1]).await?;
        s.write_all(&vec![23; 2_200_000]).await?;
        s.shutdown().await?;
        let mut reply = vec![];
        s.read_to_end(&mut reply).await?;
        assert_eq!(reply, b"\0\0received EOF");
        drop(s);
        echo.await??;
        let _ = srv.await?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}
#[tokio::test]
async fn different_path_cannot_connect() -> Result<()> {
    let (a, b) = tokio::io::duplex(8192);
    let srv =
        tokio::spawn(async move { serve_h2(b, "/ok", 1 << 20, false, &Default::default()).await });
    assert!(
        timeout(
            Duration::from_secs(3),
            sb_h2::dial(a, "example.org", "/bad", 0, false, &Default::default())
        )
        .await?
        .is_err()
    );
    assert!(srv.await?.is_err());
    Ok(())
}

#[tokio::test]
async fn wrong_uuid_never_reaches_destination() -> Result<()> {
    let dst = TcpListener::bind("127.0.0.1:0").await?;
    let (a, b) = tokio::io::duplex(8192);
    let srv = tokio::spawn(async move {
        serve_h2(
            b,
            "/ok",
            1 << 20,
            false,
            &[Uuid::from_bytes([1; 16])].into(),
        )
        .await
    });
    let mut s = sb_h2::dial(a, "example.org", "/ok", 0, false, &Default::default()).await?;
    s.write_u8(0).await?;
    s.write_all(&[2u8; 16]).await?;
    s.write_all(&[0, 1]).await?;
    s.write_u16(dst.local_addr()?.port()).await?;
    s.write_all(&[1, 127, 0, 0, 1]).await?;
    s.shutdown().await?;
    let result = timeout(Duration::from_secs(4), srv).await??;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("invalid VLESS header")
    );
    assert!(
        timeout(Duration::from_millis(80), dst.accept())
            .await
            .is_err()
    );
    Ok(())
}
