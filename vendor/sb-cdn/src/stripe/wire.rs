use super::*;
use bytes::BufMut;
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) enum Frame {
    Data(u64, Bytes),
    Receipt(u64, [u64; N], usize, u64),
    End(u64),
    Accepted(u64),
    Ready,
    Status(metrics::Changes),
    Lagging(usize),
}
impl Frame {
    // Encode once. The queue and the uncommitted range share these bytes.
    pub fn data(off: u64, payload: &[u8]) -> Bytes {
        let mut b = bytes::BytesMut::with_capacity(13 + payload.len());
        b.put_u8(1);
        b.put_u64(off);
        b.put_u32(payload.len() as u32);
        b.extend_from_slice(payload);
        b.freeze()
    }
    pub fn encode(self) -> Bytes {
        self.packet(true)
    }
    pub fn packet(self, paired: bool) -> Bytes {
        let mut b = bytes::BytesMut::with_capacity(42);
        match self {
            Self::Data(off, d) => return Self::data(off, &d),
            Self::Receipt(done, recv, want, tick) => {
                b.put_u8(2);
                b.put_u64(done);
                for n in recv {
                    b.put_u64(n);
                }
                // The old SBX4/5 receipt has an extra reserved word.
                if !paired {
                    b.put_u64(0);
                }
                b.put_u8(want as u8);
                b.put_u64(tick);
            }
            Self::End(n) => {
                b.put_u8(3);
                b.put_u64(n);
            }
            Self::Accepted(n) => {
                b.put_u8(4);
                b.put_u64(n);
            }
            Self::Ready => b.put_u8(5),
            Self::Lagging(i) => {
                b.put_u8(7);
                b.put_u8(i as u8);
            }
            Self::Status(c) => {
                b.put_u8(6);
                b.put_u32(c.parks);
                b.put_u32(c.reprobes);
                b.put_u32(c.switches);
                b.put_u64(c.rescue);
            }
        }
        b.freeze()
    }
    pub async fn read<R: AsyncRead + Unpin>(r: &mut R, paired: bool) -> Result<Self> {
        let tag = r.read_u8().await?;
        // Idle between frames is allowed. A partial frame has an absolute deadline.
        timeout(STALL, async {
            Ok(match tag {
                1 => {
                    let off = r.read_u64().await?;
                    let n = r.read_u32().await? as usize;
                    ensure!((1..=BLOCK).contains(&n), "invalid stripe block size");
                    let mut data = vec![0; n];
                    r.read_exact(&mut data).await?;
                    Self::Data(off, Bytes::from(data))
                }
                2 => {
                    let done = r.read_u64().await?;
                    let mut recv = [0; N];
                    for n in &mut recv {
                        *n = r.read_u64().await?;
                    }
                    if !paired {
                        ensure!(r.read_u64().await? == 0, "unexpected legacy path");
                    }
                    let mut want = r.read_u8().await? as usize;
                    if !paired {
                        want = want.min(N);
                    }
                    ensure!((1..=N).contains(&want), "bad stripe width");
                    Self::Receipt(done, recv, want, r.read_u64().await?)
                }
                3 => Self::End(r.read_u64().await?),
                4 => Self::Accepted(r.read_u64().await?),
                5 => Self::Ready,
                6 => {
                    let c = metrics::Changes {
                        parks: r.read_u32().await?,
                        reprobes: r.read_u32().await?,
                        switches: r.read_u32().await?,
                        rescue: r.read_u64().await?,
                    };
                    ensure!(
                        c.parks <= 1024
                            && c.reprobes <= 1024
                            && c.switches <= 1024
                            && c.rescue <= 4 * WINDOW,
                        "invalid CDN status"
                    );
                    Self::Status(c)
                }
                7 if paired => {
                    let i = r.read_u8().await? as usize;
                    ensure!(i < N, "bad CDN path");
                    Self::Lagging(i)
                }
                _ => anyhow::bail!("unrecognized stripe frame"),
            })
        })
        .await?
    }
}
#[derive(Default)]
pub(super) struct Reorder {
    pub next: u64,
    pub end: Option<u64>,
    pub counts: [u64; N],
    pending: BTreeMap<u64, Bytes>,
    pos: usize,
}
impl Reorder {
    pub fn finish(&mut self, n: u64) -> Result<()> {
        ensure!(
            self.end.is_none()
                && n >= self.next
                && n - self.next <= WINDOW
                && self
                    .pending
                    .last_key_value()
                    .is_none_or(|(&off, d)| off + d.len() as u64 <= n),
            "invalid stripe FIN"
        );
        self.end = Some(n);
        Ok(())
    }
    pub fn push(&mut self, i: usize, off: u64, d: Bytes) -> Result<bool> {
        let end = off
            .checked_add(d.len() as u64)
            .context("stripe offset overflow")?;
        ensure!(self.end.is_none_or(|n| end <= n), "data after stripe FIN");
        self.counts[i] = self.counts[i]
            .checked_add(d.len() as u64)
            .context("stripe counter overflow")?;
        if end <= self.next {
            return Ok(false);
        }
        ensure!(
            off >= self.next && end - self.next <= WINDOW,
            "out of stripe window"
        );
        if let Some(old) = self.pending.get(&off) {
            ensure!(old == &d, "inconsistent stripe retry");
            return Ok(false);
        }
        ensure!(
            self.pending.len() < SLOTS
                && self
                    .pending
                    .range(..off)
                    .next_back()
                    .is_none_or(|(&prev, p)| prev + p.len() as u64 <= off)
                && self
                    .pending
                    .range(off..)
                    .next()
                    .is_none_or(|(&following, _)| end <= following),
            "overlapping stripe frames or queue full"
        );
        self.pending.insert(off, d);
        Ok(true)
    }
    pub fn head(&self) -> Option<&[u8]> {
        self.pending.get(&self.next).map(|d| &d[self.pos..])
    }
    pub fn wrote(&mut self, n: usize) -> Result<()> {
        ensure!(n > 0, "closed application buffer");
        self.pos += n;
        if self.pos == self.pending[&self.next].len() {
            self.pending.remove(&self.next);
            self.next += self.pos as u64;
            self.pos = 0;
        }
        Ok(())
    }
}
pub(super) async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: Frame) -> Result<()> {
    timeout(STALL, w.write_all(&frame.encode())).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gaps_replay_half_close_and_limits() -> Result<()> {
        let mut rx = Reorder::default();
        let x = Bytes::from_static(b"abc");
        assert!(rx.push(1, 3, x.clone())?);
        assert!(rx.finish(5).is_err());
        rx.finish(6)?;
        assert!(rx.head().is_none());
        assert!(rx.push(0, 2, x.clone()).is_err());
        assert!(rx.push(1, u64::MAX, x.clone()).is_err());
        assert!(rx.push(1, 0, x.clone())?);
        rx.wrote(1)?;
        assert_eq!(rx.head().unwrap(), b"bc");
        assert!(!rx.push(0, 0, x.clone())?);
        rx.wrote(2)?;
        assert!(!rx.push(0, 0, x.clone())?);
        assert!(rx.push(0, 3, Bytes::from_static(b"abd")).is_err());
        rx.wrote(3)?;
        assert_eq!(rx.end, Some(rx.next));
        assert!(rx.push(0, 6, x).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn status_is_bounded_and_not_a_receipt() {
        let c = metrics::Changes {
            parks: 1,
            reprobes: 2,
            switches: 3,
            rescue: 172,
        };
        let data = Frame::Status(c).encode();
        assert!(matches!(Frame::read(&mut &data[..],true).await.unwrap(),Frame::Status(v) if v==c));
        let bad = Frame::Status(metrics::Changes {
            rescue: u64::MAX,
            ..c
        })
        .encode();
        assert!(Frame::read(&mut &bad[..], true).await.is_err());
    }
    #[tokio::test]
    async fn receipt_formats_do_not_desynchronize() -> Result<()> {
        for paired in [false, true] {
            let data = Frame::Receipt(97, [91, 6], 2, 31).packet(paired);
            assert_eq!(data.len(), if paired { 34 } else { 42 });
            let mut cursor = &data[..];
            assert!(matches!(
                Frame::read(&mut cursor, paired).await?,
                Frame::Receipt(97, [91, 6], 2, 31)
            ));
            assert!(cursor.is_empty());
        }
        assert!(Frame::read(&mut &[7, 2][..], true).await.is_err());
        assert!(Frame::read(&mut &[7, 1][..], false).await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn reject_unknown_and_oversize() {
        for frame in [
            vec![99],
            vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1],
            vec![3, 0],
        ] {
            assert!(Frame::read(&mut &frame[..], true).await.is_err());
        }
    }
}
