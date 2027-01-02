//! SB-XHTTP's optional split HTTP transport. The direct path is independent.
mod enc;
mod client;
mod stripe;
pub use stripe::{OpenLane, edges::{edge_views, EdgeHistory}};
// Both endpoints must opt in before a surviving lane can carry control frames.
const PAIR: &str = "x-sbxhttp-pair";
const PAIR_PREAMBLE: &[u8;4] = b"SBX6";
const STRIPE: &str = "x-sbxhttp-stripe";
// Optional origin-to-client dispatch notices. SBX4 framing stays unchanged
// when either peer is 2.8.0 or a proxy removes the extra offer.
const STRIPE_STATUS:&str="x-sbxhttp-stripe-status";
const STATUS_PREAMBLE:&[u8;4]=b"SBX5";
const STRIPE_PREAMBLE: &[u8;4]=b"SBX4";
#[cfg(target_os="linux")]
pub mod origin;
pub use client::{Carrier,Client,Pending,Tunnel, snapshot};
pub use enc::{ClientKey,ServerKey,generate};
use anyhow::{ensure,Context,Result};
use bytes::Bytes;
use std::{future::poll_fn, time::Duration};

const VERSION: &str="1";
const FIN:&str="x-sbxhttp-cdn-fin";
const HEADER: &str="x-sbxhttp-cdn";
const REPAIR_PREAMBLE: &[u8;4]=b"SBX3";
const LINK_PREAMBLE: &[u8;4]=b"SBX2";
const PREAMBLE: &[u8;4]=b"SBX1";
const BINARY: &str="application/octet-stream";
const FRAME: usize=32768;
const PACKET: usize=128*1024;
const STALL: Duration=Duration::from_secs(90);
const HEADERS: u32=32768;
const BUFFER: usize=128*1024;

pub fn valid_path(path:&str)->bool {
    path.len()>1 && path.len()<=1024 && path.starts_with('/') && !path.ends_with('/')
        && path[1..].split('/').all(|s| !s.is_empty() && s!="." && s!=".." &&
            s.bytes().all(|x| x.is_ascii_alphanumeric() || b"-._~".contains(&x)))
}
fn field(headers:&http::HeaderMap,name:&str,value:&str)->bool {
    let values=headers.get_all(name);
    let mut it=values.iter();
    it.next().is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(value.as_bytes())) && it.next().is_none()
}
fn binary(h:&http::HeaderMap)->bool {
    field(h,"content-type",BINARY) && !h.contains_key("content-encoding")
}
async fn send(tx:&mut h2::SendStream<Bytes>,mut data:Bytes,end:bool)->Result<()> {
    while !data.is_empty() {
        tx.reserve_capacity(data.len());
        let available=if tx.capacity()>0 { tx.capacity() } else {
            poll_fn(|cx| tx.poll_capacity(cx)).await.context("closed HTTP/2 stream")??
        };
        if available==0 { continue; }
        let chunk=data.split_to(available.min(data.len()));
        tx.send_data(chunk,end && data.is_empty())?;
    }
    Ok(())
}
fn server_name(name:&str)->Result<rustls::pki_types::ServerName<'static>> {
    let s=rustls::pki_types::ServerName::try_from(name.to_owned()).context("invalid CDN server_name")?;
    ensure!(matches!(s,rustls::pki_types::ServerName::DnsName(_)),"CDN requires a DNS server_name");
    Ok(s)
}
