//! Linux inbounds. A single, direct-only egress profile, with OS DNS.
use crate::config::{self, bind, only, port, string, uuid};
use anyhow::{Context, Result, bail, ensure};
use clash_lib::sb_vision;
use core_reality::{RealityServer, RealityServerConfig, decode_private_key, decode_short_id};
use serde_json::Value as J;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use wind_base::direct::{DirectOutbound, DirectOutboundOpts};
use wind_core::{
    App, FlowContext, RouteAction, Router, StaticTuicAuth, SystemResolver, utils::StackPrefer,
};
use wind_tuic::quinn::{
    CongestionControl as CC,
    inbound::{TlsProvider, TuicInbound, TuicInboundOpts},
};

#[path = "fec_group.rs"]
mod fec_group;
use fec_group::Groups;

pub enum Server {
    Cdn(SocketAddr,Arc<sb_cdn::origin::Origin>,Arc<HashSet<Uuid>>),
    Direct(SocketAddr, Arc<Direct>),
    Tuic(SocketAddr, TlsProvider, HashMap<Uuid, String>, CC, bool),
}
pub struct Direct {
    tls: RealityServer,
    vision: Option<sb_vision::Acceptor>,
    users: HashSet<Uuid>,
    path: String,
    window: u32,
    upload_budget: sb_h2::Hint,
    fec: Option<Groups>,
    fast: bool,
}
impl Server {
    pub fn parse(v: &J) -> Result<Self> {
        let addr = bind(v)?;
        let t = &v["tls"];
        ensure!(t["enabled"] == true, "server requires TLS");
        let users = v["users"]
            .as_array()
            .filter(|a| !a.is_empty())
            .context("server requires users")?;
        if v["type"] == "tuic" {
            only(
                v,
                "type tag listen listen_port users tls congestion_control zero_rtt_handshake",
            )?;
            only(t, "enabled alpn certificate_path key_path")?;
            ensure!(
                t["alpn"].is_null() || t["alpn"] == serde_json::json!(["h3"]),
                "TUIC requires h3"
            );
            let mut account = HashMap::new();
            for u in users {
                only(u, "uuid name password")?;
                ensure!(
                    account
                        .insert(uuid(u)?, string(u, "password")?.into())
                        .is_none(),
                    "duplicate user"
                );
            }
            let cc = match config::cc(v)? {
                "bbr3" => CC::Bbr3,
                "bbr" => CC::Bbr,
                "new_reno" => CC::NewReno,
                _ => CC::Cubic,
            };
            let read = |key| -> Result<std::io::BufReader<std::fs::File>> {
                Ok(std::io::BufReader::new(std::fs::File::open(string(
                    t, key,
                )?)?))
            };
            let certificate = rustls_pemfile::certs(&mut read("certificate_path")?)
                .collect::<std::io::Result<Vec<_>>>()?;
            ensure!(!certificate.is_empty(), "empty certificate chain");
            let private_key = rustls_pemfile::private_key(&mut read("key_path")?)?
                .context("empty private key")?;
            return Ok(Self::Tuic(
                addr,
                TlsProvider::Files {
                    certificate,
                    private_key,
                },
                account,
                cc,
                v["zero_rtt_handshake"] == true,
            ));
        }
        if v["transport"]["mode"]=="cdn" {
            only(v,"type tag listen listen_port users tls transport decryption")?;
            only(t,"enabled alpn server_name min_version certificate_path key_path")?;
            let tr=&v["transport"];
            only(tr,"type mode path")?;
            ensure!(tr["type"]=="sbxhttp" && (t["alpn"].is_null() || t["alpn"]==serde_json::json!(["h2"])),
                "CDN origin requires HTTP/2");
            ensure!(t["min_version"].is_null() || t["min_version"]=="1.2","unsupported TLS minimum");
            let mut ids=HashSet::new();
            for user in users {
                only(user,"uuid name flow")?;
                ensure!(user["flow"].is_null() || user["flow"]=="","CDN requires empty flow");
                ensure!(ids.insert(uuid(user)?),"duplicate user");
            }
            let origin=sb_cdn::origin::Origin::new(string(t,"certificate_path")?,string(t,"key_path")?,
                string(v,"decryption")?,string(tr,"path")?)?;
            return Ok(Self::Cdn(addr,Arc::new(origin),Arc::new(ids)));
        }
        only(v, "type tag listen listen_port users tls transport")?;
        only(t, "enabled server_name reality alpn")?;
        ensure!(
            t["alpn"].is_null() || t["alpn"] == serde_json::json!(["h2"]),
            "SB-XHTTP requires h2"
        );
        let r = &t["reality"];
        only(r, "enabled handshake private_key short_id")?;
        ensure!(r["enabled"] == true, "server requires REALITY");
        let (path, w, fast) = config::direct(v)?;
        let mut ids = HashSet::new();
        for u in users {
            only(u, "uuid name flow")?;
            ensure!(ids.insert(uuid(u)?), "duplicate user")
        }
        let h = &r["handshake"];
        only(h, "server server_port")?;
        let host = string(h, "server")?;
        let sni = t["server_name"].as_str().unwrap_or(host);
        let to = if host.contains(':') {
            format!("[{host}]:{}", port(h, "server_port")?)
        } else {
            format!("{host}:{}", port(h, "server_port")?)
        };
        let mut shorts = vec![];
        for s in r["short_id"]
            .as_array()
            .context("expected list of short_id")?
        {
            shorts.push(decode_short_id(
                s.as_str()
                    .filter(|v| !v.is_empty())
                    .context("empty short_id")?,
            )?);
        }
        ensure!(!shorts.is_empty(), "at least one short_id needed");
        let tls = RealityServer::new(RealityServerConfig {
            camouflage_target: to,
            private_key: decode_private_key(string(r, "private_key")?)?,
            server_names: HashSet::from([sni.to_owned()]),
            short_ids: shorts,
            min_client_version: None,
            max_client_version: None,
            max_time_difference: Some(Duration::from_secs(60)),
            mldsa65_seed: None,
            cipher_suites: core_reality::DEFAULT_CIPHER_SUITES.to_vec(),
            proxy_protocol: Default::default(),
            fallback_upload: Default::default(),
            fallback_download: Default::default(),
            limits: Default::default(),
        })?;
        Ok(Self::Direct(
            addr,
            Arc::new(Direct {
                tls,
                vision: config::vision_enabled(v)?.then(sb_vision::Acceptor::new).transpose()?,
                users: ids,
                path: path.to_owned(),
                window: w as u32,
                upload_budget: sb_h2::Hint::default(),
                fast,
                fec: config::fec_enabled(v)?.then(Groups::default),
            }),
        ))
    }
    pub async fn run(self, stop: CancellationToken) -> Result<()> {
        match self {
            Self::Cdn(addr,origin,users) => origin.serve(addr,stop,move |mut stream| {
                let users=users.clone();
                async move {
                    let (udp,host,port)=timeout(sb_h2::DIAL,header(&mut stream,&users)).await??;
                    if udp {
                        stream.write_all(&[0,0]).await?;
                        udp_relay(stream,&host,port).await
                    } else {
                        let mut remote=timeout(sb_h2::DIAL,TcpStream::connect((host.as_str(),port))).await??;
                        remote.set_nodelay(true)?;
                        stream.write_all(&[0,0]).await?;
                        sb_h2::relay_guarded(&mut stream, &mut remote, Duration::from_secs(75)).await?;
                        Ok(())
                    }
                }
            }).await,
            Self::Tuic(addr, tls, users, cc, zero_rtt) => {
                let app = App::new()
                    .set_router(DirectRouter)
                    .set_tuic_authenticator(Arc::new(StaticTuicAuth::from_passwords(&users)))
                    .add_outbound("uot", Arc::new(Uot))
                    .add_outbound(
                        "direct",
                        Arc::new(DirectOutbound::new(
                            DirectOutboundOpts {
                                bind_ipv4: None,
                                bind_ipv6: None,
                                bind_device: None,
                                stream_timeout: sb_h2::DIAL,
                                tcp_keepalive: None,
                                ip_mode: None,
                                routing_mark: None,
                                tfo: false,
                                mptcp: false,
                            },
                            Arc::new(SystemResolver::new(StackPrefer::V4first)),
                        )),
                    )
                    .add_inbound_with(move |hooks, ctx| {
                        TuicInbound::new(
                            ctx,
                            TuicInboundOpts {
                                hooks,
                                listen_addr: addr,
                                tls,
                                congestion_control: cc,
                                zero_rtt,
                                max_idle_time: Duration::from_secs(60),
                                ..Default::default()
                            },
                        )
                    });
                let token = app.context().token.clone();
                let main = app.run();
                tokio::pin!(main);
                tokio::select! {
                    r=&mut main=>r.map_err(|e|anyhow::anyhow!("{e}")),
                    _=stop.cancelled()=>{token.cancel();main.await.map_err(|e|anyhow::anyhow!("{e}"))}
                }
            }
            Self::Direct(addr, d) => {
                let listener = TcpListener::bind(addr).await?;
                let slots = Arc::new(Semaphore::new(512));
                let mut workers = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        _=stop.cancelled()=>return Ok(()),
                        Some(_)=workers.join_next()=>{},
                        next=listener.accept()=>{
                            let (io,peer)=next?;
                            let Ok(slot)=slots.clone().try_acquire_owned() else{continue};
                            let d=d.clone();let end=stop.child_token();
                            workers.spawn(async move{
                                let _slot=slot;
                                let _guard=end.clone().drop_guard();
                                if let Err(e)=d.accept(io,peer,end).await { if std::env::var_os("SB_TEST_TRACE").is_some(){ eprintln!("SB-XHTTP: {e:#}"); } }
                            });
                        }
                    }
                }
            }
        }
    }
}
struct DirectRouter;
impl Router for DirectRouter {
    async fn route(&self, ctx: &FlowContext) -> eyre::Result<RouteAction> {
        if matches!(&ctx.target,wind_core::types::TargetAddr::Domain(n,0) if n=="sp.v2.udp-over-tcp.arpa")
        {
            Ok(RouteAction::Forward("uot".into()))
        } else {
            Ok(RouteAction::Forward("direct".into()))
        }
    }
}
impl Direct {
    async fn accept(&self, s: TcpStream, peer: SocketAddr, stop: CancellationToken) -> Result<()> {
        s.set_nodelay(true)?;
        let local = s.local_addr()?;
        let io = self.tls.accept(s, peer, local, stop).await?;
        serve_h2_profile(io, &self.path, self.window, self.fast, &self.users, self.vision.as_ref(), &self.upload_budget, self.fec.as_ref()).await
    }
}
pub async fn serve_h2<T: AsyncRead + AsyncWrite + Unpin>(
    io: T,
    path: &str,
    window: u32,
    fast: bool,
    users: &HashSet<Uuid>,
) -> Result<()> {
    serve_h2_profile(io, path, window, fast, users, None, &sb_h2::Hint::default(), None).await
}

async fn serve_h2_profile<T: AsyncRead + AsyncWrite + Unpin>(
    io: T, path: &str, window: u32, fast: bool, users: &HashSet<Uuid>,
    vision: Option<&sb_vision::Acceptor>,
    budget: &sb_h2::Hint,
    groups: Option<&Groups>,
) -> Result<()> {
    let auto = window == 0;
    let window = if auto { sb_h2::BASE_WINDOW } else { window };
    let (mut conn, req, mut reply) = timeout(sb_h2::DIAL, async {
        let mut conn = h2::server::Builder::new()
            .max_concurrent_streams(1)
            .max_header_list_size(sb_h2::HEADERS)
            .max_frame_size(sb_h2::FRAME)
            .initial_window_size(window)
            .initial_connection_window_size(window)
            .handshake::<_, bytes::Bytes>(io)
            .await?;
        let (req, reply) = conn.accept().await.context("no SB-XHTTP request")??;
        Ok::<_, anyhow::Error>((conn, req, reply))
    })
    .await??;
    let coded = req.headers().contains_key(sb_h2::FEC_HEADER);
    let mismatch = (coded && (groups.is_none() || !sb_h2::matches_fec(req.headers(), true)))
        || !sb_h2::matches_vision(req.headers(), vision.is_some())
        || req.headers().contains_key(sb_h2::VISION_CERT);
    if mismatch || req.method() != http::Method::POST
        || req.uri().path() != path
        || req.uri().query().is_some()
        || !sb_h2::binary(req.headers())
    {
        reply.send_response(http::Response::builder().status(if mismatch {426} else {404}).body(())?, true)?;
        conn.graceful_shutdown();
        let _ = timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|cx| conn.poll_closed(cx)),
        )
        .await;
        bail!("rejected H2 envelope")
    }
    let mut response = sb_h2::response();
    if coded {
        response.headers_mut().insert(sb_h2::FEC_HEADER, http::HeaderValue::from_static(sb_h2::FEC_MODE));
    }
    let groups = groups.filter(|_| coded);
    if let Some(inner) = vision {
        inner.decorate(response.headers_mut());
    }
    let tx = reply.send_response(response, false)?;
    let mut stream = sb_h2::Stream::new(req.into_body(), tx, fast);
    let mut updates = if auto { stream.track_upload(budget) }
                      else { sb_h2::WindowUpdates::default() };
    let transfer = async move {
        match vision {
            Some(inner) => relay_vision(stream, users, inner, groups).await,
            None => relay(stream, users, groups).await,
        }
    };
    tokio::pin!(transfer);
    let result = loop {
        tokio::select! {
            r=&mut transfer=>break r,
            size = updates.next() => {
                updates.apply(size, |size| {
                    if conn.set_initial_window_size(size).is_err() { return false; }
                    conn.set_target_window_size(size);
                    if std::env::var_os("SB_TEST_TRACE").is_some() {
                        eprintln!("SB-XHTTP rx window {size}");
                    }
                    true
                });
            }
            more=conn.accept()=>match more{
                Some(Ok((_,mut second)))=>second.send_reset(h2::Reason::REFUSED_STREAM),
                Some(Err(e))=>return Err(e.into()),
                None=>return Ok(()),
            }
        }
    };
    conn.graceful_shutdown();
    let _ = timeout(
        Duration::from_secs(2),
        std::future::poll_fn(|cx| conn.poll_closed(cx)),
    )
    .await;
    result
}
async fn header<T: AsyncRead + Unpin>(
    io: &mut T,
    users: &HashSet<Uuid>,
) -> Result<(bool, String, u16)> {
    let (_, udp, host, port) = read_header(io, users, false).await?;
    Ok((udp, host, port))
}

async fn read_header<T: AsyncRead + Unpin>(
    io: &mut T, users: &HashSet<Uuid>, vision: bool,
) -> Result<(Uuid, bool, String, u16)> {
    let mut pre = [0; 18];
    io.read_exact(&mut pre).await?;
    let id = Uuid::from_slice(&pre[1..17])?;
    ensure!(pre[0] == 0 && users.contains(&id), "invalid VLESS header");
    let size = pre[17] as usize;
    let mut addon = [0; 255];
    io.read_exact(&mut addon[..size]).await?;
    let command = io.read_u8().await?;
    ensure!(matches!(command, 1 | 2), "only TCP/UDP");
    if vision && command == 1 {
        let flow = sb_vision::FLOW.as_bytes();
        ensure!(size == flow.len() + 2 && addon[0] == 10 && addon[1] as usize == flow.len()
            && &addon[2..size] == flow, "invalid VLESS Vision flow");
    } else {
        ensure!(size == 0, "unexpected VLESS flow");
    }
    let port = io.read_u16().await?;
    ensure!(port != 0, "bad port");
    let host = match io.read_u8().await? {
        1 => {
            let mut a = [0u8; 4];
            io.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        2 => {
            let n = io.read_u8().await? as usize;
            let mut name = vec![0; n];
            io.read_exact(&mut name).await?;
            ensure!(
                n > 0
                    && name
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b)),
                "invalid DNS name"
            );
            String::from_utf8(name)?
        }
        3 => {
            let mut a = [0u8; 16];
            io.read_exact(&mut a).await?;
            IpAddr::from(a).to_string()
        }
        _ => bail!("bad address family"),
    };
    Ok((id, command == 2, host, port))
}

async fn relay_vision(
    stream: sb_h2::Stream, users: &HashSet<Uuid>, acceptor: &sb_vision::Acceptor, groups: Option<&Groups>,
) -> Result<()> {
    let stall = stream.stall_timeout();
    let mut inner = acceptor.accept(stream).await?;
    let (user, udp, host, port) = timeout(sb_h2::DIAL, read_header(&mut inner, users, true)).await??;
    if let Some(groups) = groups {
        ensure!(!udp, "SB-FEC requires TCP");
        inner.write_all(&[0, 0]).await?;
        inner.flush().await?;
        return groups.join(user, host, port, inner.frame_server(*user.as_bytes())).await;
    }
    if udp {
        inner.write_all(&[0, 0]).await?;
        inner.flush().await?;
        return udp_relay(inner, &host, port).await;
    }
    let mut remote = timeout(sb_h2::DIAL, TcpStream::connect((host.as_str(), port))).await??;
    remote.set_nodelay(true)?;
    inner.write_all(&[0, 0]).await?;
    inner.flush().await?;
    let mut framed = inner.frame_server(*user.as_bytes());
    sb_h2::relay_guarded(&mut framed, &mut remote, stall).await?;
    Ok(())
}
async fn relay(mut io: sb_h2::Stream, users: &HashSet<Uuid>, groups: Option<&Groups>) -> Result<()> {
    let (user, udp, host, port) = timeout(sb_h2::DIAL, read_header(&mut io, users, false)).await??;
    if let Some(groups) = groups {
        ensure!(!udp, "SB-FEC requires TCP");
        io.write_all(&[0, 0]).await?;
        io.flush().await?;
        return groups.join(user, host, port, io).await;
    }
    if !udp {
        let mut remote = timeout(sb_h2::DIAL, TcpStream::connect((host.as_str(), port))).await??;
        remote.set_nodelay(true)?;
        io.write_all(&[0, 0]).await?;
        let (reader, writer) = remote.split();
        io.relay_tcp(reader, writer).await?;
    } else {
        io.write_all(&[0, 0]).await?;
        udp_relay(io, &host, port).await?;
    }
    Ok(())
}
async fn udp_relay<T: AsyncRead + AsyncWrite + Unpin>(io: T, host: &str, port: u16) -> Result<()> {
    let dst = timeout(sb_h2::DIAL, tokio::net::lookup_host((host, port)))
        .await??
        .next()
        .context("DNS")?;
    let udp = UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    udp.connect(dst).await?;
    let (mut rx, mut tx) = tokio::io::split(io);
    let upload = async {
        let mut b = vec![0; 65535];
        loop {
            let n = timeout(Duration::from_secs(180), rx.read_u16()).await?? as usize;
            timeout(sb_h2::DIAL, rx.read_exact(&mut b[..n])).await??;
            udp.send(&b[..n]).await?;
        }
    };
    let download = async {
        let mut b = vec![0; 65537];
        loop {
            let n = udp.recv(&mut b[2..]).await?;
            b[..2].copy_from_slice(&(n as u16).to_be_bytes());
            tx.write_all(&b[..n + 2]).await?;
        }
    };
    let result: Result<()> = tokio::select! {r=upload=>r,r=download=>r};
    result?;
    Ok(())
}
struct Uot;
#[async_trait::async_trait]
impl wind_core::Outbound for Uot {
    async fn handle_tcp(
        &self,
        _: FlowContext,
        mut io: Box<dyn wind_core::tcp::AbstractTcpStream + 'static>,
    ) -> eyre::Result<()> {
        let (host, port) = timeout(sb_h2::DIAL, async {
            eyre::ensure!(io.read_u8().await? == 1, "expected UoT v2 connect");
            let host = match io.read_u8().await? {
                1 => {
                    let mut a = [0; 4];
                    io.read_exact(&mut a).await?;
                    IpAddr::from(a).to_string()
                }
                3 => {
                    let mut name = vec![0; io.read_u8().await? as usize];
                    io.read_exact(&mut name).await?;
                    eyre::ensure!(
                        !name.is_empty()
                            && name
                                .iter()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b)),
                        "bad domain"
                    );
                    String::from_utf8(name)?
                }
                4 => {
                    let mut a = [0; 16];
                    io.read_exact(&mut a).await?;
                    IpAddr::from(a).to_string()
                }
                _ => eyre::bail!("bad UoT address"),
            };
            Ok::<_, eyre::Report>((host, io.read_u16().await?))
        })
        .await??;
        eyre::ensure!(port != 0, "bad UoT port");
        udp_relay(io, &host, port)
            .await
            .map_err(|e| eyre::eyre!("{e}"))
    }
    async fn handle_udp(&self, _: FlowContext, _: wind_core::udp::UdpStream) -> eyre::Result<()> {
        eyre::bail!("expected a TUIC stream")
    }
}
