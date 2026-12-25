//! Optional per-stream CDN route, independent of the direct HTTP/2 client.
use super::*;
use crate::proxy::utils::{new_udp_socket_blocking,peer,quic_dial};
use std::{sync::Mutex,time::{Duration,Instant}};
use tokio::time::timeout;

impl crate::proxy::ProxyStream for sb_cdn::Tunnel {}

struct State {
    link:u64,
    probing:bool,
    known:bool,
    cooldown:Option<Instant>,
}
impl State {
    fn cold()->Self {
        Self{link:quic_dial::epoch(), probing:false,known:false,cooldown:None}
    }
}
pub(super) struct Route {
    client:sb_cdn::Client,
    proto:String,
    state:Mutex<State>,
}
// Every cancelled trial releases its slot, without penalising the new network.
struct Probe<'a> {route:&'a Route,link:u64,first:bool}
impl Drop for Probe<'_> {
    fn drop(&mut self){
        let mut s=self.route.state.lock().unwrap_or_else(|e|e.into_inner());
        if s.link==self.link && self.first {s.probing=false}
    }
}
impl Route {
    fn trial(&self)->Option<Probe<'_>>{
        let mut s=self.state.lock().unwrap_or_else(|e|e.into_inner());
        if s.link!=quic_dial::epoch(){*s=State::cold()}
        if s.probing || s.cooldown.is_some_and(|t|Instant::now()<t) {return None}
        let first=!s.known;
        if first {s.probing=true}
        Some(Probe{route:self,link:s.link,first})
    }
    fn finish(&self,probe:&Probe<'_>,ok:bool){
        let mut s=self.state.lock().unwrap_or_else(|e|e.into_inner());
        if s.link!=probe.link || probe.link!=quic_dial::epoch(){return}
        s.known=ok;
        s.cooldown=(!ok).then(||Instant::now()+Duration::from_secs(120));
    }
}
impl Handler {
    pub(crate) fn with_cdn(mut self,client:sb_cdn::Client,protocol:String)->Self {
        self.cdn=Some(Box::new(Route{client,proto:protocol,state:Mutex::new(State::cold())}));
        self
    }
    pub(super) async fn open_cdn(&self,route:&Route,sess:&Session,resolver:ThreadSafeDNSResolver,
        connector:&dyn RemoteConnector,udp:bool) -> io::Result<ConnectedStream> {
        let dial=async {
            let stamp=quic_dial::epoch();
            let client=&route.client;
            let resolver=&resolver;
            // In auto mode try H3, then H2 on this SAME address. Only a
            // failed transport may advance to another address or family.
            let setup=peer::dial(resolver,self.name(),&self.opts.server,self.opts.port,|addr| async move {
                let h3=||async {
                    let local=if addr.is_ipv6() {
                        std::net::SocketAddr::from(([0u16;8],0))
                    } else {
                        std::net::SocketAddr::from(([0u8;4],0))
                    };
                    let sock=new_udp_socket_blocking(Some(local),sess.iface.as_ref(),sess.so_mark,Some(addr))?;
                    client.h3(sock,addr).await
                };
                match route.proto.as_str() {
                    "h3"=>return Ok((h3().await?,Vec::new())),
                    "auto"=>if let Some(probe)=route.trial() {
                        let ready=timeout(Duration::from_millis(2200),h3()).await.ok().and_then(Result::ok);
                        route.finish(&probe,ready.is_some());
                        if let Some(pending)=ready { return Ok((pending,Vec::new())) }
                    },
                    "h2"=>{},
                    _=>anyhow::bail!("unsupported CDN protocol"),
                }
                anyhow::ensure!(stamp==quic_dial::epoch(),"uplink changed during CDN setup");
                let stream=self.tcp_peer(sess,resolver,connector,addr).await?;
                Ok((client.h2(stream.io).await?,stream.chain))
            });
            let ((pending,chain),peer)=if route.proto=="h3" {
                timeout(Duration::from_secs(14),setup).await??
            } else {
                setup.await?
            };
            // Authentication is committed once, outside the retry boundary.
            let io=pending.authenticate(&client.key).await?;
            anyhow::ensure!(stamp==quic_dial::epoch(),"uplink changed during CDN authentication");
            crate::app::dns::sb::peer_ready(stamp,self.name(),peer);
            let stream:AnyStream=Box::new(SendHeader::new(VlessStream::new(
                Box::new(io),&self.opts.uuid,&sess.destination,udp,None)?));
            Ok::<ConnectedStream,anyhow::Error>(Connected::via(stream,self.name(),chain))
        };
        timeout(Duration::from_secs(20),dial).await
            .map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"SB-XHTTP CDN dial deadline"))?
            .map_err(|e|io::Error::other(format!("SB-XHTTP CDN: {e:#}")))
    }
}
