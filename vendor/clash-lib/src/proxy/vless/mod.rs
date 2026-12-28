// SB-Rust R1: adapted from clash-rs 0.13.0. See THIRD_PARTY.md.
use self::{stream::VlessStream, vision::new_vision_stream};
use super::{
    AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions,
    OutboundHandler, OutboundType, PlainProxyAPIResponse,
    transport::TransportLayer,
    utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector},
};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::io::SendHeader,
    impl_default_connector,
    proxy::{
        Connected, ConnectedDatagram, ConnectedStream,
        datagram::{EmptyPacket, FramedDatagram, LengthPacketCodec},
    },
    session::Session,
};
use async_trait::async_trait;
use erased_serde::Serialize as ErasedSerialize;
use std::{collections::HashMap, io, sync::Arc};
use tracing::debug;

mod cdn;
mod fec;
mod xmux;
mod stream;
mod vision;
pub mod sb_vision;

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub udp: bool,
    pub transport: Option<TransportLayer>,
    pub tls: Option<TransportLayer>,
    pub flow: Option<String>,
}

pub struct Handler {
    opts: Arc<HandlerOptions>,
    cdn: Option<Box<cdn::Route>>,
    direct_peers: crate::proxy::utils::peer::DirectPeers,
    mux: xmux::Pool,
    udp_mux: xmux::Pool,
    connector: std::sync::OnceLock<Arc<dyn RemoteConnector>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vless")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl_default_connector!(Handler);

impl crate::proxy::ProxyStream for sb_h2::Stream {}
impl Handler {
    async fn open(&self,sess:&Session,resolver:ThreadSafeDNSResolver,connector:&dyn RemoteConnector,udp:bool)->io::Result<ConnectedStream>{
        if let Some(route)=self.cdn.as_deref() {
            return self.open_cdn(route,sess,resolver,connector,udp).await;
        }
        let connect=async {
            use crate::proxy::utils::{peer,quic_dial};
            let host=&self.opts.server;
            if !matches!(self.opts.transport.as_ref(),Some(TransportLayer::Xhttp(x)) if x.mode=="sb-direct") {
                let connected=connector.connect_stream(resolver,host,self.opts.port,sess.iface.as_ref(),sess.so_mark).await?;
                return self.wrap_peer(connected,sess,udp,None).await;
            }
            if let Some(TransportLayer::Xhttp(x)) = self.opts.transport.as_ref()
                && x.xmux {
                return self.open_mux(x, sess, &resolver, connector, udp).await;
            }
            let stamp=quic_dial::epoch();
            // Include the full transport handshake in one family attempt.
            // SendHeader remains lazy. No target bytes are replayed on failure.
            let resolver=&resolver;
            let (mut stream,selected)=peer::dial_xhttp(resolver,self.name(),host,self.opts.port,&self.direct_peers,|addr| async move {
                let started=std::time::Instant::now();
                let connected=self.tcp_peer(sess,resolver,connector,addr).await?;
                Ok(self.wrap_peer(connected,sess,udp,Some((addr,started))).await?)
            }).await.map_err(io::Error::other)?;
            if stamp!=quic_dial::epoch() {
                return Err(io::Error::new(io::ErrorKind::Interrupted,"uplink changed during SB-XHTTP handshake"));
            }
            if !udp && matches!(self.opts.transport.as_ref(), Some(TransportLayer::Xhttp(x)) if x.fec) {
                // Pin the group to one authenticated endpoint. No additional
                // destination connection is made during family selection.
                let extra = || async {
                    let started = std::time::Instant::now();
                    let conn = self.tcp_peer(sess, resolver, connector, selected).await?;
                    self.wrap_peer(conn, sess, false, Some((selected, started))).await
                };
                let (a, b) = tokio::try_join!(extra(), extra())?;
                if stamp != quic_dial::epoch() {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "uplink changed during SB-FEC setup"));
                }
                stream.io = fec::client([stream.io, a.io, b.io]).await?;
            }
            crate::app::dns::sb::peer_ready(stamp,self.name(),selected);
            Ok(stream)
        };
        tokio::time::timeout(sb_h2::DIAL,connect).await.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"SB-XHTTP dial deadline"))?
    }
    async fn wrap_peer(&self, connected:ConnectedStream, sess:&Session, udp:bool, path:Option<(std::net::SocketAddr,std::time::Instant)>)->io::Result<ConnectedStream>{
        let Connected{io:stream,chain,..}=connected;
        let s=self.inner_proxy_stream(stream,sess,udp,path).await?;
        Ok(Connected::via(s,self.name(),chain))
    }
    async fn tcp_peer(&self, sess:&Session, resolver:&ThreadSafeDNSResolver, connector:&dyn RemoteConnector,
        addr:std::net::SocketAddr)->io::Result<ConnectedStream> {
        let ip=addr.ip().to_string();
        connector.connect_stream(resolver.clone(),&ip,addr.port(),sess.iface.as_ref(),sess.so_mark).await
    }
    pub fn new(opts: HandlerOptions) -> Self {
        Self::from_shared(Arc::new(opts))
    }
    fn from_shared(opts: Arc<HandlerOptions>)->Self {
        Self {
            opts,
            cdn: None,
            direct_peers: Default::default(),
            mux: Default::default(),
            udp_mux: Default::default(),
            connector: Default::default(),
        }
    }

    async fn inner_proxy_stream(
        &self,
        s: AnyStream,
        sess: &Session,
        is_udp: bool,
        path: Option<(std::net::SocketAddr,std::time::Instant)>,
    ) -> io::Result<AnyStream> {
        // An Xray server rejects UDP on the Vision flow outright
        // (`proxy/vless/inbound/inbound.go`: "xtls-rprx-vision doesn't support
        // UDP"), so datagram sessions carry no flow and no Vision framing.
        let use_vision =
            !is_udp && self.opts.flow.as_deref() == Some("xtls-rprx-vision");

        // Only Vision can trigger a splice; everything else takes the plain
        // TLS path so it doesn't pay for per-record reads in `RecordReads`.
        if let Some(TransportLayer::Xhttp(x))=self.opts.transport.as_ref()
            && x.mode=="sb-direct"
        {
            let Some(TransportLayer::Reality(tls))=self.opts.tls.as_ref() else{
                return Err(io::Error::other("SB-XHTTP requires REALITY"))
            };
            let tls=tls.sb_h2(s).await?;
            let (peer, started) = path.ok_or_else(|| io::Error::other("missing SB-XHTTP peer"))?;
            let hint = x.hint.for_peer(peer, started.elapsed());
            let vision = self.opts.flow.as_deref() == Some(sb_vision::FLOW);
            let (io, cert) = sb_h2::dial_profile(
                tls, &x.host, x.path.as_str(), x.window, x.fast, &hint, vision, x.fec && !is_udp,
            ).await?;
            if vision {
                let cert = cert.ok_or_else(|| io::Error::other("missing Vision certificate"))?;
                return sb_vision::client(io, cert, &self.opts.uuid, &sess.destination, is_udp).await;
            }
            return Ok(Box::new(SendHeader::new(VlessStream::new(Box::new(io),&self.opts.uuid,&sess.destination,is_udp,None)?)));
        }
        let (s, vision_opts) = match self.opts.tls.as_ref() {
            Some(tls) if use_vision => tls.wrap_spliced(s).await?,
            Some(tls) => (tls.wrap(s).await?, None),
            None => (s, None),
        };

        let s = if let Some(transport) = self.opts.transport.as_ref() {
            transport.wrap(s).await?
        } else {
            s
        };

        let vless_stream = SendHeader::new(VlessStream::new(
            s,
            &self.opts.uuid,
            &sess.destination,
            is_udp,
            if use_vision {
                self.opts.flow.clone()
            } else {
                None
            },
        )?);

        if use_vision {
            Ok(Box::new(new_vision_stream(
                Box::new(vless_stream),
                self.opts.uuid.clone(),
                vision_opts,
            )?))
        } else {
            Ok(Box::new(vless_stream))
        }
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Vless
    }

    async fn support_udp(&self) -> bool {
        self.opts.udp
    }

    fn single_udp_destination(&self) -> bool {
        true
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        let dialer = self.connector.get().cloned();

        if let Some(dialer) = dialer.as_ref() {
            debug!("{:?} is connecting via {:?}", self, dialer);
        }

        self.connect_stream_with_connector(
            sess,
            resolver,
            dialer
                .as_ref()
                .unwrap_or(&GLOBAL_DIRECT_CONNECTOR.clone())
                .as_ref(),
        )
        .await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedDatagram> {
        let dialer = self.connector.get().cloned();

        if let Some(dialer) = dialer.as_ref() {
            debug!("{:?} is connecting via {:?}", self, dialer);
        }

        self.connect_datagram_with_connector(
            sess,
            resolver,
            dialer
                .as_ref()
                .unwrap_or(&GLOBAL_DIRECT_CONNECTOR.clone())
                .as_ref(),
        )
        .await
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::All
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        self.open(sess,resolver,connector,false).await
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedDatagram> {
        let Connected{io:stream,chain,carrier_len}=self.open(sess,resolver,connector,true).await?;
        let d = FramedDatagram::new(
            stream,
            LengthPacketCodec::new(sess.destination.clone(), EmptyPacket::Skip),
            "vless",
        );

        Ok(Connected { io: Box::new(d), chain,carrier_len })
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        if self.opts.flow.as_deref() == Some(sb_vision::FLOW) {
            m.insert("flow".to_owned(), Box::new(sb_vision::FLOW.to_owned()) as _);
            if matches!(&self.opts.transport, Some(TransportLayer::Xhttp(x)) if x.mode == "sb-direct") {
                m.insert("vision_inner_tls".to_owned(), Box::new(true) as _);
            }
        }
        if self.opts.tls.is_some() {
            m.insert("tls".to_owned(), Box::new(true) as _);
        }
        m
    }
}

#[cfg(all(test, docker_test))]
mod tests {
    use crate::common::tls_fingerprint::ClientFingerprint;
    use std::{collections::HashMap, io::Write};

    use super::*;
    use crate::{
        proxy::{
            transport::{
                RealityClient, TLSOptions, TlsClient, Transport, TransportLayer,
                WsClient, XhttpClient,
            },
            utils::test_utils::{
                Suite,
                docker_utils::{
                    config_helper::test_config_base_dir,
                    consts::*,
                    docker_runner::{
                        DockerTestRunner, DockerTestRunnerBuilder, RunAndCleanup,
                        alloc_docker_port,
                    },
                },
                run_test_suites_and_cleanup,
            },
        },
        tests::initialize,
    };

    const VLESS_WS_TLS_SERVER_CONFIG: &str = r#"{
    "log": {
        "loglevel": "debug"
    },
    "inbounds": [
        {
            "port": 8443,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "level": 0,
                        "email": "love@v2fly.org"
                    }
                ],
                "decryption": "none",
                "fallbacks": [
                    {
                        "dest": 80
                    },
                    {
                        "path": "/websocket",
                        "dest": 1234,
                        "xver": 1
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "alpn": [
                        "http/1.1"
                    ],
                    "certificates": [
                        {
                            "certificateFile": "/etc/ssl/v2ray/fullchain.pem",
                            "keyFile": "/etc/ssl/v2ray/privkey.pem"
                        }
                    ]
                }
            }
        },
        {
            "port": 1234,
            "listen": "127.0.0.1",
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "level": 0,
                        "email": "love@v2fly.org"
                    }
                ],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "ws",
                "security": "none",
                "wsSettings": {
                    "acceptProxyProtocol": true,
                    "path": "/websocket"
                }
            }
        }
    ],
    "outbounds": [
        {
            "protocol": "freedom"
        }
    ]
}"#;

    fn tls_client(alpn: Option<Vec<String>>) -> Option<TransportLayer> {
        Some(TransportLayer::Tls(
            TlsClient::new(TLSOptions {
                skip_cert_verify: true,
                sni: "example.org".to_owned(),
                alpn: alpn.unwrap_or_default(),
                ..Default::default()
            })
            .expect("failed to create TLS client"),
        ))
    }

    async fn get_ws_runner(host_port: u16) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");

        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(VLESS_WS_TLS_SERVER_CONFIG.as_bytes())?;

        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_VLESS)
            .host_port(host_port, 8443)
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/v2ray/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .build()
            .await;
        drop(tmp);
        result
    }

    #[tokio::test]
    async fn test_vless_ws() -> anyhow::Result<()> {
        initialize();
        let span = tracing::info_span!("test_vless_ws");
        let _enter = span.enter();
        let host_port = alloc_docker_port();
        let ws_client = WsClient::new(
            "".to_owned(),
            8443,
            "/websocket".to_owned(),
            [("Host".to_owned(), "example.org".to_owned())]
                .into_iter()
                .collect::<HashMap<_, _>>(),
            None,
            0,
            "".to_owned(),
        );
        let runner = get_ws_runner(host_port).await?;
        let opts = HandlerOptions {
            name: "test-vless-ws".into(),
            common_opts: Default::default(),
            server: runner.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: 8443,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            udp: true,
            tls: tls_client(None),
            transport: Some(TransportLayer::Ws(ws_client)),
            flow: None,
        };
        let handler = Arc::new(Handler::new(opts));

        run_test_suites_and_cleanup(handler, runner, Suite::all()).await
    }

    const VLESS_XHTTP_SERVER_CONFIG: &str = r#"{
    "log": {
        "loglevel": "debug"
    },
    "inbounds": [
        {
            "port": 10002,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "level": 0
                    }
                ],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "alpn": [
                        "h2"
                    ],
                    "certificates": [
                        {
                            "certificateFile": "/etc/ssl/v2ray/fullchain.pem",
                            "keyFile": "/etc/ssl/v2ray/privkey.pem"
                        }
                    ]
                },
                "xhttpSettings": {
                    "path": "/xhttp/",
                    "host": "example.org",
                    "mode": "auto"
                }
            }
        }
    ],
    "outbounds": [
        {
            "protocol": "freedom",
            "settings": {
                "finalRules": [{ "action": "allow" }]
            }
        }
    ]
}"#;

    async fn get_xray_runner(
        config: &str,
        host_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let test_config_dir = test_config_base_dir();
        let cert = test_config_dir.join("certs/example.org.pem");
        let key = test_config_dir.join("certs/example.org-key.pem");

        let mut tmp = tempfile::NamedTempFile::new()?;
        tmp.write_all(config.as_bytes())?;

        let result = DockerTestRunnerBuilder::new()
            .image(IMAGE_XRAY)
            .host_port(host_port, 10002)
            .mounts(&[
                (tmp.path().to_str().unwrap(), "/etc/xray/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .build()
            .await;
        drop(tmp);
        result
    }

    #[tokio::test]
    async fn test_vless_xhttp() -> anyhow::Result<()> {
        initialize();
        let span = tracing::info_span!("test_vless_xhttp");
        let _enter = span.enter();
        let host_port = alloc_docker_port();
        let xhttp_client = XhttpClient::new(
            "example.org".to_owned(),
            "/xhttp/".try_into()?,
            "auto".to_owned(),
            HashMap::new(),
            None,
        );
        let runner = get_xray_runner(VLESS_XHTTP_SERVER_CONFIG, host_port).await?;
        let opts = HandlerOptions {
            name: "test-vless-xhttp".into(),
            common_opts: Default::default(),
            server: runner.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: 10002,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            udp: true,
            tls: tls_client(Some(vec!["h2".to_owned()])),
            transport: Some(TransportLayer::Xhttp(xhttp_client)),
            flow: None,
        };
        let handler = Arc::new(Handler::new(opts));

        run_test_suites_and_cleanup(handler, runner, Suite::all()).await
    }

    /// The second inbound is the site that the server borrows its handshake
    /// from.
    const VLESS_REALITY_SERVER_CONFIG: &str = r#"{
    "log": {
        "loglevel": "debug"
    },
    "inbounds": [
        {
            "port": 10002,
            "protocol": "vless",
            "settings": {
                "clients": [
                    {
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811"
                    }
                ],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": true,
                    "dest": "127.0.0.1:8444",
                    "serverNames": ["example.org"],
                    "privateKey": "CLheGKiHHrFS7BmMTxgRvQsgD8Zow2wbFUjE384OL1k",
                    "shortIds": ["0123456789abcdef"]
                }
            }
        },
        {
            "listen": "127.0.0.1",
            "port": 8444,
            "protocol": "vless",
            "settings": {
                "clients": [],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [
                        {
                            "certificateFile": "/etc/ssl/v2ray/fullchain.pem",
                            "keyFile": "/etc/ssl/v2ray/privkey.pem"
                        }
                    ]
                }
            }
        }
    ],
    "outbounds": [
        {
            "protocol": "freedom",
            "settings": {
                "finalRules": [{ "action": "allow" }]
            }
        }
    ]
}"#;

    #[tokio::test]
    async fn test_vless_reality() -> anyhow::Result<()> {
        run_reality_test(None).await
    }

    #[tokio::test]
    async fn test_vless_reality_client_fingerprint() -> anyhow::Result<()> {
        run_reality_test(Some(ClientFingerprint::Chrome)).await
    }

    async fn run_reality_test(
        client_fingerprint: Option<ClientFingerprint>,
    ) -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        let runner = get_xray_runner(VLESS_REALITY_SERVER_CONFIG, host_port).await?;
        let mut public_key = [0; 32];
        hex::decode_to_slice(
            "30e4e38c5bc6dc661d3cfd853c02e8d74bee5269ae49fb12d857807e1703114b",
            &mut public_key,
        )?;
        let reality = RealityClient::new(
            "example.org".to_owned(),
            public_key,
            hex::decode("0123456789abcdef")?,
            client_fingerprint,
        );
        let handler = Arc::new(Handler::new(HandlerOptions {
            name: "test-vless-reality".into(),
            common_opts: Default::default(),
            server: runner.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: 10002,
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
            udp: true,
            tls: Some(TransportLayer::Reality(reality)),
            transport: None,
            flow: None,
        }));

        run_test_suites_and_cleanup(handler, runner, Suite::all()).await
    }

    /// With a wrong public key the server cannot authenticate us and hands the
    /// handshake to the cover site. The client must fail instead of sending
    /// the VLESS request there.
    #[tokio::test]
    async fn test_vless_reality_wrong_public_key() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        let runner = get_xray_runner(VLESS_REALITY_SERVER_CONFIG, host_port).await?;
        runner
            .wait_for_log("started", std::time::Duration::from_secs(10))
            .await?;
        let server = runner.container_ip().unwrap_or(LOCAL_ADDR.to_owned());
        let reality = RealityClient::new(
            "example.org".to_owned(),
            [0x42; 32],
            hex::decode("0123456789abcdef")?,
            None,
        );

        runner
            .run_and_cleanup(async move {
                let stream =
                    tokio::net::TcpStream::connect((server.as_str(), 10002)).await?;
                let err = match reality.proxy_stream(Box::new(stream)).await {
                    Ok(_) => {
                        anyhow::bail!("handshake with the cover site succeeded")
                    }
                    Err(e) => e,
                };
                anyhow::ensure!(
                    err.to_string().contains("Reality authentication failed"),
                    "unexpected error: {err}"
                );
                Ok(())
            })
            .await
    }
}
