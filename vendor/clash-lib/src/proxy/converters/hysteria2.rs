use crate::{
    config::internal::proxy::{Hysteria2Obfs, OutboundHysteria2},
    proxy::hysteria2::{self, Handler, HystOption, SalamanderObfs},
    session::SocksAddr,
};
pub use super::hy2_ports::PortGenerator;

impl TryFrom<OutboundHysteria2> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundHysteria2) -> Result<Self, Self::Error> {
        let addr = SocksAddr::try_from((value.server, value.port))?;

        let obfs = if let Some(config) = value.gecko {
            if value.obfs.is_some() || value.obfs_password.is_some() {
                return Err(crate::Error::InvalidConfig("conflicting HY2 obfs".into()));
            }
            Some(hysteria2::Obfs::Gecko(config))
        } else {
            match (value.obfs, value.obfs_password.as_ref()) {
                (Some(obfs), Some(passwd)) => match obfs {
                    Hysteria2Obfs::Salamander => {
                        Some(hysteria2::Obfs::Salamander(SalamanderObfs {
                            key: passwd.to_owned().into(),
                        }))
                    }
                },
                (Some(_), None) => {
                    return Err(crate::Error::InvalidConfig(
                        "hysteria2 found obfs enable, but obfs password is none"
                            .to_owned(),
                    ));
                }
                _ => None,
            }
        };

        let ports_gen = if let Some(ports) = value.ports {
            Some(
                PortGenerator::new(value.port)
                    .parse_ports_str(&ports)
                    .map_err(|e| {
                        crate::Error::InvalidConfig(format!(
                            "hysteria2 parse ports error: {e:?}, ports: {ports:?}"
                        ))
                    })?,
            )
        } else {
            None
        };
        let hop_interval = value.hop_interval.map(std::time::Duration::from_secs);
        let opts = HystOption {
            name: value.name,
            sni: value
                .sni
                .filter(|sni| !sni.is_empty())
                .unwrap_or_else(|| addr.host()),
            addr,
            alpn: value.alpn.unwrap_or_default(),
            ca: value.ca.map(|s| s.into()),
            fingerprint: value.fingerprint,
            skip_cert_verify: value.skip_cert_verify,
            passwd: value.password,
            ports: ports_gen,
            hop_interval,
            hop_interval_max: value.hop_interval_max.map(std::time::Duration::from_secs),
            obfs,
            up_down: (value.up.map(|x| x.0), value.down.map(|x| x.0)),
            ca_str: value.ca_str,
            cwnd: value.cwnd,
            udp_mtu: value.udp_mtu,
            disable_mtu_discovery: value.disable_mtu_discovery.unwrap_or(false),
            tls_cert: value.tls_cert,
            tls_key: value.tls_key,
        };

        Ok(Handler::new(opts)?)
    }
}

#[test]
fn test_port_gen() {
    let p = PortGenerator::new(1000).parse_ports_str("").unwrap();
    let p = p.parse_ports_str("1001,1002,1003, 5000-5001").unwrap();

    let all = p.all_ports();
    assert_eq!(all, vec![1000, 1001, 1002, 1003, 5000, 5001]);

    for _ in 0..100 {
        let port = p.get();
        assert!(all.contains(&port));
    }
}
