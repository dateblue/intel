//! Physical uplink check for a new node handshake. The virtual
//! tunnel can have a working IPv6 route even on a strictly IPv4 network.
//! Never infer loss of connectivity from a cached mask or a failed OS call.
use std::net::{IpAddr, Ipv6Addr};

// We are choosing a source for a public VPS. Do not treat a private
// prefix, Teredo, 6to4, documentation or a benchmark as a native uplink.
fn public_v6(addr: Ipv6Addr) -> bool {
    let [hi, lo, third, ..] = addr.segments();
    (hi & 0xe000) == 0x2000
        && !matches!(
            (hi, lo),
            (0x2001, 0 | 0xdb8) | (0x2002 | 0x3ffe, _) | (0x3fff, 0..=0xfff)
        )
        && !(hi == 0x2001 && lo == 2 && third == 0)
}

pub(crate) fn only_v4(
    sources: impl IntoIterator<Item = (u32, IpAddr)>,
    receiving_tun: impl Fn(u32) -> bool,
) -> bool {
    let mut four = false;
    for (index, ip) in sources {
        if receiving_tun(index) || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        match ip {
            IpAddr::V4(a) if !a.is_link_local() && !a.is_broadcast() => four = true,
            IpAddr::V6(a) if public_v6(a) => return false,
            _ => {}
        }
    }
    four
}

pub(crate) fn effective<'a>(policy: &'a str, host: &str, probe: impl FnOnce() -> bool) -> &'a str {
    let name = host.trim_end_matches('.');
    if matches!(policy, "prefer_ipv6" | "auto")
        && !name.eq_ignore_ascii_case("localhost")
        && !name.to_ascii_lowercase().ends_with(".localhost")
        && !name.to_ascii_lowercase().ends_with(".local")
        && probe()
    {
        "ipv4_only"
    } else {
        policy
    }
}

#[cfg(windows)]
pub(crate) fn probe(receiving_tun: impl Fn(u32) -> bool) -> bool {
    use windows::Win32::{
        NetworkManagement::IpHelper::{
            FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable,
            MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
            MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IpDadStateDeprecated, IpDadStatePreferred,
        },
    };
    struct Routes(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Routes {
        fn drop(&mut self) {
            // SAFETY: owned successful GetIpForwardTable2 snapshot.
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
    let mut routes = std::ptr::null_mut();
    // SAFETY: the out pointer lives until the Routes guard assumes ownership.
    if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut routes) }.is_err() || routes.is_null() {
        return false;
    }
    let guard = Routes(routes);
    // SAFETY: the snapshot contains NumEntries rows and remains owned here.
    let routes = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*guard.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*guard.0).NumEntries as usize,
        )
    };
    let defaults: Vec<_> = routes
        .iter()
        .filter(|r| r.ValidLifetime != 0 && r.DestinationPrefix.PrefixLength == 0)
        // SAFETY: si_family is the shared discriminator of SOCKADDR_INET.
        .map(|r| {
            (r.InterfaceIndex, unsafe {
                r.DestinationPrefix.Prefix.si_family
            })
        })
        .collect();
    struct Table(*mut MIB_UNICASTIPADDRESS_TABLE);
    impl Drop for Table {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a successful IP Helper query.
            unsafe { FreeMibTable(self.0.cast()) }
        }
    }
    let mut ptr = std::ptr::null_mut();
    // SAFETY: IP Helper fills the out pointer. The RAII guard owns a non-null result.
    if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut ptr) }.is_err() || ptr.is_null() {
        return false;
    }
    let table = Table(ptr);
    // SAFETY: the variable-size array has NumEntries elements, all valid
    // until the guard releases the snapshot after iteration.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.0).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table.0).NumEntries as usize,
        )
    };
    only_v4(
        rows.iter().filter_map(|row| {
            if row.SkipAsSource
                || row.ValidLifetime == 0
                || receiving_tun(row.InterfaceIndex)
                || (row.DadState != IpDadStatePreferred && row.DadState != IpDadStateDeprecated)
            {
                return None;
            }
            // SAFETY: select the SOCKADDR_INET union member by its address family.
            let ip = unsafe {
                match row.Address.si_family {
                    AF_INET => IpAddr::V4(row.Address.Ipv4.sin_addr.into()),
                    AF_INET6 => IpAddr::V6(row.Address.Ipv6.sin6_addr.into()),
                    _ => return None,
                }
            };
            if let IpAddr::V6(v6) = ip
                && !public_v6(v6)
            {
                return None;
            }
            let family = if ip.is_ipv6() { AF_INET6 } else { AF_INET };
            if !defaults.contains(&(row.InterfaceIndex, family)) {
                return None;
            }
            let mut iface = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceIndex: row.InterfaceIndex,
                ..Default::default()
            };
            // SAFETY: a live row with the interface index and IP family.
            // An uncertain IPv6 source keeps the normal fallback policy.
            let connected = if unsafe { GetIpInterfaceEntry(&mut iface) }.is_ok() {
                iface.Connected
            } else {
                ip.is_ipv6()
            };
            connected.then_some((row.InterfaceIndex, ip))
        }),
        |_| false,
    )
}
