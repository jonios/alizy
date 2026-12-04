//! Interface identity (alias → LUID → index/GUID), socket-address
//! conversion and per-interface IP settings through the IP Helper API.

use alizy_core::routing::Uplink;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::core::{GUID, HSTRING};
use windows::Win32::Foundation::{NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET,
};

pub(crate) fn win_err(rc: WIN32_ERROR, what: &str) -> Result<(), String> {
    if rc == NO_ERROR {
        Ok(())
    } else {
        Err(format!(
            "{what} failed: {}",
            windows::core::Error::from(rc.to_hresult()).message()
        ))
    }
}

pub fn luid(v: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: v }
}

pub fn luid_by_alias(alias: &str) -> Option<u64> {
    let mut l = NET_LUID_LH::default();
    let rc = unsafe { ConvertInterfaceAliasToLuid(&HSTRING::from(alias), &mut l) };
    (rc == NO_ERROR).then_some(unsafe { l.Value })
}

pub fn index_of(l: u64) -> Option<u32> {
    let mut i = 0u32;
    let rc = unsafe { ConvertInterfaceLuidToIndex(&luid(l), &mut i) };
    (rc == NO_ERROR && i != 0).then_some(i)
}

pub fn guid_of(l: u64) -> Option<GUID> {
    let mut g = GUID::zeroed();
    let rc = unsafe { ConvertInterfaceLuidToGuid(&luid(l), &mut g) };
    (rc == NO_ERROR).then_some(g)
}

pub fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(a) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(a.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(a) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: a.octets() },
                },
                ..Default::default()
            },
        },
    }
}

pub fn ip_of(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match sa.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn family(v6: bool) -> ADDRESS_FAMILY {
    if v6 {
        AF_INET6
    } else {
        AF_INET
    }
}

/// Every row of the routing table of `fam` (AF_UNSPEC for both).
pub fn routes(fam: ADDRESS_FAMILY) -> Vec<MIB_IPFORWARD_ROW2> {
    let mut t: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(fam, &mut t) } != NO_ERROR || t.is_null() {
        return Vec::new();
    }
    let rows = unsafe {
        let n = (*t).NumEntries as usize;
        std::slice::from_raw_parts((*t).Table.as_ptr(), n).to_vec()
    };
    unsafe { FreeMibTable(t as *const _) };
    rows
}

fn interface_metric(l: u64, v6: bool) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family(v6);
    row.InterfaceLuid = luid(l);
    (unsafe { GetIpInterfaceEntry(&mut row) } == NO_ERROR).then_some(row.Metric)
}

/// The best default route of one family that is not on `exclude` (the
/// tunnel): lowest route metric + interface metric, as Windows would pick it.
pub fn best_uplink(v6: bool, exclude: Option<u64>) -> Option<Uplink> {
    routes(family(v6))
        .into_iter()
        .filter(|r| r.DestinationPrefix.PrefixLength == 0)
        .filter(|r| Some(unsafe { r.InterfaceLuid.Value }) != exclude)
        .filter_map(|r| {
            let l = unsafe { r.InterfaceLuid.Value };
            let total = r.Metric.saturating_add(interface_metric(l, v6)?);
            let hop = ip_of(&r.NextHop)?;
            Some((total, Uplink { luid: l, next_hop: hop }))
        })
        .min_by_key(|(m, _)| *m)
        .map(|(_, u)| u)
}

/// Assign addresses, MTU and a low interface metric (so the tunnel's DNS
/// and routes are preferred) to a freshly created tunnel interface.
pub fn configure(l: u64, addrs: &[ipnet::IpNet], mtu: u16, metric: u32) -> Result<(), String> {
    for a in addrs {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = luid(l);
        row.Address = sockaddr(a.addr());
        row.OnLinkPrefixLength = a.prefix_len();
        row.DadState = windows::Win32::Networking::WinSock::IpDadStatePreferred;
        let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
        // ERROR_OBJECT_ALREADY_EXISTS (reconnect onto a kept adapter).
        if rc.0 != 5010 {
            win_err(rc, &format!("adding address {a}"))?;
        }
    }
    for v6 in [false, true] {
        let mut row = MIB_IPINTERFACE_ROW::default();
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family(v6);
        row.InterfaceLuid = luid(l);
        if unsafe { GetIpInterfaceEntry(&mut row) } != NO_ERROR {
            continue; // family not bound to this interface
        }
        row.NlMtu = u32::from(mtu);
        row.UseAutomaticMetric = false;
        row.Metric = metric;
        // SitePrefixLength must be 0 for IPv4 or SetIpInterfaceEntry fails.
        if !v6 {
            row.SitePrefixLength = 0;
        }
        win_err(unsafe { SetIpInterfaceEntry(&mut row) }, "setting interface MTU/metric")?;
    }
    Ok(())
}

/// `GetBestRoute2` for the route test: "via <hop> dev <index> metric <m>".
pub fn best_route_text(dst: IpAddr) -> Option<String> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut src = SOCKADDR_INET::default();
    let rc = unsafe { GetBestRoute2(None, 0, None, &sockaddr(dst), 0, &mut row, &mut src) };
    if rc != NO_ERROR {
        return None;
    }
    let hop = ip_of(&row.NextHop).filter(|h| !h.is_unspecified());
    let src = ip_of(&src).map(|s| format!(" src {s}")).unwrap_or_default();
    Some(match hop {
        Some(h) => format!("{dst} via {h} dev {} metric {}{src}", row.InterfaceIndex, row.Metric),
        None => format!("{dst} dev {} metric {}{src}", row.InterfaceIndex, row.Metric),
    })
}

pub const ANY_FAMILY: ADDRESS_FAMILY = AF_UNSPEC;

/// IPv4 addresses other devices on the LAN can reach this machine on: up,
/// non-loopback, non-link-local, not Alizy's tunnel and not a virtual switch
/// (Hyper-V / WSL `vEthernet`).
pub fn lan_addresses(own_iface: &str) -> Vec<IpAddr> {
    let own = luid_by_alias(own_iface);
    let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    if unsafe { GetUnicastIpAddressTable(AF_INET, &mut t) } != NO_ERROR || t.is_null() {
        return Vec::new();
    }
    let rows = unsafe { std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize).to_vec() };
    unsafe { FreeMibTable(t as *const _) };
    let mut out: Vec<IpAddr> = rows
        .iter()
        .filter(|r| Some(unsafe { r.InterfaceLuid.Value }) != own)
        .filter(|r| {
            let mut ifr = MIB_IF_ROW2 {
                InterfaceLuid: r.InterfaceLuid,
                ..Default::default()
            };
            (unsafe { GetIfEntry2(&mut ifr) }) == NO_ERROR
                && ifr.OperStatus == windows::Win32::NetworkManagement::Ndis::IfOperStatusUp
                && !String::from_utf16_lossy(&ifr.Alias)
                    .trim_end_matches('\0')
                    .starts_with("vEthernet")
        })
        .filter_map(|r| ip_of(&r.Address))
        .filter(|ip| !ip.is_loopback() && !matches!(ip, IpAddr::V4(v) if v.is_link_local()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// DNS servers of the interfaces that are up, ordered by IPv4 interface
/// metric (what Windows tries first), without the IPv6 site-local
/// placeholders (`fec0:0:0:ffff::1..3`) Windows lists when none are set.
pub fn dns_servers() -> Vec<IpAddr> {
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size = 16 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..3 {
        buf = vec![0u64; size as usize / 8 + 1];
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(buf.as_mut_ptr().cast()),
                &mut size,
            )
        };
        match rc {
            0 => break,
            111 => continue, // ERROR_BUFFER_OVERFLOW: `size` now holds the need
            _ => return Vec::new(),
        }
    }
    let mut found: Vec<(u32, IpAddr)> = Vec::new();
    let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !a.is_null() {
        let ad = unsafe { &*a };
        if ad.OperStatus == IfOperStatusUp {
            let mut d = ad.FirstDnsServerAddress;
            while !d.is_null() {
                let ds = unsafe { &*d };
                let sa = ds.Address.lpSockaddr as *const SOCKADDR_INET;
                if !sa.is_null() {
                    if let Some(ip) = ip_of(unsafe { &*sa }) {
                        let placeholder = matches!(ip, IpAddr::V6(v) if v.segments()[..4] == [0xfec0, 0, 0, 0xffff]);
                        if !placeholder && !ip.is_unspecified() {
                            found.push((ad.Ipv4Metric, ip));
                        }
                    }
                }
                d = ds.Next;
            }
        }
        a = ad.Next;
    }
    found.sort_by_key(|(m, _)| *m);
    let mut out: Vec<IpAddr> = Vec::new();
    for (_, ip) in found {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}
