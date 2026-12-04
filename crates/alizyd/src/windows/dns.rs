//! Per-interface DNS on the tunnel (`SetInterfaceDnsSettings`, Windows 10
//! 2004+). Settings live on the tunnel adapter only, so tearing the adapter
//! down removes them; [`revert`] clears them explicitly anyway. Leaks through
//! other interfaces are stopped by the WFP DNS rules, not here.

use super::iface::{guid_of, win_err};
use alizy_core::routing::DnsPlan;
use std::net::IpAddr;
use windows::core::PWSTR;
use windows::Win32::NetworkManagement::IpHelper::{
    SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set(luid: u64, v6: bool, servers: &[IpAddr], search: &[String]) -> Result<(), String> {
    let guid = guid_of(luid).ok_or("tunnel interface has no GUID")?;
    let list: Vec<String> = servers
        .iter()
        .filter(|ip| ip.is_ipv6() == v6)
        .map(ToString::to_string)
        .collect();
    let mut ns = wide(&list.join(","));
    let mut sl = wide(&search.join(","));
    let mut flags = u64::from(DNS_SETTING_NAMESERVER);
    if v6 {
        flags |= u64::from(DNS_SETTING_IPV6);
    } else {
        // The search list is per interface, not per family: set it once.
        flags |= u64::from(DNS_SETTING_SEARCHLIST);
    }
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: flags,
        NameServer: PWSTR(ns.as_mut_ptr()),
        SearchList: PWSTR(sl.as_mut_ptr()),
        ..Default::default()
    };
    win_err(
        unsafe { SetInterfaceDnsSettings(guid, &settings) },
        "SetInterfaceDnsSettings",
    )
}

pub fn apply(luid: u64, plan: &DnsPlan) -> Result<(), String> {
    if plan.servers.is_empty() {
        return Ok(());
    }
    set(luid, false, &plan.servers, &plan.search)?;
    if plan.servers.iter().any(IpAddr::is_ipv6) {
        set(luid, true, &plan.servers, &plan.search)?;
    }
    Ok(())
}

pub fn revert(luid: u64) -> Result<(), String> {
    set(luid, false, &[], &[])?;
    set(luid, true, &[], &[])
}
