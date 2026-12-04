//! Windows Defender Firewall inbound rules for the LAN proxy. WFP permits in
//! Alizy's sublayer do not override Defender's default inbound block, so
//! while LAN sharing is on the service adds allow rules scoped to
//! alizyd.exe, the proxy's ports and the local subnet. All of them share one
//! rule name, so they are found and removed by name (also on uninstall).

use windows::core::BSTR;
use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};

pub const RULE_NAME: &str = "Alizy LAN proxy";
const GROUP: &str = "Alizy";

/// COM for this (blocking-pool) thread.
struct Com;

impl Com {
    fn init() -> Self {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        }
        Self
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn err(what: &str, e: windows::core::Error) -> String {
    format!("{what}: {}", e.message())
}

fn remove_ours(policy: &INetFwPolicy2) -> Result<(), String> {
    let rules = unsafe { policy.Rules() }.map_err(|e| err("firewall rules", e))?;
    let name = BSTR::from(RULE_NAME);
    // Remove deletes one rule per call; there is one per port and protocol.
    for _ in 0..64 {
        if unsafe { rules.Item(&name) }.is_err() {
            break;
        }
        unsafe { rules.Remove(&name) }.map_err(|e| err("removing firewall rule", e))?;
    }
    Ok(())
}

fn sync_blocking(ports: &[(u16, u8)]) -> Result<(), String> {
    let _com = Com::init();
    let policy: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| err("firewall policy", e))?;
    remove_ours(&policy)?;
    if ports.is_empty() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let rules = unsafe { policy.Rules() }.map_err(|e| err("firewall rules", e))?;
    for &(port, proto) in ports {
        let rule: INetFwRule =
            unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }.map_err(|e| err("firewall rule", e))?;
        unsafe {
            rule.SetName(&BSTR::from(RULE_NAME)).map_err(|e| err("rule name", e))?;
            rule.SetDescription(&BSTR::from(
                "Lets devices on your local network use Alizy's shared VPN connection.",
            ))
            .map_err(|e| err("rule description", e))?;
            rule.SetGrouping(&BSTR::from(GROUP)).map_err(|e| err("rule group", e))?;
            rule.SetApplicationName(&BSTR::from(exe.to_string_lossy().as_ref()))
                .map_err(|e| err("rule program", e))?;
            rule.SetProtocol(i32::from(proto))
                .map_err(|e| err("rule protocol", e))?;
            rule.SetLocalPorts(&BSTR::from(port.to_string()))
                .map_err(|e| err("rule port", e))?;
            rule.SetRemoteAddresses(&BSTR::from("LocalSubnet"))
                .map_err(|e| err("rule scope", e))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)
                .map_err(|e| err("rule direction", e))?;
            rule.SetAction(NET_FW_ACTION_ALLOW).map_err(|e| err("rule action", e))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| err("rule profiles", e))?;
            rule.SetEnabled(VARIANT_TRUE).map_err(|e| err("rule enabled", e))?;
            rules.Add(&rule).map_err(|e| err("adding firewall rule", e))?;
        }
    }
    Ok(())
}

/// Make Alizy's inbound rules exactly `ports` ((port, IP protocol) pairs).
pub async fn sync(ports: Vec<(u16, u8)>) -> Result<(), String> {
    tokio::task::spawn_blocking(move || sync_blocking(&ports))
        .await
        .map_err(|e| e.to_string())?
}

/// Remove every Alizy inbound rule (uninstall, `--remove-firewall`).
pub fn remove_all() -> Result<(), String> {
    sync_blocking(&[])
}

/// Whether any Alizy inbound rule exists (tests).
#[cfg(test)]
pub(crate) fn exists() -> bool {
    let _com = Com::init();
    let Ok(policy) = (unsafe { CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) })
    else {
        return false;
    };
    let Ok(rules) = (unsafe { policy.Rules() }) else {
        return false;
    };
    unsafe { rules.Item(&BSTR::from(RULE_NAME)) }.is_ok()
}
