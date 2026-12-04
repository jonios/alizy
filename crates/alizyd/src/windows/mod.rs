//! Windows platform adapter: WFP (kill switch, DNS leak protection, split
//! bypass), IP Helper routes and DNS, WireGuardNT and the SSH children.
//! Protocol drivers create the tunnel interface; this adapter owns routing,
//! DNS and the firewall for whatever tunnel is up.

pub mod wfp;

#[cfg(test)]
mod smoke;

use crate::engine::Backend;
use alizy_core::firewall::FirewallPlan;
use alizy_core::platform::{AdapterResult, PlatformAdapter};
use alizy_core::routing::{DnsPlan, RoutePlan};
use alizy_core::sysprobe::DnsBackend;

const NOT_YET: &str = "the Windows platform adapter is not implemented yet";

/// Placeholder until the adapter lands (alizyd's Windows `main` does not run it).
pub struct WindowsAdapter;

impl PlatformAdapter for WindowsAdapter {
    async fn apply_firewall(&self, _plan: &FirewallPlan) -> AdapterResult<()> {
        Err(NOT_YET.into())
    }
    async fn verify_firewall(&self, _plan: &FirewallPlan) -> AdapterResult<bool> {
        Ok(false)
    }
    async fn network_up(&self, _iface: &str, _routes: &RoutePlan, _dns: Option<&DnsPlan>) -> AdapterResult<()> {
        Err(NOT_YET.into())
    }
    async fn tunnel_down(&self, _iface: &str) -> AdapterResult<()> {
        Err(NOT_YET.into())
    }
}

impl Backend for WindowsAdapter {
    fn dns_backend(&self) -> Option<DnsBackend> {
        Some(DnsBackend::Windows)
    }
    async fn refresh_dns_backend(&self) {}
    fn reassert_dns(&self, _plan: &DnsPlan) -> Result<bool, String> {
        Ok(false)
    }
    fn restore_dns_backup(&self) -> Result<(), String> {
        Ok(())
    }
    fn iface_exists(&self, _iface: &str) -> bool {
        false
    }
    async fn set_split_rule(&self, _want: bool) -> Vec<String> {
        Vec::new()
    }
    async fn route_probe(
        &self,
        _ip: std::net::IpAddr,
        _in_plan: bool,
        _has_direct: bool,
    ) -> (Option<bool>, Option<String>) {
        (None, None)
    }
}
