//! Windows platform adapter: WFP (kill switch, DNS leak protection, split
//! bypass), IP Helper routes and DNS, WireGuardNT and the SSH children.
//! Protocol drivers create the tunnel interface; this adapter owns routing,
//! DNS and the firewall for whatever tunnel is up.
//!
//! Windows has no policy routing. The tunnel's routes are the half-default
//! routes; endpoints and split bypass ranges get more specific routes via the
//! physical uplink, which follow it when the network changes. Before the
//! tunnel adapter exists its LUID is unknown, so the firewall is applied
//! again once the interface is up (with tunnel permits) and once it is gone.

pub mod accounts;
pub mod askpass;
pub mod defender;
pub mod dns;
pub mod iface;
pub mod netmon;
pub mod pipe;
pub mod route;
pub mod service;
pub mod ssh;
pub mod token;
pub mod wfp;
pub mod wireguard;

#[cfg(test)]
mod smoke;

use crate::engine::Backend;
use alizy_core::firewall::FirewallPlan;
use alizy_core::platform::{AdapterResult, PlatformAdapter};
use alizy_core::routing::{concrete_routes, DnsPlan, RoutePlan, WinPlan, TUNNEL_METRIC};
use alizy_core::split::ranges_to_cidrs;
use alizy_core::sysprobe::DnsBackend;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

#[derive(Default)]
struct State {
    plan: Option<FirewallPlan>,
    snapshot: Option<wfp::Snapshot>,
    tunnel: wfp::TunnelIds,
    win: Option<WinPlan>,
    dns: Option<DnsPlan>,
}

pub struct WindowsAdapter {
    st: Mutex<State>,
    routes: Mutex<route::Owned>,
}

impl WindowsAdapter {
    /// Removes routes a previous run left behind.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            st: Mutex::new(State::default()),
            routes: Mutex::new(route::Owned::recover(state_dir)),
        }
    }

    fn apply_locked(st: &mut State) -> Result<(), String> {
        let Some(plan) = st.plan.clone() else { return Ok(()) };
        let prev = st.snapshot.take();
        // WFP and route work is synchronous and can be long (persistent
        // filters write the registry): keep it off the async worker's queue.
        st.snapshot = Some(tokio::task::block_in_place(|| {
            wfp::apply_diff(&plan, &st.tunnel, prev.as_ref())
        })?);
        Ok(())
    }

    /// Reconcile endpoint, bypass and tunnel routes with the current plan
    /// and uplink. Returns the failures.
    fn sync_routes(&self, st: &State) -> Vec<String> {
        let want = match st.tunnel.luid {
            None => Vec::new(),
            Some(tl) => {
                let plan = st.plan.as_ref();
                let endpoints: Vec<IpAddr> = plan
                    .and_then(|p| p.tunnel.as_ref())
                    .map(|t| t.endpoints.iter().chain(&t.tcp_endpoints).map(|e| e.ip()).collect())
                    .unwrap_or_default();
                let direct = plan
                    .filter(|p| p.split_active())
                    .map(|p| ranges_to_cidrs(&p.direct))
                    .unwrap_or_default();
                concrete_routes(
                    st.win.as_ref(),
                    tl,
                    &endpoints,
                    &direct,
                    iface::best_uplink(false, Some(tl)),
                    iface::best_uplink(true, Some(tl)),
                )
            }
        };
        tokio::task::block_in_place(|| self.routes.lock().unwrap().sync(&want))
    }
}

impl PlatformAdapter for WindowsAdapter {
    async fn apply_firewall(&self, plan: &FirewallPlan) -> AdapterResult<()> {
        let mut st = self.st.lock().unwrap();
        st.plan = Some(plan.clone());
        Self::apply_locked(&mut st)?;
        // New endpoints or bypass ranges: their routes follow immediately.
        let errors = self.sync_routes(&st);
        if !errors.is_empty() {
            tracing::warn!("routes: {}", errors.join("; "));
        }
        Ok(())
    }

    async fn verify_firewall(&self, plan: &FirewallPlan) -> AdapterResult<bool> {
        let snap = self.st.lock().unwrap().snapshot.clone();
        match snap {
            Some(s) if s.tag == plan.tag() => wfp::verify(&s),
            _ => Ok(false),
        }
    }

    async fn network_up(&self, iface_name: &str, routes: &RoutePlan, dns_plan: Option<&DnsPlan>) -> AdapterResult<()> {
        let luid = iface::luid_by_alias(iface_name).ok_or("interface disappeared during bring-up")?;
        let win = routes.win.clone().ok_or("no Windows route plan")?;
        iface::configure(luid, &win.addresses, win.mtu, TUNNEL_METRIC)?;
        let mut st = self.st.lock().unwrap();
        st.tunnel = wfp::TunnelIds {
            luid: Some(luid),
            addrs: win.addresses.iter().map(|a| a.addr()).collect(),
        };
        st.win = Some(win);
        // Tunnel permits need the LUID the adapter only now has.
        Self::apply_locked(&mut st)?;
        let errors = self.sync_routes(&st);
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        if let Some(p) = dns_plan {
            dns::apply(luid, p)?;
            st.dns = Some(p.clone());
        }
        crate::egress::set_tunnel_index(iface::index_of(luid));
        Ok(())
    }

    async fn tunnel_down(&self, iface_name: &str) -> AdapterResult<()> {
        let mut errors = Vec::new();
        crate::egress::set_tunnel_index(None);
        {
            let mut st = self.st.lock().unwrap();
            if let (Some(luid), Some(_)) = (st.tunnel.luid, st.dns.take()) {
                if let Err(e) = dns::revert(luid) {
                    errors.push(format!("DNS restore: {e}"));
                }
            }
            st.tunnel = wfp::TunnelIds::default();
            st.win = None;
            errors.extend(self.sync_routes(&st));
            if let Err(e) = Self::apply_locked(&mut st) {
                errors.push(e);
            }
        }
        if let Err(e) = wireguard::remove(iface_name) {
            errors.push(e);
        }
        // Wintun adapters (SSH) go away asynchronously once tun2socks exits.
        let mut gone = false;
        for _ in 0..30 {
            if iface::luid_by_alias(iface_name).is_none() {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if !gone {
            errors.push(format!("interface {iface_name} could not be removed"));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

impl Backend for WindowsAdapter {
    fn dns_backend(&self) -> Option<DnsBackend> {
        Some(DnsBackend::Windows)
    }

    async fn refresh_dns_backend(&self) {}

    /// Per-interface settings vanish only with the interface; re-apply them
    /// in case another tool cleared them.
    fn reassert_dns(&self, plan: &DnsPlan) -> Result<bool, String> {
        let luid = self.st.lock().unwrap().tunnel.luid;
        if let Some(l) = luid {
            dns::apply(l, plan)?;
        }
        Ok(false)
    }

    fn restore_dns_backup(&self) -> Result<(), String> {
        Ok(())
    }

    fn iface_exists(&self, iface_name: &str) -> bool {
        iface::luid_by_alias(iface_name).is_some()
    }

    /// Split bypass is done with routes (see `sync_routes`), not a rule.
    async fn set_split_rule(&self, _want: bool) -> Vec<String> {
        Vec::new()
    }

    async fn route_probe(&self, ip: IpAddr, _in_plan: bool, _has_direct: bool) -> (Option<bool>, Option<String>) {
        (None, iface::best_route_text(ip))
    }

    async fn lan_firewall(&self, ports: &[(u16, u8)]) -> Vec<String> {
        match defender::sync(ports.to_vec()).await {
            Ok(()) => Vec::new(),
            Err(e) => vec![e],
        }
    }

    async fn network_changed(&self) {
        let st = self.st.lock().unwrap();
        let errors = self.sync_routes(&st);
        if !errors.is_empty() {
            tracing::warn!("routes after network change: {}", errors.join("; "));
        }
    }
}
