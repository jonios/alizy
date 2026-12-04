//! Routes Alizy owns on Windows. The set is computed by
//! [`alizy_core::routing::concrete_routes`] and reconciled by diff; it is
//! recorded in `routes.json` so a crash never leaves stale routes behind
//! (the next start removes them).

use super::iface::{luid, sockaddr, win_err};
use alizy_core::routing::{route_diff, OwnedRoute};
use std::path::{Path, PathBuf};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
};
use windows::Win32::Networking::WinSock::MIB_IPPROTO_NETMGMT;

const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_FILE_NOT_FOUND: u32 = 2;

fn row(r: &OwnedRoute) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid(r.luid);
    row.DestinationPrefix.Prefix = sockaddr(r.prefix.network());
    row.DestinationPrefix.PrefixLength = r.prefix.prefix_len();
    let hop = r.next_hop.unwrap_or(match r.prefix {
        ipnet::IpNet::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        ipnet::IpNet::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    });
    row.NextHop = sockaddr(hop);
    row.Metric = r.metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// Add one route. `Ok(false)` when an identical route already existed (it is
/// someone else's: never recorded as ours, never deleted by us).
fn add(r: &OwnedRoute) -> Result<bool, String> {
    let rc = unsafe { CreateIpForwardEntry2(&row(r)) };
    if rc.0 == ERROR_OBJECT_ALREADY_EXISTS {
        tracing::warn!("route {} already exists; leaving the existing route in place", r.prefix);
        return Ok(false);
    }
    win_err(rc, &format!("adding route {}", r.prefix))?;
    Ok(true)
}

fn del(r: &OwnedRoute) -> Result<(), String> {
    let rc = unsafe { DeleteIpForwardEntry2(&row(r)) };
    if rc.0 == ERROR_NOT_FOUND || rc.0 == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    win_err(rc, &format!("removing route {}", r.prefix))
}

/// The routes Alizy added, persisted next to the daemon state.
pub struct Owned {
    path: PathBuf,
    routes: Vec<OwnedRoute>,
}

impl Owned {
    /// Load the record and delete whatever a previous run left behind.
    pub fn recover(state_dir: &Path) -> Self {
        let path = state_dir.join("routes.json");
        let mut me = Self {
            path,
            routes: Vec::new(),
        };
        if let Ok(text) = std::fs::read_to_string(&me.path) {
            me.routes = serde_json::from_str(&text).unwrap_or_default();
        }
        if !me.routes.is_empty() {
            tracing::info!("removing {} routes left by a previous run", me.routes.len());
            let errors = me.sync(&[]);
            for e in errors {
                tracing::warn!("{e}");
            }
        }
        me
    }

    fn save(&self) {
        let text = serde_json::to_string(&self.routes).unwrap_or_else(|_| "[]".into());
        if let Err(e) = std::fs::write(&self.path, text) {
            tracing::warn!("{}: {e}", self.path.display());
        }
    }

    /// Reconcile the OS with `want`; returns the failures (the record keeps
    /// what is really installed). Deletions first, then additions in order.
    pub fn sync(&mut self, want: &[OwnedRoute]) -> Vec<String> {
        let (to_add, to_del) = route_diff(&self.routes, want);
        let mut errors = Vec::new();
        for r in &to_del {
            match del(r) {
                Ok(()) => self.routes.retain(|x| x != r),
                Err(e) => errors.push(e),
            }
        }
        for r in &to_add {
            match add(r) {
                Ok(true) => self.routes.push(r.clone()),
                Ok(false) => {}
                Err(e) => errors.push(e),
            }
        }
        self.save();
        errors
    }
}
