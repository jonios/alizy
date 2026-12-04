//! Windows Filtering Platform: installs the filters planned by
//! [`alizy_core::wfp::filters`] in Alizy's own provider and sublayer.
//!
//! Ownership model (the counterpart of the nftables table `inet alizy`):
//! one provider and one sublayer with fixed GUIDs; every filter Alizy adds
//! lives in that sublayer. An apply is one WFP transaction that deletes all
//! filters in the sublayer and adds the new set, so there is no window
//! without rules, and any error aborts the transaction and leaves the
//! previous (blocking) set in place.
//!
//! Filters are persistent (survive a reboot or a service crash) while the
//! kill switch is on. Boot-time copies of a minimal block set are added on
//! a best-effort basis to cover the moments before the service starts.

use alizy_core::firewall::FirewallPlan;
use alizy_core::wfp::{self, Action, Cond, Filter, Layer};
use std::net::IpAddr;
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;

pub const PROVIDER: GUID = GUID::from_u128(0x6b1e6f4a_3c1d_4f0b_9a8e_2a7c1d5e0a01);
pub const SUBLAYER: GUID = GUID::from_u128(0x6b1e6f4a_3c1d_4f0b_9a8e_2a7c1d5e0a02);

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_NOT_FOUND: [u32; 3] = [0x8032_0003, 0x8032_0005, 0x8032_0007];
/// The ALE_USER_ID "is LocalSystem" check. RESTRICTED (RC) is granted too so
/// the service's restricted-token children (ssh) still match: a restricted
/// token passes only if both its normal SIDs (SY) and its restricting SIDs
/// (RC) are granted; other users' tokens hold neither SY nor pass the check.
const SYSTEM_SDDL: &str = "O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;RC)";

/// The tunnel interface as WFP conditions need it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelIds {
    /// NET_LUID of the tunnel adapter, once it exists.
    pub luid: Option<u64>,
    /// Addresses assigned to the tunnel (for the proxy guard).
    pub addrs: Vec<IpAddr>,
}

/// What [`apply`] installed, for [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub tag: String,
    /// Ids of the main (non-boot-time) filters, for [`verify`].
    pub filter_ids: Vec<u64>,
    pub tunnel: TunnelIds,
    /// Every installed filter by content key, so the next apply only changes
    /// what differs (split lists can hold thousands of ranges).
    pub keys: std::collections::BTreeMap<String, u64>,
}

fn check(rc: u32, what: &str) -> Result<(), String> {
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("{what} failed (0x{rc:08x})"))
    }
}

/// An open WFP engine session (not dynamic: objects outlive the handle).
struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Self, String> {
        let mut h = HANDLE::default();
        let rc = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut h) };
        check(rc, "FwpmEngineOpen0")?;
        Ok(Self(h))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            let _ = FwpmEngineClose0(self.0);
        }
    }
}

/// Aborts unless committed.
struct Txn<'a> {
    e: &'a Engine,
    done: bool,
}

impl<'a> Txn<'a> {
    fn begin(e: &'a Engine) -> Result<Self, String> {
        check(unsafe { FwpmTransactionBegin0(e.0, 0) }, "FwpmTransactionBegin0")?;
        Ok(Self { e, done: false })
    }

    fn commit(mut self) -> Result<(), String> {
        self.done = true;
        check(unsafe { FwpmTransactionCommit0(self.e.0) }, "FwpmTransactionCommit0")
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if !self.done {
            unsafe {
                let _ = FwpmTransactionAbort0(self.e.0);
            }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn ensure_objects(e: &Engine) -> Result<(), String> {
    let mut name = wide("Alizy");
    let mut desc = wide("Alizy VPN kill switch and leak protection");
    let mut provider_key = PROVIDER;
    let provider = FWPM_PROVIDER0 {
        providerKey: PROVIDER,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(desc.as_mut_ptr()),
        },
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        ..Default::default()
    };
    let rc = unsafe { FwpmProviderAdd0(e.0, &provider, None) };
    if rc != FWP_E_ALREADY_EXISTS {
        check(rc, "FwpmProviderAdd0")?;
    }
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR(desc.as_mut_ptr()),
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: &mut provider_key,
        weight: u16::MAX,
        ..Default::default()
    };
    let rc = unsafe { FwpmSubLayerAdd0(e.0, &sublayer, None) };
    if rc != FWP_E_ALREADY_EXISTS {
        check(rc, "FwpmSubLayerAdd0")?;
    }
    Ok(())
}

const ALL_LAYERS: [Layer; 8] = [
    Layer::ConnectV4,
    Layer::ConnectV6,
    Layer::AcceptV4,
    Layer::AcceptV6,
    Layer::ForwardV4,
    Layer::ForwardV6,
    Layer::ListenV4,
    Layer::ListenV6,
];

fn layer_key(l: Layer) -> GUID {
    match l {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        Layer::ForwardV4 => FWPM_LAYER_IPFORWARD_V4,
        Layer::ForwardV6 => FWPM_LAYER_IPFORWARD_V6,
        Layer::ListenV4 => FWPM_LAYER_ALE_AUTH_LISTEN_V4,
        Layer::ListenV6 => FWPM_LAYER_ALE_AUTH_LISTEN_V6,
    }
}

fn is_forward(l: Layer) -> bool {
    matches!(l, Layer::ForwardV4 | Layer::ForwardV6)
}

/// Ids of every filter in Alizy's sublayer (any layer, any flags).
fn owned_filter_ids(e: &Engine) -> Result<Vec<u64>, String> {
    let mut ids = Vec::new();
    for l in ALL_LAYERS {
        let mut provider = PROVIDER;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer_key(l),
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            // Boot-time filters are only listed with this flag; without it they
            // would survive kill-switch-off and block deleting the sublayer.
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME,
            actionMask: 0xFFFF_FFFF,
            ..Default::default()
        };
        let mut eh = HANDLE::default();
        check(
            unsafe { FwpmFilterCreateEnumHandle0(e.0, Some(&template), &mut eh) },
            "FwpmFilterCreateEnumHandle0",
        )?;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut n = 0u32;
            let rc = unsafe { FwpmFilterEnum0(e.0, eh, 256, &mut entries, &mut n) };
            if rc != 0 {
                unsafe {
                    let _ = FwpmFilterDestroyEnumHandle0(e.0, eh);
                }
                return Err(format!("FwpmFilterEnum0 failed (0x{rc:08x})"));
            }
            if !entries.is_null() {
                let list = unsafe { std::slice::from_raw_parts(entries, n as usize) };
                for &f in list {
                    let f = unsafe { &*f };
                    if f.subLayerKey == SUBLAYER {
                        ids.push(f.filterId);
                    }
                }
                unsafe { FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void) };
            }
            if n < 256 {
                break;
            }
        }
        unsafe {
            let _ = FwpmFilterDestroyEnumHandle0(e.0, eh);
        }
    }
    Ok(ids)
}

fn delete_ids(e: &Engine, ids: &[u64]) -> Result<(), String> {
    for &id in ids {
        let rc = unsafe { FwpmFilterDeleteById0(e.0, id) };
        if rc != 0 && !FWP_E_NOT_FOUND.contains(&rc) {
            return Err(format!("FwpmFilterDeleteById0({id}) failed (0x{rc:08x})"));
        }
    }
    Ok(())
}

/// Storage that must outlive `FwpmFilterAdd0` for one filter's conditions.
/// Boxed so the addresses handed to WFP stay put while the vectors grow.
#[allow(clippy::vec_box)]
#[derive(Default)]
struct Arena {
    u64s: Vec<Box<u64>>,
    v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    arrays: Vec<Box<FWP_BYTE_ARRAY16>>,
    ranges: Vec<Box<FWP_RANGE0>>,
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    /// Blobs allocated by `FwpmGetAppIdFromFileName0`.
    app_ids: Vec<*mut FWP_BYTE_BLOB>,
    /// Self-relative security descriptors from `ConvertString…`.
    sds: Vec<PSECURITY_DESCRIPTOR>,
}

impl Drop for Arena {
    fn drop(&mut self) {
        for p in self.app_ids.drain(..) {
            let mut p = p as *mut core::ffi::c_void;
            unsafe { FwpmFreeMemory0(&mut p) };
        }
        for sd in self.sds.drain(..) {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
        }
    }
}

/// A condition as WFP sees it.
fn cond(key: GUID, m: FWP_MATCH_TYPE, ty: FWP_DATA_TYPE, v: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: m,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: ty,
            Anonymous: v,
        },
    }
}

fn addr_cond(key: GUID, net: ipnet::IpNet, a: &mut Arena) -> FWPM_FILTER_CONDITION0 {
    match net {
        ipnet::IpNet::V4(n) => {
            let mut b = Box::new(FWP_V4_ADDR_AND_MASK {
                addr: u32::from(n.network()),
                mask: u32::from(n.netmask()),
            });
            let p: *mut FWP_V4_ADDR_AND_MASK = &mut *b;
            a.v4.push(b);
            cond(
                key,
                FWP_MATCH_EQUAL,
                FWP_V4_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 { v4AddrMask: p },
            )
        }
        ipnet::IpNet::V6(n) => {
            let mut b = Box::new(FWP_V6_ADDR_AND_MASK {
                addr: n.network().octets(),
                prefixLength: n.prefix_len(),
            });
            let p: *mut FWP_V6_ADDR_AND_MASK = &mut *b;
            a.v6.push(b);
            cond(
                key,
                FWP_MATCH_EQUAL,
                FWP_V6_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 { v6AddrMask: p },
            )
        }
    }
}

fn value_of(ip: IpAddr, a: &mut Arena) -> FWP_VALUE0 {
    match ip {
        IpAddr::V4(v) => FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: u32::from(v) },
        },
        IpAddr::V6(v) => {
            let mut b = Box::new(FWP_BYTE_ARRAY16 {
                byteArray16: v.octets(),
            });
            let p: *mut FWP_BYTE_ARRAY16 = &mut *b;
            a.arrays.push(b);
            FWP_VALUE0 {
                r#type: FWP_BYTE_ARRAY16_TYPE,
                Anonymous: FWP_VALUE0_0 { byteArray16: p },
            }
        }
    }
}

fn luid_cond(key: GUID, m: FWP_MATCH_TYPE, luid: u64, a: &mut Arena) -> FWPM_FILTER_CONDITION0 {
    let mut b = Box::new(luid);
    let p: *mut u64 = &mut *b;
    a.u64s.push(b);
    cond(key, m, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: p })
}

fn system_sd(a: &mut Arena) -> Result<*mut FWP_BYTE_BLOB, String> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut len = 0u32;
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(SYSTEM_SDDL),
            SDDL_REVISION_1,
            &mut sd,
            Some(&mut len),
        )
    }
    .map_err(|e| format!("security descriptor: {e}"))?;
    a.sds.push(sd);
    let mut b = Box::new(FWP_BYTE_BLOB {
        size: len,
        data: sd.0 as *mut u8,
    });
    let p: *mut FWP_BYTE_BLOB = &mut *b;
    a.blobs.push(b);
    Ok(p)
}

/// Outcome of translating one planned filter.
enum Built {
    /// Ready: one or more WFP condition lists (a forward-layer "tunnel" permit
    /// expands to "arrives from" and "leaves through" the tunnel).
    Conds(Vec<Vec<FWPM_FILTER_CONDITION0>>),
    /// Not expressible right now (tunnel not up, executable missing, field not
    /// available at this layer). Permits are dropped (fail closed); see `build`.
    Skip(&'static str),
}

fn build(f: &Filter, t: &TunnelIds, a: &mut Arena) -> Result<Built, String> {
    let fwd = is_forward(f.layer);
    let mut base: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
    let mut tunnel_alternatives: Option<Vec<FWPM_FILTER_CONDITION0>> = None;
    let mut local_addrs: Option<Vec<IpAddr>> = None;
    for c in &f.conds {
        match c {
            Cond::Loopback => {
                if fwd {
                    return Ok(Built::Skip("loopback at the forward layer"));
                }
                base.push(cond(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                ));
            }
            Cond::TunnelIface | Cond::NotTunnelIface => {
                let Some(luid) = t.luid else {
                    // Without a tunnel: "via tunnel" matches nothing, "not via
                    // tunnel" matches everything.
                    if matches!(c, Cond::TunnelIface) {
                        return Ok(Built::Skip("tunnel interface not up"));
                    }
                    continue;
                };
                let m = if matches!(c, Cond::TunnelIface) {
                    FWP_MATCH_EQUAL
                } else {
                    FWP_MATCH_NOT_EQUAL
                };
                if fwd {
                    let out = luid_cond(FWPM_CONDITION_IP_FORWARD_INTERFACE, m, luid, a);
                    if f.action == Action::Permit && matches!(c, Cond::TunnelIface) {
                        let inc = luid_cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, m, luid, a);
                        tunnel_alternatives = Some(vec![out, inc]);
                    } else {
                        base.push(out);
                    }
                } else {
                    base.push(luid_cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, m, luid, a));
                }
            }
            Cond::RemoteNet(n) => {
                let key = if fwd {
                    FWPM_CONDITION_IP_DESTINATION_ADDRESS
                } else {
                    FWPM_CONDITION_IP_REMOTE_ADDRESS
                };
                base.push(addr_cond(key, *n, a));
            }
            Cond::RemoteRange(lo, hi) => {
                let key = if fwd {
                    FWPM_CONDITION_IP_DESTINATION_ADDRESS
                } else {
                    FWPM_CONDITION_IP_REMOTE_ADDRESS
                };
                let mut r = Box::new(FWP_RANGE0 {
                    valueLow: value_of(*lo, a),
                    valueHigh: value_of(*hi, a),
                });
                let p: *mut FWP_RANGE0 = &mut *r;
                a.ranges.push(r);
                base.push(cond(
                    key,
                    FWP_MATCH_RANGE,
                    FWP_RANGE_TYPE,
                    FWP_CONDITION_VALUE0_0 { rangeValue: p },
                ));
            }
            Cond::RemotePort(_) | Cond::LocalPort(_) | Cond::IcmpType(_) => {
                if fwd {
                    return Ok(Built::Skip("port conditions at the forward layer"));
                }
                let (key, port) = match c {
                    Cond::RemotePort(p) => (FWPM_CONDITION_IP_REMOTE_PORT, *p),
                    Cond::LocalPort(p) => (FWPM_CONDITION_IP_LOCAL_PORT, *p),
                    // ICMP type shares the local-port field (FWPM_CONDITION_ICMP_TYPE).
                    Cond::IcmpType(t) => (FWPM_CONDITION_IP_LOCAL_PORT, u16::from(*t)),
                    _ => unreachable!("matched above"),
                };
                base.push(cond(
                    key,
                    FWP_MATCH_EQUAL,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16: port },
                ));
            }
            Cond::Proto(p) => {
                if fwd {
                    return Ok(Built::Skip("protocol at the forward layer"));
                }
                base.push(cond(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_MATCH_EQUAL,
                    FWP_UINT8,
                    FWP_CONDITION_VALUE0_0 { uint8: *p },
                ));
            }
            Cond::AppId(path) => {
                let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                let rc = unsafe { FwpmGetAppIdFromFileName0(&HSTRING::from(path.as_str()), &mut blob) };
                if rc != 0 || blob.is_null() {
                    return Ok(Built::Skip("executable not found"));
                }
                a.app_ids.push(blob);
                base.push(cond(
                    FWPM_CONDITION_ALE_APP_ID,
                    FWP_MATCH_EQUAL,
                    FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: blob },
                ));
            }
            Cond::UserSystem => {
                let sd = system_sd(a)?;
                base.push(cond(
                    FWPM_CONDITION_ALE_USER_ID,
                    FWP_MATCH_EQUAL,
                    FWP_SECURITY_DESCRIPTOR_TYPE,
                    FWP_CONDITION_VALUE0_0 { sd },
                ));
            }
            Cond::LocalAddrIsTunnel => {
                if t.addrs.is_empty() {
                    return Ok(Built::Skip("tunnel has no address yet"));
                }
                let v6 = f.layer.is_v6();
                local_addrs = Some(t.addrs.iter().copied().filter(|ip| ip.is_ipv6() == v6).collect());
            }
        }
    }
    let mut lists = vec![base];
    if let Some(alts) = tunnel_alternatives {
        lists = alts
            .into_iter()
            .map(|c| {
                let mut l = lists[0].clone();
                l.push(c);
                l
            })
            .collect();
    }
    if let Some(addrs) = local_addrs {
        if addrs.is_empty() {
            return Ok(Built::Skip("tunnel has no address of this family"));
        }
        let mut out = Vec::new();
        for l in &lists {
            for ip in &addrs {
                let mut l = l.clone();
                l.push(addr_cond(FWPM_CONDITION_IP_LOCAL_ADDRESS, ipnet::IpNet::from(*ip), a));
                out.push(l);
            }
        }
        lists = out;
    }
    Ok(Built::Conds(lists))
}

fn add_one(
    e: &Engine,
    f: &Filter,
    mut conds: Vec<FWPM_FILTER_CONDITION0>,
    flags: FWPM_FILTER_FLAGS,
) -> Result<u64, String> {
    let mut name = wide(&format!("Alizy {}", f.name));
    let mut provider = PROVIDER;
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        flags,
        providerKey: &mut provider,
        layerKey: layer_key(f.layer),
        subLayerKey: SUBLAYER,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: f.weight },
        },
        numFilterConditions: conds.len() as u32,
        filterCondition: if conds.is_empty() {
            std::ptr::null_mut()
        } else {
            conds.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: match f.action {
                Action::Permit => FWP_ACTION_PERMIT,
                Action::Block => FWP_ACTION_BLOCK,
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let mut id = 0u64;
    let rc = unsafe { FwpmFilterAdd0(e.0, &filter, None, Some(&mut id)) };
    check(rc, &format!("FwpmFilterAdd0 ({})", f.name))?;
    Ok(id)
}

/// One WFP filter to install: its content key and conditions.
struct Want<'f> {
    key: String,
    filter: &'f Filter,
    conds: Vec<FWPM_FILTER_CONDITION0>,
}

/// Translate `filters` into WFP filters keyed by content. A block that
/// cannot be expressed is an error (never silently weaker); a permit that
/// cannot is dropped (stricter). `arena` must outlive the adds.
fn plan_wants<'f>(
    filters: &'f [Filter],
    t: &TunnelIds,
    flags: FWPM_FILTER_FLAGS,
    arena: &mut Vec<Arena>,
) -> Result<Vec<Want<'f>>, String> {
    let mut out = Vec::new();
    for f in filters {
        let mut a = Arena::default();
        match build(f, t, &mut a)? {
            Built::Conds(lists) => {
                for (alt, conds) in lists.into_iter().enumerate() {
                    let key = format!("{:x}|{f:?}|{alt}|{:?}|{:?}", flags.0, t.luid, t.addrs);
                    out.push(Want { key, filter: f, conds });
                }
            }
            Built::Skip(why) => {
                if f.action == Action::Block && !is_benign_block_skip(f, why) {
                    return Err(format!("cannot express block filter `{}`: {why}", f.name));
                }
                tracing::debug!(filter = f.name, "skipped: {why}");
            }
        }
        arena.push(a);
    }
    Ok(out)
}

/// Add the wants that `keep` does not already cover; returns key → id.
fn add_wants(
    e: &Engine,
    wants: Vec<Want<'_>>,
    flags: FWPM_FILTER_FLAGS,
    keep: &std::collections::BTreeMap<String, u64>,
) -> Result<Vec<(String, u64)>, String> {
    let mut out = Vec::new();
    for w in wants {
        let id = match keep.get(&w.key) {
            Some(id) => *id,
            None => add_one(e, w.filter, w.conds, flags)?,
        };
        out.push((w.key, id));
    }
    Ok(out)
}

/// Blocks whose skip cannot open anything: the SSH UDP block at the forward
/// layer (ssh -D cannot relay UDP anyway) and tunnel-scoped blocks while no
/// tunnel exists.
fn is_benign_block_skip(f: &Filter, why: &str) -> bool {
    f.name == "ssh-udp" || f.name == "proxy-guard" || why == "tunnel interface not up"
}

/// Replace Alizy's filters with those for `plan`, atomically (tests).
#[cfg(test)]
pub fn apply(plan: &FirewallPlan, t: &TunnelIds) -> Result<Snapshot, String> {
    apply_diff(plan, t, None)
}

/// Like [`apply`], but filters that `prev` installed and that are still
/// wanted (same content) stay in place; only the difference is deleted and
/// added, still in one transaction. Anything in Alizy's sublayer that
/// `prev` does not account for (e.g. after a restart) is replaced.
pub fn apply_diff(plan: &FirewallPlan, t: &TunnelIds, prev: Option<&Snapshot>) -> Result<Snapshot, String> {
    use std::collections::{BTreeMap, BTreeSet};
    let planned = wfp::filters(plan);
    let boot = if plan.kill_switch {
        wfp::boot_filters()
    } else {
        Vec::new()
    };
    let flags = if plan.kill_switch {
        FWPM_FILTER_FLAG_PERSISTENT
    } else {
        FWPM_FILTER_FLAG_NONE
    };
    let mut arena = Vec::new();
    let wants = plan_wants(&planned, t, flags, &mut arena)?;
    let mut boot_arena = Vec::new();
    // Boot-time filters may be refused by WFP; that never fails the apply.
    let boot_wants = match plan_wants(&boot, &TunnelIds::default(), FWPM_FILTER_FLAG_BOOTTIME, &mut boot_arena) {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!("boot-time filters not planned: {e}");
            Vec::new()
        }
    };

    let e = Engine::open()?;
    let txn = Txn::begin(&e)?;
    ensure_objects(&e)?;
    let current: BTreeSet<u64> = owned_filter_ids(&e)?.into_iter().collect();
    let wanted: BTreeSet<&str> = wants.iter().chain(&boot_wants).map(|w| w.key.as_str()).collect();
    let keep: BTreeMap<String, u64> = prev
        .map(|p| {
            p.keys
                .iter()
                .filter(|(k, id)| wanted.contains(k.as_str()) && current.contains(id))
                .map(|(k, id)| (k.clone(), *id))
                .collect()
        })
        .unwrap_or_default();
    let kept_ids: BTreeSet<u64> = keep.values().copied().collect();
    let stale: Vec<u64> = current.difference(&kept_ids).copied().collect();
    delete_ids(&e, &stale)?;
    let main = add_wants(&e, wants, flags, &keep)?;
    txn.commit()?;

    let mut keys: BTreeMap<String, u64> = main.iter().cloned().collect();
    let filter_ids = main.iter().map(|(_, id)| *id).collect();
    if !boot_wants.is_empty() {
        let run = || -> Result<Vec<(String, u64)>, String> {
            let txn = Txn::begin(&e)?;
            let added = add_wants(&e, boot_wants, FWPM_FILTER_FLAG_BOOTTIME, &keep)?;
            txn.commit()?;
            Ok(added)
        };
        match run() {
            Ok(b) => keys.extend(b),
            Err(err) => tracing::warn!("boot-time filters not added (persistent filters still apply): {err}"),
        }
    }
    drop(arena);
    drop(boot_arena);
    Ok(Snapshot {
        tag: plan.tag(),
        filter_ids,
        tunnel: t.clone(),
        keys,
    })
}

/// Every filter of `s` is still installed in Alizy's sublayer.
pub fn verify(s: &Snapshot) -> Result<bool, String> {
    let e = Engine::open()?;
    for &id in &s.filter_ids {
        let mut f: *mut FWPM_FILTER0 = std::ptr::null_mut();
        let rc = unsafe { FwpmFilterGetById0(e.0, id, &mut f) };
        if rc != 0 || f.is_null() {
            return Ok(false);
        }
        let ours = unsafe { (*f).subLayerKey == SUBLAYER };
        unsafe { FwpmFreeMemory0(&mut f as *mut _ as *mut *mut core::ffi::c_void) };
        if !ours {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Number of filters currently in Alizy's sublayer (tests).
#[cfg(test)]
pub fn owned_count() -> Result<usize, String> {
    let e = Engine::open()?;
    Ok(owned_filter_ids(&e)?.len())
}

/// Remove every WFP object Alizy owns: filters (persistent and boot-time),
/// the sublayer and the provider.
pub fn remove_all() -> Result<(), String> {
    let e = Engine::open()?;
    let txn = Txn::begin(&e)?;
    let ids = owned_filter_ids(&e)?;
    delete_ids(&e, &ids)?;
    let rc = unsafe { FwpmSubLayerDeleteByKey0(e.0, &SUBLAYER) };
    if rc != 0 && !FWP_E_NOT_FOUND.contains(&rc) {
        return Err(format!("FwpmSubLayerDeleteByKey0 failed (0x{rc:08x})"));
    }
    let rc = unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER) };
    if rc != 0 && !FWP_E_NOT_FOUND.contains(&rc) {
        return Err(format!("FwpmProviderDeleteByKey0 failed (0x{rc:08x})"));
    }
    txn.commit()
}

/// Delete one filter by id (tests tamper with the installed set).
#[cfg(test)]
pub(crate) fn delete_by_id(id: u64) -> Result<(), String> {
    let e = Engine::open()?;
    delete_ids(&e, &[id])
}
