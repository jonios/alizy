//! WireGuardNT driver ops: the kernel WireGuard implementation for Windows,
//! reached through `wireguard.dll` (signed by WireGuard LLC, shipped next to
//! alizyd.exe). Keys travel only inside zeroized buffers passed by pointer.
//!
//! An adapter lives as long as its handle: closing a handle obtained from
//! `WireGuardCreateAdapter` removes the adapter. Handles are kept per
//! interface name until [`remove`] (called by the platform adapter's
//! `tunnel_down`) closes them.

use crate::driver::wireguard::WgOps;
use crate::wgnt;
use alizy_core::config::WgConfig;
use alizy_core::ipc::TunnelStats;
use alizy_core::keys::PublicKey;
use libloading::os::windows::{Library, Symbol, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use windows::core::GUID;
use zeroize::Zeroizing;

/// Fixed so a reinstall reuses the same adapter identity.
pub const ADAPTER_GUID: GUID = GUID::from_u128(0x6b1e6f4a_3c1d_4f0b_9a8e_2a7c1d5e0a03);
const TUNNEL_TYPE: &str = "Alizy";
const ADAPTER_STATE_UP: i32 = 1;
const ERROR_MORE_DATA: i32 = 234;

type Handle = *mut c_void;
type CreateFn = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Handle;
type CloseFn = unsafe extern "system" fn(Handle);
type LuidFn = unsafe extern "system" fn(Handle, *mut u64);
type StateFn = unsafe extern "system" fn(Handle, i32) -> i32;
type SetCfgFn = unsafe extern "system" fn(Handle, *const u8, u32) -> i32;
type GetCfgFn = unsafe extern "system" fn(Handle, *mut u8, *mut u32) -> i32;
type LoggerCb = unsafe extern "system" fn(i32, u64, *const u16);
type SetLoggerFn = unsafe extern "system" fn(Option<LoggerCb>);

struct Api {
    _lib: Library,
    create: Symbol<CreateFn>,
    close: Symbol<CloseFn>,
    luid: Symbol<LuidFn>,
    set_state: Symbol<StateFn>,
    set_cfg: Symbol<SetCfgFn>,
    get_cfg: Symbol<GetCfgFn>,
}

// The function pointers are thread-safe per the WireGuardNT documentation.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

static API: OnceLock<Api> = OnceLock::new();

struct Adapter(Handle);
unsafe impl Send for Adapter {}

static ADAPTERS: Mutex<Option<HashMap<String, Adapter>>> = Mutex::new(None);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> String {
    std::io::Error::last_os_error().to_string()
}

unsafe extern "system" fn log(level: i32, _ts: u64, msg: *const u16) {
    if msg.is_null() {
        return;
    }
    let mut n = 0;
    while unsafe { *msg.add(n) } != 0 && n < 4096 {
        n += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(msg, n) });
    let text = alizy_core::redact_keys(&text);
    match level {
        2 => tracing::warn!("wireguard: {text}"),
        1 => tracing::info!("wireguard: {text}"),
        _ => tracing::debug!("wireguard: {text}"),
    }
}

fn load(path: &Path) -> Result<Api, String> {
    let missing = || format!("{} is missing or unusable; reinstall Alizy", path.display());
    let lib =
        unsafe { Library::load_with_flags(path, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(|e| format!("{}: {e}", missing()))?;
    unsafe {
        let sym = |name: &[u8]| -> Result<(), String> {
            lib.get::<*const c_void>(name)
                .map(|_| ())
                .map_err(|e| format!("{}: {e}", missing()))
        };
        for n in [
            b"WireGuardCreateAdapter\0".as_slice(),
            b"WireGuardCloseAdapter\0",
            b"WireGuardGetAdapterLUID\0",
            b"WireGuardSetAdapterState\0",
            b"WireGuardSetConfiguration\0",
            b"WireGuardGetConfiguration\0",
        ] {
            sym(n)?;
        }
        if let Ok(set_logger) = lib.get::<SetLoggerFn>(b"WireGuardSetLogger\0") {
            set_logger(Some(log));
        }
        let api = Api {
            create: lib.get(b"WireGuardCreateAdapter\0").map_err(|e| e.to_string())?,
            close: lib.get(b"WireGuardCloseAdapter\0").map_err(|e| e.to_string())?,
            luid: lib.get(b"WireGuardGetAdapterLUID\0").map_err(|e| e.to_string())?,
            set_state: lib.get(b"WireGuardSetAdapterState\0").map_err(|e| e.to_string())?,
            set_cfg: lib.get(b"WireGuardSetConfiguration\0").map_err(|e| e.to_string())?,
            get_cfg: lib.get(b"WireGuardGetConfiguration\0").map_err(|e| e.to_string())?,
            _lib: lib,
        };
        Ok(api)
    }
}

fn api() -> Result<&'static Api, String> {
    API.get().ok_or_else(|| "wireguard.dll is not loaded".to_string())
}

/// WireGuardNT-backed [`WgOps`].
pub struct WinWg;

impl WinWg {
    /// Load `wireguard.dll` from alizyd.exe's own folder (never the search path).
    pub fn load() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let dir = exe.parent().ok_or("alizyd.exe has no folder")?;
        Self::load_from(&dir.join("wireguard.dll"))
    }

    pub fn load_from(path: &Path) -> Result<Self, String> {
        if API.get().is_none() {
            let a = load(path)?;
            let _ = API.set(a);
        }
        Ok(Self)
    }
}

fn with_adapter<T>(iface: &str, f: impl FnOnce(&Api, Handle) -> Result<T, String>) -> Result<Option<T>, String> {
    let api = api()?;
    let g = ADAPTERS.lock().unwrap();
    match g.as_ref().and_then(|m| m.get(iface)) {
        Some(a) => f(api, a.0).map(Some),
        None => Ok(None),
    }
}

fn set_config(api: &Api, h: Handle, buf: &[u8]) -> Result<(), String> {
    if unsafe { (api.set_cfg)(h, buf.as_ptr(), buf.len() as u32) } == 0 {
        return Err(format!("WireGuardSetConfiguration: {}", last_error()));
    }
    Ok(())
}

/// Close (and so remove) the adapter for `iface`, if Alizy created one.
pub fn remove(iface: &str) -> Result<(), String> {
    let Some(api) = API.get() else { return Ok(()) };
    let a = ADAPTERS.lock().unwrap().as_mut().and_then(|m| m.remove(iface));
    if let Some(a) = a {
        unsafe { (api.close)(a.0) };
    }
    Ok(())
}

/// NET_LUID of the adapter for `iface`.
pub fn luid(iface: &str) -> Option<u64> {
    with_adapter(iface, |api, h| {
        let mut l = 0u64;
        unsafe { (api.luid)(h, &mut l) };
        Ok(l)
    })
    .ok()
    .flatten()
}

impl WgOps for WinWg {
    async fn create(&self, iface: &str, cfg: &WgConfig, endpoints: &[Option<SocketAddr>]) -> Result<(), String> {
        remove(iface)?;
        let api = api()?;
        let name = wide(iface);
        let ty = wide(TUNNEL_TYPE);
        let h = unsafe { (api.create)(name.as_ptr(), ty.as_ptr(), &ADAPTER_GUID) };
        if h.is_null() {
            return Err(format!("WireGuardCreateAdapter: {}", last_error()));
        }
        let buf = wgnt::encode_config(cfg, endpoints);
        let up = set_config(api, h, &buf).and_then(|()| {
            if unsafe { (api.set_state)(h, ADAPTER_STATE_UP) } == 0 {
                Err(format!("WireGuardSetAdapterState: {}", last_error()))
            } else {
                Ok(())
            }
        });
        if let Err(e) = up {
            unsafe { (api.close)(h) };
            return Err(e);
        }
        ADAPTERS
            .lock()
            .unwrap()
            .get_or_insert_with(HashMap::new)
            .insert(iface.to_string(), Adapter(h));
        Ok(())
    }

    async fn set_endpoint(&self, iface: &str, peer: &str, ep: SocketAddr) -> Result<(), String> {
        let key = PublicKey::parse(peer).map_err(|e| e.to_string())?;
        let buf = wgnt::encode_endpoint_update(&key, ep);
        with_adapter(iface, |api, h| set_config(api, h, &buf))?.ok_or_else(|| format!("no WireGuard adapter {iface}"))
    }

    async fn stats(&self, iface: &str) -> Result<Option<TunnelStats>, String> {
        with_adapter(iface, |api, h| {
            let mut len = 4096u32;
            loop {
                // The buffer holds the private key: zeroized on drop.
                let mut buf = Zeroizing::new(vec![0u8; len as usize]);
                if unsafe { (api.get_cfg)(h, buf.as_mut_ptr(), &mut len) } != 0 {
                    buf.truncate(len as usize);
                    return wgnt::decode_stats(&buf).ok_or_else(|| "malformed WireGuard configuration".into());
                }
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(ERROR_MORE_DATA) {
                    return Err(format!("WireGuardGetConfiguration: {e}"));
                }
            }
        })
    }
}
