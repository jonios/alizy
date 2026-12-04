//! Network change detection through IP Helper notifications. Changes on
//! Alizy's own interface and non-default route changes (including the routes
//! Alizy adds itself) are ignored; the rest is debounced into one signal,
//! the same contract as the Linux `ip monitor` watcher.

use super::iface::{luid_by_alias, ANY_FAMILY};
use std::time::Duration;
use tokio::sync::mpsc;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};

const DEBOUNCE: Duration = Duration::from_millis(500);

struct Ctx {
    tx: mpsc::UnboundedSender<(u64, &'static str)>,
}

fn ctx<'a>(p: *const core::ffi::c_void) -> &'a Ctx {
    unsafe { &*(p as *const Ctx) }
}

unsafe extern "system" fn on_iface(
    c: *const core::ffi::c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    let l = if row.is_null() {
        0
    } else {
        unsafe { (*row).InterfaceLuid.Value }
    };
    let _ = ctx(c).tx.send((l, "interface changed"));
}

unsafe extern "system" fn on_addr(
    c: *const core::ffi::c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    let l = if row.is_null() {
        0
    } else {
        unsafe { (*row).InterfaceLuid.Value }
    };
    let _ = ctx(c).tx.send((l, "address changed"));
}

unsafe extern "system" fn on_route(
    c: *const core::ffi::c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    if row.is_null() {
        return;
    }
    let r = unsafe { &*row };
    if r.DestinationPrefix.PrefixLength != 0 {
        return; // only default routes say the uplink moved
    }
    let _ = ctx(c)
        .tx
        .send((unsafe { r.InterfaceLuid.Value }, "default route changed"));
}

/// Registered notifications; cancelled on drop.
struct Registration {
    handles: Vec<HANDLE>,
    _ctx: Box<Ctx>,
}

unsafe impl Send for Registration {}

impl Drop for Registration {
    fn drop(&mut self) {
        for h in self.handles.drain(..) {
            unsafe {
                let _ = CancelMibChangeNotify2(h);
            }
        }
    }
}

fn register(tx: mpsc::UnboundedSender<(u64, &'static str)>) -> Result<Registration, String> {
    let ctx = Box::new(Ctx { tx });
    let p: *const core::ffi::c_void = &*ctx as *const Ctx as *const _;
    let mut reg = Registration {
        handles: Vec::new(),
        _ctx: ctx,
    };
    unsafe {
        let mut h = HANDLE::default();
        super::iface::win_err(
            NotifyIpInterfaceChange(ANY_FAMILY, Some(on_iface), Some(p), false, &mut h),
            "NotifyIpInterfaceChange",
        )?;
        reg.handles.push(h);
        let mut h = HANDLE::default();
        super::iface::win_err(
            NotifyUnicastIpAddressChange(ANY_FAMILY, Some(on_addr), Some(p), false, &mut h),
            "NotifyUnicastIpAddressChange",
        )?;
        reg.handles.push(h);
        let mut h = HANDLE::default();
        super::iface::win_err(
            NotifyRouteChange2(ANY_FAMILY, Some(on_route), p, false, &mut h),
            "NotifyRouteChange2",
        )?;
        reg.handles.push(h);
    }
    Ok(reg)
}

pub fn spawn(own_iface: String) -> mpsc::Receiver<String> {
    let (out, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let (tx, mut events) = mpsc::unbounded_channel();
        let _reg = match register(tx) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("network monitor unavailable: {e}");
                return;
            }
        };
        while let Some((l, what)) = events.recv().await {
            if l != 0 && luid_by_alias(&own_iface) == Some(l) {
                continue;
            }
            // Debounce: collect the burst that follows (Wi-Fi roaming, resume).
            let deadline = tokio::time::sleep(DEBOUNCE);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    more = events.recv() => if more.is_none() { return },
                }
            }
            if out.send(what.to_string()).await.is_err() {
                return;
            }
        }
    });
    rx
}
