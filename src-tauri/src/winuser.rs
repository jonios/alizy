//! Windows account facts the GUI needs to explain a refused pipe connection.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserGetLocalGroups, LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH,
};
use windows::Win32::System::WindowsProgramming::GetUserNameW;

/// Name of the local group whose members may use the Alizy service.
pub const ALIZY_USERS: &str = "Alizy Users";

fn current_user() -> Option<Vec<u16>> {
    let mut buf = vec![0u16; 257];
    let mut len = buf.len() as u32;
    unsafe { GetUserNameW(Some(PWSTR(buf.as_mut_ptr())), &mut len) }.ok()?;
    buf.truncate(len as usize); // includes the terminating NUL
    Some(buf)
}

/// Whether the current account is in `Alizy Users` according to the account
/// database (not the session token, which only changes after a new sign-in).
pub fn in_alizy_users() -> Option<bool> {
    let user = current_user()?;
    let mut buf: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    let rc = unsafe {
        NetUserGetLocalGroups(
            PCWSTR::null(),
            PCWSTR(user.as_ptr()),
            0,
            LG_INCLUDE_INDIRECT,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
        )
    };
    if rc != 0 || buf.is_null() {
        return None;
    }
    let entries = unsafe { std::slice::from_raw_parts(buf as *const LOCALGROUP_USERS_INFO_0, read as usize) };
    let found = entries.iter().any(|e| {
        let name = unsafe { e.lgrui0_name.to_string() }.unwrap_or_default();
        name.eq_ignore_ascii_case(ALIZY_USERS)
    });
    unsafe {
        let _ = NetApiBufferFree(Some(buf as *const _));
    }
    Some(found)
}
