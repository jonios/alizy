//! Windows account facts the GUI needs to explain a refused pipe connection.

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH,
};
use windows::Win32::Security::{EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Name of the local group whose members may use the Alizy service.
pub const ALIZY_USERS: &str = "Alizy Users";
const NERR_GROUP_NOT_FOUND: u32 = 2220;
const ERROR_NO_SUCH_ALIAS: u32 = 1376;

/// Whether the current account is a direct member of `Alizy Users`
/// according to the account database (not the session token, which only
/// changes after a new sign-in). Compared by SID, so local, domain,
/// Microsoft and Entra ID accounts all work. `None` = could not tell.
pub fn in_alizy_users() -> Option<bool> {
    // Current user's SID from the process token.
    let mut tok = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) }.ok()?;
    let mut len = 0u32;
    let _ = unsafe { GetTokenInformation(tok, TokenUser, None, 0, &mut len) };
    let mut user = vec![0u8; len as usize];
    let got = unsafe { GetTokenInformation(tok, TokenUser, Some(user.as_mut_ptr().cast()), len, &mut len) };
    unsafe {
        let _ = CloseHandle(tok);
    }
    got.ok()?;
    let me = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };

    let mut buf: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    let rc = unsafe {
        NetLocalGroupGetMembers(
            PCWSTR::null(),
            &HSTRING::from(ALIZY_USERS),
            0,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            None,
        )
    };
    if rc == NERR_GROUP_NOT_FOUND || rc == ERROR_NO_SUCH_ALIAS {
        return Some(false);
    }
    if rc != 0 || buf.is_null() {
        return None;
    }
    let members = unsafe { std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_0, read as usize) };
    let found = members.iter().any(|m| unsafe { EqualSid(m.lgrmi0_sid, me) }.is_ok());
    unsafe {
        let _ = NetApiBufferFree(Some(buf as *const _));
    }
    Some(found)
}

/// Whether the pipe at `h` was created by the service: its owner is
/// LocalSystem or Administrators, which a squatting user cannot forge.
pub fn pipe_owned_by_service(h: HANDLE) -> bool {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let rc = unsafe {
        GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
    };
    if rc.0 != 0 {
        return false;
    }
    let mut s = windows::core::PWSTR::null();
    let sid = unsafe { ConvertSidToStringSidW(owner, &mut s) }
        .ok()
        .and_then(|()| unsafe { s.to_string() }.ok());
    unsafe {
        let _ = LocalFree(Some(HLOCAL(s.0.cast())));
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    matches!(sid.as_deref(), Some("S-1-5-18") | Some("S-1-5-32-544"))
}
