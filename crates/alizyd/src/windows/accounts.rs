//! Local accounts: the `Alizy Users` group (who may use the service), the
//! console user the installer adds to it, and token checks for pipe clients.

use std::ffi::c_void;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::NetworkManagement::NetManagement::{
    NetLocalGroupAdd, NetLocalGroupAddMembers, LOCALGROUP_INFO_1, LOCALGROUP_MEMBERS_INFO_3,
};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows::Win32::Security::{
    CheckTokenMembership, GetTokenInformation, LookupAccountNameW, TokenUser, PSID, SID_NAME_USE, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::System::RemoteDesktop::{
    WTSDomainName, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
};

pub const GROUP: &str = "Alizy Users";
const ERROR_ALIAS_EXISTS: u32 = 1379;
const NERR_GROUP_EXISTS: u32 = 2223;
const ERROR_MEMBER_IN_ALIAS: u32 = 1378;
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
pub const SID_SYSTEM: &str = "S-1-5-18";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Create `Alizy Users` if it does not exist.
pub fn ensure_group() -> Result<(), String> {
    let mut name = wide(GROUP);
    let mut comment = wide("Accounts that may use the Alizy VPN service");
    let info = LOCALGROUP_INFO_1 {
        lgrpi1_name: PWSTR(name.as_mut_ptr()),
        lgrpi1_comment: PWSTR(comment.as_mut_ptr()),
    };
    let rc = unsafe { NetLocalGroupAdd(PCWSTR::null(), 1, &info as *const _ as *const u8, None) };
    match rc {
        0 | ERROR_ALIAS_EXISTS | NERR_GROUP_EXISTS => Ok(()),
        e => Err(format!("creating the {GROUP} group failed (error {e})")),
    }
}

/// Add `DOMAIN\name` (or `name`) to `Alizy Users`.
pub fn add_member(account: &str) -> Result<(), String> {
    ensure_group()?;
    let mut acc = wide(account);
    let m = LOCALGROUP_MEMBERS_INFO_3 {
        lgrmi3_domainandname: PWSTR(acc.as_mut_ptr()),
    };
    let rc =
        unsafe { NetLocalGroupAddMembers(PCWSTR::null(), &HSTRING::from(GROUP), 3, &m as *const _ as *const u8, 1) };
    match rc {
        0 | ERROR_MEMBER_IN_ALIAS => Ok(()),
        e => Err(format!("adding {account} to {GROUP} failed (error {e})")),
    }
}

fn wts_string(session: u32, class: windows::Win32::System::RemoteDesktop::WTS_INFO_CLASS) -> Option<String> {
    let mut p = PWSTR::null();
    let mut n = 0u32;
    unsafe { WTSQuerySessionInformationW(None, session, class, &mut p, &mut n) }.ok()?;
    let s = unsafe { p.to_string() }.ok();
    unsafe { WTSFreeMemory(p.0 as *mut c_void) };
    s.filter(|s| !s.is_empty())
}

/// `DOMAIN\user` signed in at the physical console (the person who will
/// use Alizy, not the administrator who may have approved the installer).
pub fn console_user() -> Option<String> {
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return None;
    }
    let user = wts_string(session, WTSUserName)?;
    Some(match wts_string(session, WTSDomainName) {
        Some(d) => format!(r"{d}\{user}"),
        None => user,
    })
}

/// A SID owned by `LocalFree`.
pub struct Sid(pub PSID);

impl Sid {
    pub fn parse(s: &str) -> Option<Self> {
        let mut p = PSID::default();
        unsafe { ConvertStringSidToSidW(&HSTRING::from(s), &mut p) }.ok()?;
        Some(Self(p))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

fn sid_string(p: PSID) -> Option<String> {
    let mut s = PWSTR::null();
    unsafe { ConvertSidToStringSidW(p, &mut s) }.ok()?;
    let out = unsafe { s.to_string() }.ok();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
    }
    out
}

/// String SID of `Alizy Users` (for the pipe DACL).
pub fn group_sid() -> Option<String> {
    let name = HSTRING::from(GROUP);
    let (mut sid_len, mut dom_len) = (0u32, 0u32);
    let mut use_ = SID_NAME_USE::default();
    let _ = unsafe { LookupAccountNameW(PCWSTR::null(), &name, None, &mut sid_len, None, &mut dom_len, &mut use_) };
    if sid_len == 0 {
        return None;
    }
    let mut sid = vec![0u8; sid_len as usize];
    let mut dom = vec![0u16; dom_len as usize + 1];
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            &name,
            Some(PSID(sid.as_mut_ptr().cast())),
            &mut sid_len,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut dom_len,
            &mut use_,
        )
    }
    .ok()?;
    sid_string(PSID(sid.as_mut_ptr().cast()))
}

/// Facts about a client token (impersonation token of a pipe client).
pub struct TokenFacts {
    pub sid: String,
    pub member: bool,
    pub admin: bool,
}

/// Inspect `token`: its user SID, `Alizy Users` membership (as enabled in
/// this token, i.e. effective for this sign-in) and Administrators/SYSTEM.
pub fn token_facts(token: HANDLE) -> Option<TokenFacts> {
    let mut len = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut len) };
    let mut buf = vec![0u8; len as usize];
    unsafe { GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len) }.ok()?;
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let sid = sid_string(user.User.Sid)?;
    let is_member = |s: &str| -> bool {
        let Some(g) = Sid::parse(s) else { return false };
        let mut yes = windows::core::BOOL(0);
        unsafe { CheckTokenMembership(Some(token), g.0, &mut yes) }.is_ok() && yes.as_bool()
    };
    let member = group_sid().is_some_and(|g| is_member(&g));
    let admin = sid == SID_SYSTEM || is_member(SID_ADMINISTRATORS);
    Some(TokenFacts { sid, member, admin })
}

/// Open the calling thread's (impersonation) token for queries.
pub fn thread_token() -> Option<HANDLE> {
    use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    let mut h = HANDLE::default();
    unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut h) }.ok()?;
    Some(h)
}

pub fn close(h: HANDLE) {
    unsafe {
        let _ = CloseHandle(h);
    }
}
