//! Child processes of the service: ssh and ssh-keyscan under a restricted
//! token, tun2socks with the service's token (it must create the Wintun
//! adapter), every one of them in a kill-on-close job object so nothing
//! outlives the service. Output (stdout + stderr) arrives through one pipe.
//!
//! The restricted token is the service's LocalSystem token with every
//! privilege but SeChangeNotify removed, Administrators made deny-only, and
//! restricting SIDs RESTRICTED, Everyone, Users and Authenticated Users: an
//! access check then needs both LocalSystem and one of those groups to be
//! granted, which limits ssh to roughly a standard user's reach. WFP still
//! sees the user as LocalSystem (see `wfp::SYSTEM_SDDL`).

use crate::sshcore::windows_cmdline;
use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::time::Duration;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, HLOCAL, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, PSID, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_ALL_ACCESS,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, ResumeThread,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOW,
};

/// Restricting SIDs: RESTRICTED, Everyone, Users, Authenticated Users.
const RESTRICTING_SIDS: [&str; 4] = ["S-1-5-12", "S-1-1-0", "S-1-5-32-545", "S-1-5-11"];
const ADMINISTRATORS: &str = "S-1-5-32-544";
const STILL_ACTIVE: u32 = 259;

fn ioerr(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

struct Sid(PSID);

impl Sid {
    fn parse(s: &str) -> io::Result<Self> {
        let mut p = PSID::default();
        unsafe { ConvertStringSidToSidW(&HSTRING::from(s), &mut p) }.map_err(ioerr)?;
        Ok(Self(p))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn restricted_token() -> io::Result<Handle> {
    let mut own = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) }.map_err(ioerr)?;
    let own = Handle(own);
    let admins = Sid::parse(ADMINISTRATORS)?;
    let restrict: Vec<Sid> = RESTRICTING_SIDS
        .iter()
        .map(|s| Sid::parse(s))
        .collect::<io::Result<_>>()?;
    let disable = [SID_AND_ATTRIBUTES {
        Sid: admins.0,
        Attributes: 0,
    }];
    let restrict_attrs: Vec<SID_AND_ATTRIBUTES> = restrict
        .iter()
        .map(|s| SID_AND_ATTRIBUTES {
            Sid: s.0,
            Attributes: 0,
        })
        .collect();
    let mut new = HANDLE::default();
    unsafe {
        CreateRestrictedToken(
            own.0,
            DISABLE_MAX_PRIVILEGE,
            Some(&disable),
            None,
            Some(&restrict_attrs),
            &mut new,
        )
    }
    .map_err(ioerr)?;
    Ok(Handle(new))
}

/// A child process in its own kill-on-close job.
pub struct Child {
    process: HANDLE,
    job: HANDLE,
    pub pid: u32,
}

// Process and job handles may be used from any thread.
unsafe impl Send for Child {}
unsafe impl Sync for Child {}

impl Child {
    /// `Some(exit code)` once the process has exited.
    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(self.process, &mut code) }.map_err(ioerr)?;
        Ok((code != STILL_ACTIVE).then_some(code).or_else(|| {
            // STILL_ACTIVE is also a legal exit code: confirm with a wait.
            (unsafe { WaitForSingleObject(self.process, 0) } == WAIT_OBJECT_0).then_some(code)
        }))
    }

    /// Kill the process (and anything it started).
    pub fn kill(&self) {
        unsafe {
            let _ = TerminateJobObject(self.job, 1);
        }
    }

    /// Wait up to `limit` for the process to exit; true when it did.
    pub async fn wait(&self, limit: Duration) -> bool {
        let p = self.process.0 as usize;
        let ms = limit.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        tokio::task::spawn_blocking(move || unsafe { WaitForSingleObject(HANDLE(p as *mut _), ms) } != WAIT_TIMEOUT)
            .await
            .unwrap_or(false)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        unsafe {
            let _ = TerminateJobObject(self.job, 1);
            let _ = CloseHandle(self.process);
            let _ = CloseHandle(self.job);
        }
    }
}

pub struct Spawn<'a> {
    pub exe: &'a Path,
    pub args: &'a [String],
    /// The complete environment (nothing is inherited).
    pub env: &'a [(String, String)],
    pub cwd: &'a Path,
    /// Run under the restricted token (ssh, ssh-keyscan).
    pub restricted: bool,
}

fn env_block(env: &[(String, String)]) -> Vec<u16> {
    let mut vars: Vec<&(String, String)> = env.iter().collect();
    vars.sort_by_key(|(k, _)| k.to_ascii_uppercase());
    let mut b: Vec<u16> = Vec::new();
    for (k, v) in vars {
        b.extend(format!("{k}={v}").encode_utf16());
        b.push(0);
    }
    b.push(0);
    if b.len() == 1 {
        b.push(0);
    }
    b
}

fn inheritable() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: windows::core::BOOL(1),
    }
}

/// Start a child; returns it with the read end of its stdout+stderr pipe.
pub fn spawn(s: &Spawn<'_>) -> io::Result<(Child, File)> {
    let sa = inheritable();
    let (mut rd, mut wr) = (HANDLE::default(), HANDLE::default());
    unsafe { CreatePipe(&mut rd, &mut wr, Some(&sa), 0) }.map_err(ioerr)?;
    let rd = Handle(rd);
    let wr = Handle(wr);
    // Only the write end goes to the child.
    unsafe { SetHandleInformation(rd.0, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) }.map_err(ioerr)?;
    let nul = Handle(
        unsafe {
            CreateFileW(
                &HSTRING::from("NUL"),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                Some(&sa),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(ioerr)?,
    );

    let mut argv = vec![s.exe.to_string_lossy().into_owned()];
    argv.extend(s.args.iter().cloned());
    let mut cmdline: Vec<u16> = windows_cmdline(&argv)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let env = env_block(s.env);
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: nul.0,
        hStdOutput: wr.0,
        hStdError: wr.0,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    let flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    let exe = HSTRING::from(s.exe.as_os_str());
    let cwd = HSTRING::from(s.cwd.as_os_str());
    unsafe {
        if s.restricted {
            let tok = restricted_token()?;
            CreateProcessAsUserW(
                Some(tok.0),
                &exe,
                Some(PWSTR(cmdline.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                Some(env.as_ptr().cast()),
                &cwd,
                &si,
                &mut pi,
            )
        } else {
            CreateProcessW(
                &exe,
                Some(PWSTR(cmdline.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                Some(env.as_ptr().cast()),
                &cwd,
                &si,
                &mut pi,
            )
        }
    }
    .map_err(ioerr)?;
    let thread = Handle(pi.hThread);
    let child = Child {
        process: pi.hProcess,
        job: HANDLE::default(),
        pid: pi.dwProcessId,
    };
    let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(ioerr)?;
    let child = Child { job, ..child };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    unsafe {
        SetInformationJobObject(
            child.job,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }
    .map_err(ioerr)?;
    unsafe { AssignProcessToJobObject(child.job, child.process) }.map_err(ioerr)?;
    unsafe { ResumeThread(thread.0) };
    drop(wr); // the child holds the only write end now: EOF when it exits
    let out = unsafe { File::from_raw_handle(rd.0 .0) };
    std::mem::forget(rd);
    Ok((child, out))
}

/// Run to completion with a time limit; returns (exit code, output).
pub async fn output(s: &Spawn<'_>, limit: Duration) -> io::Result<(u32, Vec<u8>)> {
    let (child, mut out) = spawn(s)?;
    let reader = tokio::task::spawn_blocking(move || {
        let mut buf = Vec::new();
        let _ = io::Read::read_to_end(&mut out, &mut buf);
        buf
    });
    if !child.wait(limit).await {
        child.kill();
        return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
    }
    let code = child.try_wait()?.unwrap_or(1);
    let buf = tokio::time::timeout(Duration::from_secs(2), reader)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    Ok((code, buf))
}

/// Copy a child's output into `buf` until it closes the pipe.
pub fn capture(mut out: File, buf: crate::sshcore::TailBuf) {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 1024];
        while let Ok(n) = io::Read::read(&mut out, &mut chunk) {
            if n == 0 {
                break;
            }
            buf.push(&chunk[..n]);
        }
    });
}
