//! SSH tunnel backend on Windows: the bundled OpenSSH's dynamic forward
//! (`ssh -N -D`) carries TCP, tun2socks turns the Wintun adapter into SOCKS
//! connections, and the in-daemon DNS-over-SOCKS forwarder answers the
//! system resolver (the same pieces as on Linux).
//!
//! Privilege: ssh and ssh-keyscan run under a restricted token (see
//! `token`), tun2socks with the service's token because creating the
//! Wintun adapter needs it; all of them die with the service (job objects).
//! The password reaches ssh only through the one-shot askpass pipe.

use super::askpass::{AskpassServer, Attrs};
use super::token::{self, Child, Spawn};
use crate::cancel::CancelToken;
use crate::driver::ssh::SshOps;
use crate::socks_dns::{socks5_greeting, DnsForwarder};
use crate::sshcore::{
    bundled_openssh, classify_ssh_stderr, keyscan_argv, known_hosts_path, last_line, parse_keyscan, ssh_argv, SshError,
    SshUp, SshUser, StderrClass, TailBuf,
};
use alizy_core::ipc::TunnelStats;
use alizy_core::routing::SSH_DNS_FORWARDER;
use alizy_core::ssh::{HostKey, SshPublic};
use alizy_core::sysprobe::Dependency;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

const READY_DEADLINE: Duration = Duration::from_secs(20);
const READY_POLL: Duration = Duration::from_millis(250);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const KEYSCAN_TIMEOUT: Duration = Duration::from_secs(10);
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const ADAPTER_DEADLINE: Duration = Duration::from_secs(10);
const STOP_GRACE: Duration = Duration::from_secs(3);
const STDERR_CAP: usize = 8 * 1024;
/// Runtime directory: LocalSystem and Administrators full, RESTRICTED read
/// (ssh reads the pinned known_hosts file from here).
pub const RUNTIME_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;RC)";

fn ssh_exe() -> Option<PathBuf> {
    bundled_openssh("ssh.exe").filter(|p| p.is_file())
}

fn keyscan_exe() -> Option<PathBuf> {
    bundled_openssh("ssh-keyscan.exe").filter(|p| p.is_file())
}

fn tun2socks_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    (dir.join("wintun.dll").is_file())
        .then(|| dir.join("tun2socks.exe"))
        .filter(|p| p.is_file())
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// The complete environment of an OpenSSH child: nothing is inherited.
fn child_env(runtime: &Path, extra: &[(String, String)]) -> Vec<(String, String)> {
    let root = system_root();
    let mut env = vec![
        ("SystemRoot".to_string(), root.clone()),
        ("PATH".to_string(), format!(r"{root}\System32")),
        ("USERPROFILE".to_string(), runtime.display().to_string()),
        ("HOME".to_string(), runtime.display().to_string()),
        ("TEMP".to_string(), runtime.display().to_string()),
        ("TMP".to_string(), runtime.display().to_string()),
    ];
    env.extend(extra.iter().cloned());
    env
}

/// Owner SID of `path` as a string (`None` if it cannot be read).
fn owner_sid(path: &Path) -> Option<String> {
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(path.as_os_str()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        )
    };
    if rc.0 != 0 {
        return None;
    }
    let mut s = PWSTR::null();
    let out = unsafe { ConvertSidToStringSidW(owner, &mut s) }
        .ok()
        .and_then(|()| unsafe { s.to_string() }.ok());
    unsafe {
        let _ = LocalFree(Some(HLOCAL(s.0.cast())));
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    out
}

fn trusted_owner(sid: Option<&str>) -> bool {
    matches!(sid, Some("S-1-5-18") | Some("S-1-5-32-544"))
}

/// Make `dir` a folder only the service controls, with exactly the DACL in
/// `sddl` (protected: no inherited entries). Standard users may create
/// folders in ProgramData, so an existing `dir` is trusted only if it is a
/// real folder (not a junction or other reparse point) owned by LocalSystem
/// or Administrators; otherwise it and its contents (possibly planted state)
/// are removed and the folder is created afresh. Run at service start and
/// before any state in it is read.
pub fn secure_dir(dir: &Path, sddl: &str) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if let Ok(md) = std::fs::symlink_metadata(dir) {
        let reparse = md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        if reparse || !md.is_dir() {
            tracing::warn!("{} is not a plain folder; replacing it", dir.display());
            // Removes the link itself, never its target.
            std::fs::remove_dir(dir).or_else(|_| std::fs::remove_file(dir))?;
        } else if !trusted_owner(owner_sid(dir).as_deref()) {
            tracing::warn!("{} is not owned by the system; discarding its contents", dir.display());
            std::fs::remove_dir_all(dir)?;
        }
    }
    let mut attrs = Attrs::from_sddl(sddl)?;
    let sa = attrs.as_raw() as *const windows::Win32::Security::SECURITY_ATTRIBUTES;
    if !dir.exists() {
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        unsafe { CreateDirectoryW(&HSTRING::from(dir.as_os_str()), Some(sa)) }
            .map_err(|e| io::Error::other(e.message()))?;
    }
    // Re-assert the DACL (an administrator may have changed it).
    use windows::Win32::Security::{SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
    let sd = unsafe { (*sa).lpSecurityDescriptor };
    let ok = unsafe {
        SetFileSecurityW(
            &HSTRING::from(dir.as_os_str()),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            windows::Win32::Security::PSECURITY_DESCRIPTOR(sd),
        )
    };
    if ok.as_bool() {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Write the pinned key as `<runtime>/<id>.known_hosts` (inherits the
/// runtime directory's DACL: readable by ssh, writable only by the service).
fn write_known_hosts(runtime: &Path, p: &SshPublic) -> Result<PathBuf, String> {
    let key = p.host_key.as_ref().ok_or("no host key is pinned for this server")?;
    key.validate()?;
    alizy_core::ssh::validate_public(p)?;
    let path = known_hosts_path(runtime, p);
    let _ = std::fs::remove_file(&path);
    let write = || -> io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
        f.write_all(format!("{}\n", key.known_hosts_line(p.host, p.port)).as_bytes())?;
        f.sync_all()
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&path);
        format!("{}: {e}", path.display())
    })?;
    Ok(path)
}

/// Owner pid of the TCP listener on 127.0.0.1:`port`.
fn listener_pid(port: u16) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    const AF_INET: u32 = 2;
    let mut size = 0u32;
    unsafe { GetExtendedTcpTable(None, &mut size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) };
    let mut buf = vec![0u8; size as usize + 1024];
    let rc = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let t = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    let rows: &[MIB_TCPROW_OWNER_PID] =
        unsafe { std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize) };
    rows.iter()
        .find(|r| u16::from_be(r.dwLocalPort as u16) == port)
        .map(|r| r.dwOwningPid)
}

/// tun2socks creates the adapter asynchronously; wait until it exists.
async fn wait_adapter(iface: &str, t2s: &Child, err: &TailBuf) -> Result<(), SshError> {
    let deadline = tokio::time::Instant::now() + ADAPTER_DEADLINE;
    loop {
        if super::iface::luid_by_alias(iface).is_some() {
            return Ok(());
        }
        if let Ok(Some(code)) = t2s.try_wait() {
            return Err(SshError::Other(format!(
                "tun2socks exited ({code}){}",
                suffix(&err.text())
            )));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SshError::Other(format!(
                "tun2socks did not create the network adapter{}",
                suffix(&err.text())
            )));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn suffix(stderr: &str) -> String {
    match last_line(stderr) {
        "" => String::new(),
        l => format!(": {}", alizy_core::redact_keys(l)),
    }
}

/// A running SSH tunnel; dropping it kills both children (job objects).
pub struct WinSshTunnel {
    ssh: Child,
    tun2socks: Child,
    dns: DnsForwarder,
    endpoint: SocketAddr,
    ssh_err: TailBuf,
    t2s_err: TailBuf,
    known_hosts: PathBuf,
    alive_at: u64,
}

async fn keyscan(runtime: &Path, host: IpAddr, port: u16, cancel: &CancelToken) -> Result<HostKey, String> {
    let exe = keyscan_exe().ok_or("the bundled ssh-keyscan.exe is missing; reinstall Alizy")?;
    let args = keyscan_argv(host, port);
    let env = child_env(runtime, &[]);
    let spec = Spawn {
        exe: &exe,
        args: &args,
        env: &env,
        cwd: runtime,
        restricted: true,
    };
    let (_code, out) = tokio::select! {
        r = token::output(&spec, KEYSCAN_TIMEOUT) => r.map_err(|e| format!("could not run ssh-keyscan: {e}"))?,
        () = cancel.cancelled() => return Err(SshError::Cancelled.to_string()),
    };
    parse_keyscan(&String::from_utf8_lossy(&out))
        .ok_or_else(|| format!("{host} port {port} did not present a usable SSH host key"))
}

async fn exit_error(req: &SshUp<'_>, stderr: &str, code: u32) -> SshError {
    let p = &req.cfg.public;
    match classify_ssh_stderr(stderr) {
        Some(StderrClass::AuthFailed) => SshError::AuthFailed,
        Some(StderrClass::HostKeyChanged) => {
            let scanned = keyscan(req.runtime, p.host, p.port, &req.cancel).await;
            if req.cancel.is_cancelled() {
                return SshError::Cancelled;
            }
            match scanned {
                Ok(k) if Some(&k) == p.host_key.as_ref() => SshError::Other(format!(
                    "host key verification failed although the key matches; check {} permissions",
                    req.runtime.display()
                )),
                Ok(k) => SshError::HostKeyChanged(k),
                Err(e) => SshError::Other(format!(
                    "host key verification failed and the server's current key could not be fetched: {e}"
                )),
            }
        }
        None => SshError::Other(format!("ssh exited ({code}){}", suffix(stderr))),
    }
}

/// Poll until ssh's SOCKS listener answers (ssh opens `-D` only after
/// authenticating) and the listener belongs to our ssh process.
async fn wait_ready(req: &SshUp<'_>, ssh: &Child, err: &TailBuf) -> Result<(), SshError> {
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, req.socks_port));
    let deadline = tokio::time::Instant::now() + READY_DEADLINE;
    loop {
        if req.cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }
        match ssh.try_wait() {
            Ok(Some(code)) => {
                tokio::time::sleep(Duration::from_millis(300)).await; // let the reader drain
                return Err(exit_error(req, &err.text(), code).await);
            }
            Ok(None) => {}
            Err(e) => return Err(SshError::Other(format!("ssh: {e}"))),
        }
        let probe = tokio::select! {
            r = tokio::time::timeout(PROBE_TIMEOUT, socks5_greeting(socks)) => matches!(r, Ok(Ok(()))),
            () = req.cancel.cancelled() => return Err(SshError::Cancelled),
        };
        if probe {
            if listener_pid(req.socks_port) == Some(ssh.pid) {
                return Ok(());
            }
            return Err(SshError::Other(format!(
                "another process is listening on the SSH proxy port 127.0.0.1:{}; refusing to use it",
                req.socks_port
            )));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SshError::Other(format!(
                "the SSH connection did not become ready within {} seconds{}",
                READY_DEADLINE.as_secs(),
                suffix(&err.text())
            )));
        }
        tokio::select! {
            () = tokio::time::sleep(READY_POLL) => {}
            () = req.cancel.cancelled() => return Err(SshError::Cancelled),
        }
    }
}

async fn start(req: &SshUp<'_>) -> Result<WinSshTunnel, SshError> {
    let ssh_exe = ssh_exe()
        .ok_or_else(|| SshError::MissingDependency("the bundled OpenSSH client is missing; reinstall Alizy".into()))?;
    let t2s_exe = tun2socks_exe()
        .ok_or_else(|| SshError::MissingDependency("tun2socks.exe or wintun.dll is missing; reinstall Alizy".into()))?;
    let known_hosts = write_known_hosts(req.runtime, &req.cfg.public)
        .map_err(|e| SshError::Other(format!("could not write known_hosts: {e}")))?;
    let r = start_children(req, &ssh_exe, &t2s_exe, known_hosts.clone()).await;
    if r.is_err() {
        let _ = std::fs::remove_file(&known_hosts);
    }
    r
}

async fn start_children(
    req: &SshUp<'_>,
    ssh_exe: &Path,
    t2s_exe: &Path,
    known_hosts: PathBuf,
) -> Result<WinSshTunnel, SshError> {
    let p = &req.cfg.public;
    let askpass = AskpassServer::start(req.cfg.password.clone())
        .map_err(|e| SshError::Other(format!("could not start the password helper: {e}")))?;
    let args = ssh_argv(req.cfg, req.socks_port, req.runtime);
    let env = child_env(req.runtime, &askpass.env());
    let (ssh, out) = token::spawn(&Spawn {
        exe: ssh_exe,
        args: &args,
        env: &env,
        cwd: req.runtime,
        restricted: true,
    })
    .map_err(|e| SshError::Other(format!("could not start ssh: {e}")))?;
    drop(env); // holds the askpass token
    let ssh_err = TailBuf::new(STDERR_CAP);
    token::capture(out, ssh_err.clone());
    wait_ready(req, &ssh, &ssh_err).await?;
    drop(askpass);

    let t2s_args = vec![
        "-device".to_string(),
        format!("tun://{}", req.iface),
        "-proxy".into(),
        format!("socks5://127.0.0.1:{}", req.socks_port),
        "-loglevel".into(),
        "warning".into(),
    ];
    let root = system_root();
    let t2s_env = vec![
        ("SystemRoot".to_string(), root.clone()),
        ("PATH".to_string(), format!(r"{root}\System32")),
    ];
    let cwd = t2s_exe.parent().unwrap_or(req.runtime);
    let (tun2socks, out) = token::spawn(&Spawn {
        exe: t2s_exe,
        args: &t2s_args,
        env: &t2s_env,
        cwd,
        restricted: false,
    })
    .map_err(|e| SshError::Other(format!("could not start tun2socks: {e}")))?;
    let t2s_err = TailBuf::new(STDERR_CAP);
    token::capture(out, t2s_err.clone());
    wait_adapter(req.iface, &tun2socks, &t2s_err).await?;

    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, req.socks_port));
    let dns = DnsForwarder::start(SSH_DNS_FORWARDER, socks, req.upstreams.clone())
        .await
        .map_err(|e| {
            SshError::Other(if e.kind() == io::ErrorKind::AddrInUse {
                format!(
                    "port 53 on {} is in use by another DNS service; SSH profiles need it",
                    SSH_DNS_FORWARDER.ip()
                )
            } else {
                format!("could not start the DNS forwarder on {SSH_DNS_FORWARDER}: {e}")
            })
        })?;
    tracing::debug!(listen = %dns.local_addr(), "SSH tunnel DNS forwarder started");
    Ok(WinSshTunnel {
        ssh,
        tun2socks,
        dns,
        endpoint: SocketAddr::new(p.host, p.port),
        ssh_err,
        t2s_err,
        known_hosts,
        alive_at: crate::resolver::now(),
    })
}

impl WinSshTunnel {
    async fn stop(self) {
        let Self {
            ssh,
            tun2socks,
            dns,
            known_hosts,
            ..
        } = self;
        dns.stop();
        for (name, c) in [("ssh", &ssh), ("tun2socks", &tun2socks)] {
            c.kill();
            if !c.wait(STOP_GRACE).await {
                tracing::warn!("{name} (pid {}) did not exit within {}s", c.pid, STOP_GRACE.as_secs());
            }
        }
        let _ = std::fs::remove_file(&known_hosts);
    }

    fn try_exited(&mut self) -> Option<String> {
        let r = self.check_children();
        if r.is_some() {
            self.ssh.kill();
            self.tun2socks.kill();
        }
        r
    }

    fn check_children(&mut self) -> Option<String> {
        match self.ssh.try_wait() {
            Ok(Some(code)) => {
                let why = match classify_ssh_stderr(&self.ssh_err.text()) {
                    Some(StderrClass::AuthFailed) => ": authentication failed".to_string(),
                    Some(StderrClass::HostKeyChanged) => ": host key verification failed".to_string(),
                    None => suffix(&self.ssh_err.text()),
                };
                return Some(format!("ssh exited ({code}){why}"));
            }
            Err(e) => return Some(format!("ssh: {e}")),
            Ok(None) => {}
        }
        match self.tun2socks.try_wait() {
            Ok(Some(code)) => return Some(format!("tun2socks exited ({code}){}", suffix(&self.t2s_err.text()))),
            Err(e) => return Some(format!("tun2socks: {e}")),
            Ok(None) => {}
        }
        self.alive_at = crate::resolver::now();
        None
    }

    fn stats(&self, iface: &str) -> TunnelStats {
        use windows::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
        let mut row = MIB_IF_ROW2::default();
        let (rx, tx) = match super::iface::luid_by_alias(iface) {
            Some(l) => {
                row.InterfaceLuid = super::iface::luid(l);
                if unsafe { GetIfEntry2(&mut row) }.is_ok() {
                    (row.InOctets, row.OutOctets)
                } else {
                    (0, 0)
                }
            }
            None => (0, 0),
        };
        TunnelStats {
            rx_bytes: rx,
            tx_bytes: tx,
            last_handshake: self.alive_at,
            endpoint: Some(self.endpoint),
        }
    }
}

/// [`SshOps`] for Windows.
pub struct WinSsh {
    pub runtime: PathBuf,
}

impl SshOps for WinSsh {
    type Tunnel = WinSshTunnel;

    async fn start(&self, req: SshUp<'_>) -> Result<WinSshTunnel, SshError> {
        start(&req).await
    }

    async fn stop(&self, t: WinSshTunnel) {
        t.stop().await
    }

    fn try_exited(&self, t: &mut WinSshTunnel) -> Option<String> {
        t.try_exited()
    }

    fn stats(&self, t: &WinSshTunnel, iface: &str) -> TunnelStats {
        t.stats(iface)
    }

    async fn keyscan(&self, _user: SshUser, host: IpAddr, port: u16, cancel: &CancelToken) -> Result<HostKey, String> {
        keyscan(&self.runtime, host, port, cancel).await
    }

    /// Bundled OpenSSH (with its version checked), tun2socks and Wintun.
    async fn missing(&self, _user: SshUser) -> Vec<Dependency> {
        let ssh_v = match ssh_exe() {
            Some(exe) => {
                let args = vec!["-V".to_string()];
                let env = child_env(&self.runtime, &[]);
                let spec = Spawn {
                    exe: &exe,
                    args: &args,
                    env: &env,
                    cwd: &self.runtime,
                    restricted: true,
                };
                token::output(&spec, VERSION_TIMEOUT)
                    .await
                    .ok()
                    .map(|(_, out)| String::from_utf8_lossy(&out).into_owned())
            }
            None => None,
        };
        alizy_core::sysprobe::compute_ssh_missing(
            |e| match e {
                "ssh" => ssh_exe().is_some(),
                "ssh-keyscan" => keyscan_exe().is_some(),
                "badvpn-tun2socks" => tun2socks_exe().is_some(),
                _ => false,
            },
            ssh_v.as_deref(),
        )
    }
}
