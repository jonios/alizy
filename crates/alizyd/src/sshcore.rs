//! Platform-neutral parts of the SSH tunnel backend: errors, stderr
//! classification, OpenSSH argv, host-key scanning output and the bring-up
//! request. The OS-specific process handling lives in `linux::ssh` and
//! `windows::ssh`.

use crate::cancel::CancelToken;
use alizy_core::ipc::ErrorCode;
use alizy_core::ssh::{HostKey, SshConfig, SshPublic};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use tokio::io::{AsyncRead, AsyncReadExt};
#[cfg(unix)]
use tokio::task::JoinHandle;

/// The OS null device (OpenSSH's `-F` / known-hosts placeholder).
pub const NULL_FILE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// The identity the SSH children run as: `alizy-ssh`'s (uid, primary gid).
#[cfg(unix)]
pub type SshUser = (u32, u32);

/// The identity the SSH children run as: a restricted token derived from the
/// service's (see `windows::token`); there is nothing to configure.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshUser;

/// The uid the Linux firewall exempts for ssh's traffic.
#[cfg(unix)]
pub fn ssh_uid(u: SshUser) -> Option<u32> {
    Some(u.0)
}

#[cfg(windows)]
pub fn ssh_uid(_: SshUser) -> Option<u32> {
    None
}

/// Folder of the bundled Win32-OpenSSH under the install directory.
pub const BUNDLED_OPENSSH_DIR: &str = "openssh";

/// The bundled OpenSSH executable `name` (`ssh.exe`, `ssh-keyscan.exe`) next
/// to the running alizyd.exe.
pub fn bundled_openssh(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join(BUNDLED_OPENSSH_DIR).join(name))
}

/// WFP app IDs (lower-cased) of the OpenSSH executables that may reach the
/// SSH server: ssh first, then ssh-keyscan. Empty on Linux.
pub fn ssh_client_ids() -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    ["ssh.exe", "ssh-keyscan.exe"]
        .iter()
        .filter_map(|n| bundled_openssh(n))
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .collect()
}

#[cfg(any(windows, test))]
/// A Windows command line from argv, quoted the way the Microsoft C runtime
/// (`CommandLineToArgvW`) splits it again.
pub fn windows_cmdline(argv: &[String]) -> String {
    let mut out = String::new();
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if !a.is_empty() && !a.contains([' ', '\t', '\n', '\x0b', '"']) {
            out.push_str(a);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for c in a.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                c => {
                    out.extend(std::iter::repeat_n('\\', backslashes));
                    out.push(c);
                    backslashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
    }
    out
}

/// Executables allowed to use ssh's SOCKS port (WFP app IDs, lower-cased):
/// tun2socks and the service itself. Empty on Linux (uid-based rules).
pub fn ssh_app_ids() -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let Ok(exe) = std::env::current_exe() else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    if let Some(dir) = exe.parent() {
        ids.push(dir.join("tun2socks.exe").to_string_lossy().to_ascii_lowercase());
    }
    ids.push(exe.to_string_lossy().to_ascii_lowercase());
    ids
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SshError {
    #[error("the SSH server's host key has changed (it now presents {}); refusing to connect", .0.fingerprint_sha256())]
    HostKeyChanged(HostKey),
    #[error("authentication failed: the SSH server rejected the username or password")]
    AuthFailed,
    #[error("{0}")]
    MissingDependency(String),
    #[error("{0}")]
    Other(String),
    /// The user disconnected (or connected elsewhere) during bring-up.
    #[error("the connection attempt was cancelled")]
    Cancelled,
}

impl SshError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::HostKeyChanged(_) => ErrorCode::HostKeyChanged,
            Self::AuthFailed => ErrorCode::AuthFailed,
            Self::MissingDependency(_) => ErrorCode::MissingDependency,
            Self::Other(_) => ErrorCode::Tunnel,
            Self::Cancelled => ErrorCode::Cancelled,
        }
    }

    pub fn host_key(&self) -> Option<HostKey> {
        match self {
            Self::HostKeyChanged(k) => Some(k.clone()),
            _ => None,
        }
    }
}

/// What ssh's stderr says about why it exited. A changed key carries no key
/// material in stderr, so [`start`] fetches the new key with `ssh-keyscan`
/// to build [`SshError::HostKeyChanged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StderrClass {
    HostKeyChanged,
    AuthFailed,
}

pub fn classify_ssh_stderr(stderr: &str) -> Option<StderrClass> {
    if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") || stderr.contains("Host key verification failed") {
        Some(StderrClass::HostKeyChanged)
    } else if stderr.contains("Permission denied") {
        Some(StderrClass::AuthFailed)
    } else {
        None
    }
}

/// Last non-empty line (ssh's actual complaint), trimmed.
pub fn last_line(s: &str) -> &str {
    s.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("")
}

/// Everything needed to bring an SSH tunnel up.
pub struct SshUp<'a> {
    pub iface: &'a str,
    pub cfg: &'a SshConfig,
    /// The identity ssh runs as (Linux: `alizy-ssh`'s uid and primary gid).
    #[cfg_attr(windows, allow(dead_code))]
    pub user: SshUser,
    pub runtime: &'a Path,
    /// Loopback port for `ssh -D`, chosen (and allowed in the firewall) by the engine.
    pub socks_port: u16,
    pub upstreams: Vec<IpAddr>,
    #[cfg_attr(windows, allow(dead_code))]
    pub ipv6: bool,
    /// Bumped by the engine (without its lock) when the user disconnects.
    pub cancel: CancelToken,
}

/// Bounded tail of a child's stderr.
#[derive(Clone)]
pub struct TailBuf {
    cap: usize,
    buf: Arc<Mutex<VecDeque<u8>>>,
}

impl TailBuf {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            buf: Arc::new(Mutex::new(VecDeque::with_capacity(cap))),
        }
    }

    pub fn push(&self, bytes: &[u8]) {
        let mut b = self.buf.lock().unwrap();
        b.extend(bytes);
        let excess = b.len().saturating_sub(self.cap);
        b.drain(..excess);
    }

    pub fn text(&self) -> String {
        let b = self.buf.lock().unwrap();
        String::from_utf8_lossy(&b.iter().copied().collect::<Vec<u8>>()).into_owned()
    }
}

#[cfg(unix)]
pub(crate) fn capture(mut r: impl AsyncRead + Unpin + Send + 'static, buf: TailBuf) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut chunk = [0u8; 1024];
        while let Ok(n) = r.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            buf.push(&chunk[..n]);
        }
    })
}

pub fn known_hosts_path(runtime: &Path, p: &SshPublic) -> PathBuf {
    runtime.join(format!("{}.known_hosts", alizy_core::ssh::fingerprint(p)))
}

/// `ssh` arguments (program excluded). The destination is the literal IP from
/// the profile, the same address the firewall's TCP exception names.
pub fn ssh_argv(cfg: &SshConfig, socks_port: u16, runtime: &Path) -> Vec<String> {
    let p = &cfg.public;
    let kh = known_hosts_path(runtime, p);
    let mut v: Vec<String> = vec![
        "-N".into(),
        "-D".into(),
        format!("127.0.0.1:{socks_port}"),
        "-p".into(),
        p.port.to_string(),
        "-F".into(),
        NULL_FILE.into(),
    ];
    for o in [
        "ExitOnForwardFailure=yes".to_string(),
        "ServerAliveInterval=15".into(),
        "ServerAliveCountMax=3".into(),
        "StrictHostKeyChecking=yes".into(),
        format!("UserKnownHostsFile={}", kh.display()),
        format!("GlobalKnownHostsFile={NULL_FILE}"),
        "PubkeyAuthentication=no".into(),
        "PreferredAuthentications=password,keyboard-interactive".into(),
        "NumberOfPasswordPrompts=1".into(),
        "BatchMode=no".into(),
    ] {
        v.push("-o".into());
        v.push(o);
    }
    v.push("--".into());
    v.push(format!("{}@{}", p.username, p.host));
    v
}

pub fn keyscan_argv(host: IpAddr, port: u16) -> Vec<String> {
    [
        "-T".to_string(),
        "8".into(),
        "-t".into(),
        "ed25519,ecdsa,rsa".into(),
        "-p".into(),
        port.to_string(),
        host.to_string(),
    ]
    .into()
}

/// First usable key from `ssh-keyscan` output, preferring ed25519 > ecdsa > rsa.
pub fn parse_keyscan(out: &str) -> Option<HostKey> {
    let rank = |t: &str| match t {
        "ssh-ed25519" => Some(0),
        t if t.starts_with("ecdsa-sha2-") => Some(1),
        "ssh-rsa" => Some(2),
        _ => None,
    };
    out.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (_host, t, k) = (f.next()?, f.next()?, f.next()?);
            let key = HostKey {
                key_type: t.into(),
                key_b64: k.into(),
            };
            let r = rank(t)?;
            key.validate().ok()?;
            Some((r, key))
        })
        .min_by_key(|(r, _)| *r)
        .map(|(_, k)| k)
}

/// A loopback TCP port that was free a moment ago.
pub fn pick_loopback_port() -> io::Result<u16> {
    let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(l.local_addr()?.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn windows_cmdline_quotes_like_the_crt() {
        assert_eq!(windows_cmdline(&v(&["ssh.exe", "-N"])), "ssh.exe -N");
        assert_eq!(
            windows_cmdline(&v(&[
                r"C:\Program Files\Alizy\ssh.exe",
                "-o",
                r"UserKnownHostsFile=C:\x y\kh"
            ])),
            r#""C:\Program Files\Alizy\ssh.exe" -o "UserKnownHostsFile=C:\x y\kh""#
        );
        assert_eq!(windows_cmdline(&v(&[""])), r#""""#);
        assert_eq!(windows_cmdline(&v(&[r#"a"b"#])), r#""a\"b""#);
        // Trailing backslashes before the closing quote are doubled.
        assert_eq!(
            windows_cmdline(&v(&[r"C:\dir with space\"])),
            r#""C:\dir with space\\""#
        );
        // Backslashes not followed by a quote stay single.
        assert_eq!(windows_cmdline(&v(&[r"C:\a\b"])), r"C:\a\b");
    }
}
