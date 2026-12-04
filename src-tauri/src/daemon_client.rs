//! Client for alizyd's IPC protocol (Unix socket on Linux, named pipe on Windows). One connection per request keeps
//! the client stateless; requests carrying keys are zeroized after sending.

use alizy_core::ipc::{Command, IpcError, Payload, Request, Response, DEFAULT_ADDR, MAX_MESSAGE_BYTES};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct DaemonClient {
    path: String,
}

impl Default for DaemonClient {
    fn default() -> Self {
        Self {
            path: std::env::var("ALIZY_SOCKET").unwrap_or_else(|_| DEFAULT_ADDR.to_string()),
        }
    }
}

#[cfg(unix)]
fn explain_connect_error(e: &std::io::Error, path: &str) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound
            if !["/usr/bin/alizyd", "/usr/local/bin/alizyd"]
                .iter()
                .any(|p| std::path::Path::new(p).exists()) =>
        {
            "The Alizy service (alizyd) is not installed. The app cannot connect or protect anything without it. \
             Download alizy-installer from https://github.com/jonios/alizy/releases/latest and run it; it installs the service and asks for your password."
                .to_string()
        }
        std::io::ErrorKind::NotFound => format!(
            "The Alizy service (alizyd) is not running: {path} does not exist. Start it with `sudo systemctl enable --now alizyd`."
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "Permission denied on {path}. Your session is not in the `alizy` group yet: add it with `sudo usermod -aG alizy $USER`, then log out completely and log back in. If `id -nG` still does not list `alizy`, your systemd user manager outlived the logout (lingering, uwsm, another open session): reboot once."
        ),
        std::io::ErrorKind::ConnectionRefused => "The Alizy service is not accepting connections (it may be restarting).".into(),
        _ => format!("Cannot reach the Alizy service: {e}"),
    }
}

/// Pipe access was denied. `member` = the user is already in `Alizy Users`
/// (membership only applies to sessions started after it was granted).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn explain_denied(member: bool) -> String {
    if member {
        "You were added to the Alizy Users group, but Windows applies it only to new sessions. Sign out of Windows and sign back in once, then open Alizy again."
            .to_string()
    } else {
        "Your Windows account is not in the Alizy Users group, so the Alizy service refuses it. Run the Alizy installer again from this account, or ask an administrator to run `alizyd --add-user <your account>`."
            .to_string()
    }
}

#[cfg(windows)]
fn explain_connect_error(e: &std::io::Error, _path: &str) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "The Alizy service is not running. Reinstall Alizy, or start the service from Services (alizyd) as an administrator.".to_string(),
        std::io::ErrorKind::PermissionDenied => explain_denied(crate::winuser::in_alizy_users().unwrap_or(false)),
        _ => format!("Cannot reach the Alizy service: {e}"),
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[cfg(unix)]
async fn connect(path: &str) -> std::io::Result<Box<dyn Stream>> {
    Ok(Box::new(tokio::net::UnixStream::connect(path).await?))
}

/// Read + write-data only: members may talk to the service but not add pipe
/// instances (FILE_CREATE_PIPE_INSTANCE shares a bit with FILE_APPEND_DATA).
#[cfg(windows)]
pub(crate) const PIPE_CLIENT_ACCESS: u32 = 0x0012_0089 | 0x0000_0002; // FILE_GENERIC_READ | FILE_WRITE_DATA

#[cfg(windows)]
async fn connect(path: &str) -> std::io::Result<Box<dyn Stream>> {
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    const ERROR_PIPE_BUSY: i32 = 231;
    // Synchronous part: no raw handle may live across an await.
    let open = || -> std::io::Result<Option<NamedPipeClient>> {
        let h = unsafe {
            CreateFileW(
                &HSTRING::from(path),
                PIPE_CLIENT_ACCESS,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                // The service may identify us, never act as us.
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };
        let h = match h {
            Ok(h) => h,
            Err(e) if e.code().0 & 0xFFFF == ERROR_PIPE_BUSY => return Ok(None),
            Err(e) => return Err(std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF)),
        };
        let owned = crate::winuser::pipe_owned_by_service(h);
        let client = unsafe { NamedPipeClient::from_raw_handle(h.0) }?;
        if !owned {
            return Err(std::io::Error::other(
                "refusing to talk to \\\\.\\pipe\\alizyd: it is not owned by the Alizy service (another program created it)",
            ));
        }
        Ok(Some(client))
    };
    loop {
        match open()? {
            Some(c) => return Ok(Box::new(c)),
            // All instances busy: the caller's timeout bounds this loop.
            None => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// Why a daemon call failed: an error the daemon returned (with its code and
/// optional host key), or a local transport problem.
#[derive(Debug, Clone)]
pub enum CallError {
    Ipc(IpcError),
    Local(String),
}

impl CallError {
    pub fn into_message(self) -> String {
        match self {
            Self::Ipc(e) => e.message,
            Self::Local(m) => m,
        }
    }
}

impl DaemonClient {
    pub async fn call(&self, command: Command, timeout: Duration) -> Result<Payload, String> {
        self.call_ipc(command, timeout).await.map_err(CallError::into_message)
    }

    /// Like [`call`](Self::call) but keeps the daemon's structured error.
    pub async fn call_ipc(&self, command: Command, timeout: Duration) -> Result<Payload, CallError> {
        use CallError::Local;
        let fut = async {
            let mut s = connect(&self.path)
                .await
                .map_err(|e| Local(explain_connect_error(&e, &self.path)))?;
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let mut line =
                Zeroizing::new(serde_json::to_vec(&Request { id, command }).map_err(|e| Local(e.to_string()))?);
            line.push(b'\n');
            s.write_all(&line).await.map_err(|e| Local(e.to_string()))?;
            drop(line);
            let mut reader = BufReader::new(s);
            let mut buf = Vec::new();
            (&mut reader)
                .take(MAX_MESSAGE_BYTES as u64 * 8)
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|e| Local(e.to_string()))?;
            if buf.is_empty() {
                return Err(Local(
                    "the service closed the connection (permission denied or protocol error)".to_string(),
                ));
            }
            let resp: Response =
                serde_json::from_slice(&buf).map_err(|e| Local(format!("invalid response from service: {e}")))?;
            if resp.id != id && resp.id != 0 {
                return Err(Local("mismatched response from service".into()));
            }
            resp.result.map_err(CallError::Ipc)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| Local("the Alizy service did not respond in time".to_string()))?
    }

    pub async fn quick(&self, command: Command) -> Result<Payload, String> {
        self.call(command, Duration::from_secs(8)).await
    }
}

#[cfg(test)]
mod tests {
    use super::explain_denied;

    #[test]
    fn explain_access_denied_when_member_pending() {
        assert!(explain_denied(true).contains("Sign out"));
        assert!(explain_denied(false).contains("Alizy Users"));
    }
}
