//! One-shot askpass helper for SSH passwords on Windows (see `crate::askpass`
//! for the Linux design this mirrors).
//!
//! ssh runs `$SSH_ASKPASS "<prompt>"`, i.e. alizyd.exe itself, as the same
//! restricted token. The client connects to a per-attempt named pipe whose
//! DACL admits only LocalSystem and RESTRICTED tokens, sends the random
//! 256-bit token from its environment, and prints the password it receives.
//! One success ends the server; bad tokens are dropped without consuming it.
//! The password never appears in argv, the environment, a file or a log.

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ServerOptions;
use windows::core::HSTRING;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use zeroize::Zeroizing;

pub const LIFETIME: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const ENV_PIPE: &str = "ALIZY_ASKPASS_PIPE";
const ENV_TOKEN: &str = "ALIZY_ASKPASS_TOKEN";
/// LocalSystem: full; RESTRICTED tokens (ssh's): read/write.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GRGW;;;RC)";

fn random_token() -> Zeroizing<String> {
    // Two v4 UUIDs (OS CSPRNG): 244 random bits.
    let mut s = Zeroizing::new(String::with_capacity(64));
    for _ in 0..2 {
        s.push_str(&uuid::Uuid::new_v4().simple().to_string());
    }
    s
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Owned security attributes from an SDDL string.
pub(crate) struct Attrs {
    sd: PSECURITY_DESCRIPTOR,
    sa: SECURITY_ATTRIBUTES,
}

// The descriptor is owned and only read by the kernel when a pipe is created.
unsafe impl Send for Attrs {}

impl Attrs {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Box<Self>> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)
        }
        .map_err(|e| io::Error::other(e.to_string()))?;
        let mut b = Box::new(Self {
            sd,
            sa: SECURITY_ATTRIBUTES::default(),
        });
        b.sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: b.sd.0,
            bInheritHandle: false.into(),
        };
        Ok(b)
    }

    pub(crate) fn as_raw(&mut self) -> *mut c_void {
        &mut self.sa as *mut SECURITY_ATTRIBUTES as *mut c_void
    }
}

impl Drop for Attrs {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.sd.0)));
        }
    }
}

pub struct AskpassServer {
    name: String,
    token: Zeroizing<String>,
    exe: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl AskpassServer {
    pub fn start(password: Zeroizing<String>) -> io::Result<Self> {
        if password.contains(['\n', '\r']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passwords containing line breaks are not supported",
            ));
        }
        let exe = std::env::current_exe()?;
        let name = format!(r"\\.\pipe\alizy-askpass-{}", uuid::Uuid::new_v4().simple());
        let token = random_token();
        let mut attrs = Attrs::from_sddl(PIPE_SDDL)?;
        // Create the first instance now so a squatter cannot take the name.
        let first = unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&name, attrs.as_raw())
        }?;
        let (n, t) = (name.clone(), token.clone());
        let task = tokio::spawn(async move {
            let _ = tokio::time::timeout(LIFETIME, serve(first, attrs, n, t, password)).await;
        });
        Ok(Self { name, token, exe, task })
    }

    pub fn env(&self) -> Vec<(String, String)> {
        vec![
            ("SSH_ASKPASS".into(), self.exe.to_string_lossy().into_owned()),
            ("SSH_ASKPASS_REQUIRE".into(), "force".into()),
            ("DISPLAY".into(), ":0".into()),
            (ENV_PIPE.into(), self.name.clone()),
            (ENV_TOKEN.into(), self.token.as_str().to_owned()),
        ]
    }
}

impl Drop for AskpassServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    mut server: tokio::net::windows::named_pipe::NamedPipeServer,
    mut attrs: Box<Attrs>,
    name: String,
    token: Zeroizing<String>,
    password: Zeroizing<String>,
) {
    loop {
        if server.connect().await.is_err() {
            return;
        }
        // Next instance first, so the name never disappears between clients.
        let next = unsafe {
            ServerOptions::new()
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&name, attrs.as_raw())
        };
        if handle(&mut server, &token, &password).await {
            return;
        }
        match next {
            Ok(n) => server = n,
            Err(_) => return,
        }
    }
}

async fn handle(stream: &mut tokio::net::windows::named_pipe::NamedPipeServer, token: &str, password: &str) -> bool {
    let fut = async {
        let mut line = Zeroizing::new(String::new());
        let mut r = BufReader::new(&mut *stream);
        r.read_line(&mut line).await.ok()?;
        if !ct_eq(line.trim_end().as_bytes(), token.as_bytes()) {
            return None;
        }
        let mut out = Zeroizing::new(Vec::with_capacity(password.len() + 1));
        out.extend_from_slice(password.as_bytes());
        out.push(b'\n');
        stream.write_all(&out).await.ok()?;
        stream.flush().await.ok()
    };
    matches!(tokio::time::timeout(IO_TIMEOUT, fut).await, Ok(Some(())))
}

/// ssh's call: exactly one argument (the prompt) and our pipe in the
/// environment; `alizyd --askpass PROMPT` is accepted too.
pub fn invoked_as_client() -> bool {
    if std::env::var_os(ENV_PIPE).is_none() {
        return false;
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    args.len() == 1 || (args.len() == 2 && args[0] == "--askpass")
}

pub fn run_client() -> i32 {
    let (Ok(pipe), Ok(token)) = (std::env::var(ENV_PIPE), std::env::var(ENV_TOKEN)) else {
        return 1;
    };
    let token = Zeroizing::new(token);
    if !pipe.starts_with(r"\\.\pipe\alizy-askpass-") {
        return 1;
    }
    let Ok(mut f) = std::fs::OpenOptions::new().read(true).write(true).open(&pipe) else {
        return 1;
    };
    let mut req = Zeroizing::new(token.as_bytes().to_vec());
    req.push(b'\n');
    if f.write_all(&req).is_err() {
        return 1;
    }
    let mut reply = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 256];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => reply.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
        if reply.ends_with(b"\n") {
            break;
        }
    }
    chunk.fill(0);
    // Print nothing unless the terminator arrived (no truncated password).
    if !reply.ends_with(b"\n") {
        return 1;
    }
    let mut stdout = io::stdout().lock();
    match stdout.write_all(&reply).and_then(|()| stdout.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
