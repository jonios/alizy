//! The service's named pipe `\\.\pipe\alizyd`. The DACL admits LocalSystem,
//! Administrators and `Alizy Users` (read/write); remote clients are
//! rejected. Each client is identified from its own token (impersonation)
//! before its session starts; requests then follow the shared protocol in
//! `crate::server`.

use super::accounts;
use super::askpass::Attrs;
use crate::auth::{Authorizer, Peer};
use crate::engine::Engine;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::RevertToSelf;
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};

fn sddl() -> String {
    match accounts::group_sid() {
        // 0x12008B = FILE_GENERIC_READ | FILE_WRITE_DATA: no FILE_APPEND_DATA,
        // which for pipes is FILE_CREATE_PIPE_INSTANCE (rogue server instances).
        Some(g) => format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008B;;;{g})"),
        // Group missing (not installed properly): administrators only.
        None => "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string(),
    }
}

fn instance(name: &str, attrs: &mut Attrs, first: bool) -> std::io::Result<NamedPipeServer> {
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(crate::server::MAX_CLIENTS)
            .create_with_security_attributes_raw(name, attrs.as_raw())
    }
}

/// Identify the connected client from its token.
fn identify(server: &NamedPipeServer) -> Option<Peer> {
    let h = HANDLE(server.as_raw_handle());
    let mut pid = 0u32;
    let pid = unsafe { GetNamedPipeClientProcessId(h, &mut pid) }.ok().map(|()| pid);
    unsafe { ImpersonateNamedPipeClient(h) }.ok()?;
    let facts = accounts::thread_token().and_then(|t| {
        let f = accounts::token_facts(t);
        accounts::close(t);
        f
    });
    // Never keep running as the client.
    if unsafe { RevertToSelf() }.is_err() {
        tracing::error!("RevertToSelf failed; aborting");
        std::process::abort();
    }
    let f = facts?;
    Some(Peer {
        sid: f.sid,
        pid,
        member: f.member,
        admin: f.admin,
    })
}

/// Create the first pipe instance (fails if another process owns the name).
pub fn bind(name: &str) -> std::io::Result<(NamedPipeServer, Box<Attrs>)> {
    let mut attrs = Attrs::from_sddl(&sddl())?;
    let first = instance(name, &mut attrs, true)?;
    Ok((first, attrs))
}

pub async fn serve(
    name: String,
    mut server: NamedPipeServer,
    mut attrs: Box<Attrs>,
    engine: Arc<Engine>,
    auth: Arc<Authorizer>,
) {
    loop {
        if let Err(e) = server.connect().await {
            tracing::warn!("pipe connect failed: {e}");
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            continue;
        }
        let client = server;
        server = loop {
            match instance(&name, &mut attrs, false) {
                Ok(s) => break s,
                Err(e) => {
                    tracing::error!("creating the next pipe instance failed: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        };
        let Some(peer) = identify(&client) else {
            tracing::warn!("could not identify a pipe client; dropping it");
            continue;
        };
        tracing::debug!(sid = %peer.sid, pid = ?peer.pid, member = peer.member, "pipe client connected");
        let (engine, auth) = (engine.clone(), auth.clone());
        tokio::spawn(async move {
            if let Err(e) = crate::server::session(client, peer, engine, auth).await {
                tracing::debug!("client session ended: {e}");
            }
        });
    }
}
