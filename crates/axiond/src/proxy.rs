//! Zero-local-storage thin-client proxy daemon (`axiond --remote <TAILSCALE_URL>`).
//!
//! Runs local owner-only Unix domain sockets (`~/.axion/axiond.sock` and `~/.axion/agent.sock`)
//! verified by `getpeereid` + `LOCAL_PEERPID`/`proc_pidpath`, and forwards every vault
//! operation over HMAC-SHA256 signed Tailscale HTTP (`/v1/rpc`) to the authoritative
//! Mac mini vault server.
//!
//! Security guarantee: NEVER creates, opens, or touches `vault.bin`, `keywrap.json`,
//! `key.bin`, `sync-envelope.bin`, `audit.jsonl`, or macOS Keychain vault keys locally.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axion_proto::{
    Method, RpcRequest, RpcResponse, SshAgentIdentityWire, SshAgentSignResponseWire,
};
use base64::Engine;

use crate::ipc::{verify_peer, IPC_IDLE_TIMEOUT, MAX_IPC_CLIENTS, MAX_IPC_LINE_BYTES};
use crate::peer;
use crate::ssh_agent::{
    self, read_ssh_string, send_frame, write_ssh_string, SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE,
};

struct ProxyCtx {
    home: PathBuf,
    remote_url: String,
    sync_token: String,
}

const MAX_AGENT_MSG_BYTES: usize = 1024 * 1024;
const MAX_AGENT_CLIENTS: usize = 24;
const AGENT_IO_TIMEOUT: Duration = Duration::from_secs(60);

pub fn run_remote_proxy(
    home: PathBuf,
    remote_url: String,
    sync_token: String,
) -> Result<(), String> {
    let _ = fs::create_dir_all(&home);
    let _ = fs::set_permissions(&home, fs::Permissions::from_mode(0o700));

    let ctx = Arc::new(ProxyCtx {
        home: home.clone(),
        remote_url,
        sync_token,
    });

    spawn_remote_ssh_agent(Arc::clone(&ctx));

    let sock_path = home.join("axiond.sock");
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("bind {}: {e}", sock_path.display()))?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    eprintln!(
        "axiond: zero-local-storage proxy listening on {} -> {}",
        sock_path.display(),
        ctx.remote_url
    );

    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let Some(actor) = verify_peer(&stream) else {
                    continue;
                };
                if active.fetch_add(1, Ordering::AcqRel) >= MAX_IPC_CLIENTS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let c = Arc::clone(&ctx);
                let act = Arc::clone(&active);
                thread::spawn(move || {
                    handle_ipc_client(c, stream, actor);
                    act.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(e) => {
                eprintln!("axiond: proxy accept error: {e}");
            }
        }
    }
    Ok(())
}

fn handle_ipc_client(ctx: Arc<ProxyCtx>, stream: UnixStream, actor: String) {
    let _ = stream.set_read_timeout(Some(IPC_IDLE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(135)));

    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let n = match (&mut reader)
            .take(MAX_IPC_LINE_BYTES + 1)
            .read_until(b'\n', &mut buf)
        {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        if buf.len() as u64 > MAX_IPC_LINE_BYTES {
            let resp = RpcResponse::err(0, "request exceeds 24 MiB limit");
            if let Ok(mut enc) = serde_json::to_string(&resp) {
                enc.push('\n');
                let _ = writer.write_all(enc.as_bytes());
                let _ = writer.flush();
            }
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => forward_or_handle(&ctx, req, &actor),
            Err(e) => RpcResponse::err(0, format!("invalid request JSON: {e}")),
        };
        if let Ok(mut encoded) = serde_json::to_string(&resp) {
            encoded.push('\n');
            if writer.write_all(encoded.as_bytes()).is_err() {
                break;
            }
            if writer.flush().is_err() {
                break;
            }
        }
    }
}

fn rpc_timeout_for(method: &Method) -> Duration {
    match method {
        Method::AiChat { .. } => Duration::from_secs(125),
        Method::AiStatus => Duration::from_secs(10),
        Method::Unlock { .. }
        | Method::SetMasterPassword { .. }
        | Method::DisableMasterPassword { .. }
        | Method::AddAttachment { .. }
        | Method::GetAttachment { .. }
        | Method::ExportFile { .. }
        | Method::ImportFile { .. } => Duration::from_secs(15),
        _ => Duration::from_secs(6),
    }
}

fn forward_raw_rpc(
    ctx: &ProxyCtx,
    req: &RpcRequest,
    actor: &str,
    timeout: Duration,
) -> Result<RpcResponse, String> {
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let resp_bytes = peer::signed_http_rpc(
        &ctx.remote_url,
        &ctx.sync_token,
        actor,
        &payload,
        timeout,
    )
    .map_err(|e| format!("Mac mini vault server unreachable over Tailscale ({e})"))?;
    serde_json::from_slice::<RpcResponse>(&resp_bytes)
        .map_err(|e| format!("invalid response from Mac mini vault server: {e}"))
}

fn forward_or_handle(ctx: &ProxyCtx, req: RpcRequest, actor: &str) -> RpcResponse {
    let id = req.id;
    match &req.method {
        Method::InstallSshConfig => match ssh_agent::install_ssh_config(&ctx.home) {
            Ok(path) => RpcResponse::ok(id, serde_json::json!({ "path": path, "installed": true })),
            Err(e) => RpcResponse::err(id, e),
        },
        _ => {
            let timeout = rpc_timeout_for(&req.method);
            let mut resp = match forward_raw_rpc(ctx, &req, actor, timeout) {
                Ok(r) => r,
                Err(e) => return RpcResponse::err(id, e),
            };
            if resp.ok {
                patch_local_context(&ctx.home, &ctx.remote_url, &req.method, &mut resp);
            }
            resp
        }
    }
}

fn patch_local_context(home: &Path, remote_url: &str, method: &Method, resp: &mut RpcResponse) {
    let Some(serde_json::Value::Object(map)) = resp.result.as_mut() else {
        return;
    };
    match method {
        Method::Status | Method::Hello | Method::SecurityInfo => {
            map.insert(
                "storage_mode".into(),
                serde_json::Value::String("remote".into()),
            );
            map.insert(
                "remote_url".into(),
                serde_json::Value::String(remote_url.into()),
            );
        }
        Method::SyncStatus => {
            map.insert("peer_online".into(), serde_json::Value::Bool(true));
            map.insert("in_sync".into(), serde_json::Value::Bool(true));
            map.insert(
                "peer_name".into(),
                serde_json::Value::String("Mac mini (Server)".into()),
            );
            map.insert(
                "peer_url".into(),
                serde_json::Value::String(remote_url.into()),
            );
        }
        Method::FluxBridgeStatus => {
            map.insert(
                "socket_path".into(),
                serde_json::Value::String(home.join("axiond.sock").display().to_string()),
            );
            map.insert("flux_dir_found".into(), serde_json::Value::Bool(true));
        }
        Method::SshAgentStatus => {
            map.insert(
                "socket_path".into(),
                serde_json::Value::String(
                    ssh_agent::agent_socket_path(home).display().to_string(),
                ),
            );
            map.insert("listening".into(), serde_json::Value::Bool(true));
            map.insert("require_touchid".into(), serde_json::Value::Bool(true));
            map.insert(
                "touchid_helper_ready".into(),
                serde_json::Value::Bool(ssh_agent::touchid_helper_path(home).is_file()),
            );
            map.insert(
                "ssh_config_installed".into(),
                serde_json::Value::Bool(ssh_agent::is_ssh_config_installed(home)),
            );
        }
        _ => {}
    }
}

// ─── Stateless Local SSH Agent Proxy (keys never leave Mac mini RAM) ──────────

fn spawn_remote_ssh_agent(ctx: Arc<ProxyCtx>) {
    let sock_path = ssh_agent::agent_socket_path(&ctx.home);
    thread::spawn(move || {
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!(
                    "axiond: proxy ssh-agent bind {} failed: {e}",
                    sock_path.display()
                );
                return;
            }
        };
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        eprintln!(
            "axiond: stateless SSH agent proxy listening on {} -> {}",
            sock_path.display(),
            ctx.remote_url
        );

        let active = Arc::new(AtomicUsize::new(0));
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let Some(actor) = verify_peer(&stream) else {
                        continue;
                    };
                    if active.fetch_add(1, Ordering::AcqRel) >= MAX_AGENT_CLIENTS {
                        active.fetch_sub(1, Ordering::AcqRel);
                        continue;
                    }
                    let c = Arc::clone(&ctx);
                    let act = Arc::clone(&active);
                    thread::spawn(move || {
                        handle_remote_agent_client(c, stream, actor);
                        act.fetch_sub(1, Ordering::AcqRel);
                    });
                }
                Err(e) => {
                    eprintln!("axiond: proxy ssh-agent accept error: {e}");
                }
            }
        }
    });
}

fn handle_remote_agent_client(ctx: Arc<ProxyCtx>, mut stream: UnixStream, actor: String) {
    let _ = stream.set_read_timeout(Some(AGENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > MAX_AGENT_MSG_BYTES {
            let _ = send_frame(&mut stream, &[SSH_AGENT_FAILURE]);
            break;
        }
        let mut msg = vec![0u8; msg_len];
        if stream.read_exact(&mut msg).is_err() {
            break;
        }

        let msg_type = msg[0];
        let payload = &msg[1..];
        let reply = match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => handle_remote_list_identities(&ctx, &actor),
            SSH_AGENTC_SIGN_REQUEST => handle_remote_sign(&ctx, payload, &actor),
            _ => vec![SSH_AGENT_FAILURE],
        };

        if send_frame(&mut stream, &reply).is_err() {
            break;
        }
    }
}

fn fetch_remote_identities(ctx: &ProxyCtx, actor: &str) -> Vec<SshAgentIdentityWire> {
    let req = RpcRequest {
        id: 1,
        method: Method::SshAgentListIdentities,
    };
    let Ok(resp) = forward_raw_rpc(ctx, &req, actor, Duration::from_secs(5)) else {
        return Vec::new();
    };
    if !resp.ok {
        return Vec::new();
    }
    resp.result
        .and_then(|v| serde_json::from_value::<Vec<SshAgentIdentityWire>>(v).ok())
        .unwrap_or_default()
}

fn handle_remote_list_identities(ctx: &ProxyCtx, actor: &str) -> Vec<u8> {
    let list = fetch_remote_identities(ctx, actor);
    let mut decoded: Vec<(Vec<u8>, String)> = Vec::with_capacity(list.len());
    for item in list {
        if let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(item.pub_blob_b64.trim())
        {
            decoded.push((blob, item.comment));
        }
    }
    let mut out = Vec::with_capacity(64 + decoded.len() * 128);
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(&(decoded.len() as u32).to_be_bytes());
    for (blob, comment) in decoded {
        write_ssh_string(&mut out, &blob);
        write_ssh_string(&mut out, comment.as_bytes());
    }
    out
}

fn handle_remote_sign(ctx: &ProxyCtx, mut payload: &[u8], actor: &str) -> Vec<u8> {
    let Some(key_blob) = read_ssh_string(&mut payload) else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Some(data) = read_ssh_string(&mut payload) else {
        return vec![SSH_AGENT_FAILURE];
    };
    let flags = if payload.len() >= 4 {
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
    } else {
        0
    };

    let identities = fetch_remote_identities(ctx, actor);
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(key_blob);
    let label = identities
        .iter()
        .find(|i| i.pub_blob_b64 == key_b64)
        .map(|i| i.comment.clone())
        .unwrap_or_else(|| "Axion Remote SSH Key".to_string());

    let reason = format!("Allow {actor} to sign SSH request with \"{label}\" on Mac mini");
    if !ssh_agent::request_touchid_approval(&ctx.home, &reason) {
        return vec![SSH_AGENT_FAILURE];
    }

    let req = RpcRequest {
        id: 1,
        method: Method::SshAgentSign {
            key_blob_b64: key_b64,
            data_b64: base64::engine::general_purpose::STANDARD.encode(data),
            flags,
            caller: actor.to_string(),
        },
    };
    let Ok(resp) = forward_raw_rpc(ctx, &req, actor, Duration::from_secs(10)) else {
        return vec![SSH_AGENT_FAILURE];
    };
    if !resp.ok {
        return vec![SSH_AGENT_FAILURE];
    }
    let Some(wire) = resp
        .result
        .and_then(|v| serde_json::from_value::<SshAgentSignResponseWire>(v).ok())
    else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Ok(sig_blob) = base64::engine::general_purpose::STANDARD.decode(wire.sig_blob_b64.trim())
    else {
        return vec![SSH_AGENT_FAILURE];
    };

    let mut out = Vec::with_capacity(5 + sig_blob.len());
    out.push(SSH_AGENT_SIGN_RESPONSE);
    write_ssh_string(&mut out, &sig_blob);
    out
}
