//! Hardened owner-only Unix domain socket RPC server (`~/.axion/axiond.sock`, 0600):
//! - Verifies peer UID == current EUID via macOS `getpeereid`
//! - Resolves caller PID & binary name (`LOCAL_PEERPID` + `proc_pidpath`) for audit trail
//! - Bounded frame reading (max 8 MiB) + keep-alive persistent connections + concurrency cap (32)

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axion_proto::{
    AttachmentPayload, HelloInfo, Method, RpcRequest, RpcResponse, SshAgentSignResponseWire,
    PROTOCOL_VERSION,
};
use axion_vault::generator::{generate_passphrase, generate_password};
use axion_vault::import::{export_flux_vault, import_bytes, merge_flux_credentials};
use axion_vault::totp;
use axion_vault::unix_ms;
use base64::Engine;
use zeroize::Zeroizing;

use crate::ai;
use crate::flux_bridge;
use crate::peer;
use crate::ssh_agent;
use crate::state::{write_secret_atomic, DaemonState};

pub(crate) const MAX_IPC_LINE_BYTES: u64 = 24 * 1024 * 1024;
pub(crate) const MAX_IPC_CLIENTS: usize = 32;
pub(crate) const IPC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub fn run_ipc_server(state: Arc<DaemonState>) -> Result<(), String> {
    let sock_path = state.home.join("axiond.sock");
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("bind {}: {e}", sock_path.display()))?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    eprintln!("axiond: hardened IPC listening on {}", sock_path.display());

    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let Some(actor) = verify_peer(&stream) else {
                    state.record_audit("ipc_rejected", "unknown", "peer UID mismatch");
                    continue;
                };
                if active.fetch_add(1, Ordering::AcqRel) >= MAX_IPC_CLIENTS {
                    active.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let st = Arc::clone(&state);
                let act = Arc::clone(&active);
                thread::spawn(move || {
                    handle_client(st, stream, actor);
                    act.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(e) => {
                eprintln!("axiond: accept error: {e}");
            }
        }
    }
    Ok(())
}

/// Verify Unix socket caller UID matches current user EUID, and identify caller binary name.
pub(crate) fn verify_peer(stream: &UnixStream) -> Option<String> {
    let fd = stream.as_raw_fd();
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
    if rc != 0 {
        return None;
    }
    let my_euid = unsafe { libc::geteuid() };
    if euid != my_euid {
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                &mut pid as *mut _ as *mut libc::c_void,
                &mut len,
            ) == 0
        };
        if ok && pid > 0 {
            if let Some(name) = process_basename(pid) {
                return Some(format!("{name}:{pid}"));
            }
            return Some(format!("pid:{pid}"));
        }
    }
    Some(format!("uid:{euid}"))
}

#[cfg(target_os = "macos")]
fn process_basename(pid: libc::pid_t) -> Option<String> {
    extern "C" {
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    let mut buf = [0u8; 4096];
    let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    let path = std::str::from_utf8(&buf[..n as usize]).ok()?;
    PathBuf::from(path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(String::from)
}

fn handle_client(state: Arc<DaemonState>, stream: UnixStream, actor: String) {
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
            let resp = RpcResponse::err(0, "request exceeds 8 MiB limit");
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
            Ok(req) => dispatch(&state, req, &actor),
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

pub(crate) fn dispatch(state: &DaemonState, req: RpcRequest, actor: &str) -> RpcResponse {
    let id = req.id;
    match req.method {
        Method::Hello => {
            let st = state.status();
            RpcResponse::ok(
                id,
                HelloInfo {
                    app: "axion".into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    protocol: PROTOCOL_VERSION,
                    device_name: st.device_name,
                    locked: st.locked,
                    item_count: st.total_items,
                    login_count: st.login_count,
                    storage_mode: "local".into(),
                    remote_url: None,
                },
            )
        }
        Method::Status => RpcResponse::ok(id, state.status()),
        Method::Unlock { password } => match state.unlock(&password, actor) {
            Ok(()) => RpcResponse::ok(id, state.status()),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::Lock => {
            state.lock(actor);
            RpcResponse::ok(id, state.status())
        }
        Method::SetMasterPassword { password } => match state.set_master_password(&password, actor)
        {
            Ok(()) => RpcResponse::ok(id, state.status()),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::DisableMasterPassword { password } => {
            match state.disable_master_password(&password, actor) {
                Ok(()) => RpcResponse::ok(id, state.status()),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::SetSettings {
            autolock_minutes,
            clipboard_clear_seconds,
            flux_auto_sync,
            icloud_mirror,
            ssh_agent_enabled,
            ssh_agent_touchid,
            ssh_agent_grace_seconds,
        } => {
            {
                let mut m = state.meta.write();
                if let Some(v) = autolock_minutes {
                    m.autolock_minutes = v;
                }
                if let Some(v) = clipboard_clear_seconds {
                    m.clipboard_clear_seconds = v;
                }
                if let Some(v) = flux_auto_sync {
                    m.flux_auto_sync = v;
                }
                if let Some(v) = icloud_mirror {
                    m.icloud_mirror = v;
                }
                if let Some(v) = ssh_agent_enabled {
                    m.ssh_agent_enabled = v;
                }
                if let Some(v) = ssh_agent_touchid {
                    m.ssh_agent_touchid = v;
                }
                if let Some(v) = ssh_agent_grace_seconds {
                    m.ssh_agent_grace_seconds = v;
                }
            }
            match state.save_meta() {
                Ok(()) => RpcResponse::ok(id, state.status()),
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── Vault CRUD (cached summaries + atomic writes) ──
        Method::ListItems { include_trashed } => match state.list_summaries_cached(include_trashed) {
            Ok(list) => RpcResponse::ok(id, list),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::GetItem { id: item_id } => {
            match state.read_open(|v| v.items.iter().find(|i| i.id == item_id).cloned()) {
                Ok(Some(item)) => RpcResponse::ok(id, item),
                Ok(None) => RpcResponse::err(id, "Item not found"),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::UpsertItem { mut item } => {
            let now = unix_ms();
            item.updated_ms = now;
            if item.created_ms == 0 {
                item.created_ms = now;
            }
            let is_login = matches!(item.payload, axion_vault::ItemPayload::Login(_));
            match state.write_open(|v| v.upsert(item)) {
                Ok(saved) => {
                    if is_login && state.meta.read().flux_auto_sync {
                        let _ = flux_bridge::push_to_flux_disk(state, None);
                    }
                    RpcResponse::ok(id, saved)
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::TrashItem { id: item_id } => match state.write_open(|v| v.trash(&item_id)) {
            Ok(changed) => RpcResponse::ok(id, serde_json::json!({ "trashed": changed })),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::RestoreItem { id: item_id } => match state.write_open(|v| v.restore(&item_id)) {
            Ok(changed) => RpcResponse::ok(id, serde_json::json!({ "restored": changed })),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::PurgeItem { id: item_id } => match state.write_open(|v| v.purge(&item_id)) {
            Ok(changed) => {
                if changed {
                    state.record_audit("purge_item", actor, &format!("id={item_id}"));
                }
                RpcResponse::ok(id, serde_json::json!({ "purged": changed }))
            }
            Err(e) => RpcResponse::err(id, e),
        },
        Method::EmptyTrash => match state.write_open(|v| v.empty_trash()) {
            Ok(count) => {
                if count > 0 {
                    state.record_audit("empty_trash", actor, &format!("purged={count}"));
                }
                RpcResponse::ok(id, serde_json::json!({ "purged": count }))
            }
            Err(e) => RpcResponse::err(id, e),
        },
        Method::TouchItem { id: item_id } => {
            match state.write_open(|v| {
                if let Some(it) = v.items.iter_mut().find(|i| i.id == item_id) {
                    it.last_used_ms = unix_ms();
                    true
                } else {
                    false
                }
            }) {
                Ok(ok) => RpcResponse::ok(id, serde_json::json!({ "updated": ok })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::ToggleFavorite { id: item_id } => {
            match state.write_open(|v| {
                if let Some(it) = v.items.iter_mut().find(|i| i.id == item_id) {
                    it.favorite = !it.favorite;
                    it.updated_ms = unix_ms();
                    Some(it.favorite)
                } else {
                    None
                }
            }) {
                Ok(Some(fav)) => RpcResponse::ok(id, serde_json::json!({ "favorite": fav })),
                Ok(None) => RpcResponse::err(id, "Item not found"),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::TogglePinned { id: item_id } => {
            match state.write_open(|v| {
                if let Some(it) = v.items.iter_mut().find(|i| i.id == item_id) {
                    it.pinned = !it.pinned;
                    it.updated_ms = unix_ms();
                    Some(it.pinned)
                } else {
                    None
                }
            }) {
                Ok(Some(pinned)) => RpcResponse::ok(id, serde_json::json!({ "pinned": pinned })),
                Ok(None) => RpcResponse::err(id, "Item not found"),
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── TOTP, Generator & Health ──
        Method::GetTotp { id: item_id } => {
            let uri_res = state.read_open(|v| {
                v.items
                    .iter()
                    .find(|i| i.id == item_id)
                    .and_then(|i| i.primary_totp_uri().map(String::from))
            });
            match uri_res {
                Ok(Some(uri)) => match totp::generate_now(&uri) {
                    Ok(code) => RpcResponse::ok(id, code),
                    Err(e) => RpcResponse::err(id, e.to_string()),
                },
                Ok(None) => RpcResponse::err(id, "No TOTP secret on this item"),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::ComputeTotp { uri } => match totp::generate_now(&uri) {
            Ok(code) => RpcResponse::ok(id, code),
            Err(e) => RpcResponse::err(id, e.to_string()),
        },
        Method::GeneratePassword { options } => RpcResponse::ok(id, generate_password(&options)),
        Method::GeneratePassphrase { options } => {
            RpcResponse::ok(id, generate_passphrase(&options))
        }
        Method::HealthAudit => match state.health_audit_cached() {
            Ok(report) => RpcResponse::ok(id, report),
            Err(e) => RpcResponse::err(id, e),
        },

        // ── Security & Audit ──
        Method::SecurityInfo => RpcResponse::ok(id, state.security_posture()),
        Method::AuditLog { limit } => {
            RpcResponse::ok(id, state.audit_report(limit.unwrap_or(40)))
        }
        Method::MigrateKeyToKeychain => match state.migrate_key_to_keychain(actor) {
            Ok(src) => RpcResponse::ok(id, serde_json::json!({ "key_source": src })),
            Err(e) => RpcResponse::err(id, e),
        },

        // ── Multi-device Sync ──
        Method::SyncStatus => RpcResponse::ok(id, state.sync_status()),
        Method::SyncNow => match peer::sync_now(state) {
            Ok(res) => RpcResponse::ok(id, res),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::ConfigurePeer {
            peer_url,
            peer_name,
            sync_token,
            icloud_mirror,
        } => {
            {
                let mut p = state.peer.write();
                if let Some(u) = peer_url {
                    p.peer_url = if u.trim().is_empty() {
                        None
                    } else {
                        Some(u.trim().to_string())
                    };
                }
                if let Some(n) = peer_name {
                    p.peer_name = if n.trim().is_empty() {
                        None
                    } else {
                        Some(n.trim().to_string())
                    };
                }
                if let Some(t) = sync_token {
                    if !t.trim().is_empty() {
                        p.sync_token = t.trim().to_string();
                    }
                }
            }
            if let Some(ic) = icloud_mirror {
                state.meta.write().icloud_mirror = ic;
                if let Err(e) = state.save_meta() {
                    return RpcResponse::err(id, e);
                }
            }
            match state.save_peer() {
                Ok(()) => {
                    state.record_audit("peer_configured", actor, "sync peer updated");
                    RpcResponse::ok(id, state.sync_status())
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── Import / Export ──
        Method::ImportFile { path, passphrase } => {
            let expanded = expand_tilde(&path);
            let data = match fs::read(&expanded) {
                Ok(d) => d,
                Err(e) => return RpcResponse::err(id, format!("read {}: {e}", expanded.display())),
            };
            match state.write_open(|v| import_bytes(v, &data, &path, passphrase.as_deref())) {
                Ok(Ok(count)) => {
                    state.record_audit("import_file", actor, &format!("imported={count}"));
                    RpcResponse::ok(id, serde_json::json!({ "imported": count }))
                }
                Ok(Err(e)) => RpcResponse::err(id, e.to_string()),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::ExportFile {
            path,
            format,
            passphrase,
        } => {
            let target = expand_tilde(&path);
            let res: Result<(Vec<u8>, usize), String> = state
                .read_open(|v| match format.as_str() {
                    "fluxvault" => {
                        let fv = export_flux_vault(v);
                        let n = fv.entries.len();
                        fv.export_encrypted(&passphrase)
                            .map(|b| (b, n))
                            .map_err(|e| e.to_string())
                    }
                    _ => {
                        let n = v.active_items().count();
                        v.export_encrypted(&passphrase)
                            .map(|b| (b, n))
                            .map_err(|e| e.to_string())
                    }
                })
                .and_then(|inner| inner);
            match res {
                Ok((bytes, count)) => match write_secret_atomic(&target, &bytes) {
                    Ok(()) => {
                        state.record_audit(
                            "export_file",
                            actor,
                            &format!("format={format}, count={count}"),
                        );
                        RpcResponse::ok(
                            id,
                            serde_json::json!({ "exported": count, "path": target.display().to_string() }),
                        )
                    }
                    Err(e) => RpcResponse::err(id, e),
                },
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── Encrypted Document Attachments ──
        Method::AddAttachment {
            item_id,
            filename,
            mime_type,
            data_b64,
        } => {
            let decoded = match base64::engine::general_purpose::STANDARD.decode(data_b64.trim()) {
                Ok(b) => Zeroizing::new(b),
                Err(e) => return RpcResponse::err(id, format!("invalid base64 attachment: {e}")),
            };
            match state.add_attachment(&item_id, filename, mime_type, &decoded) {
                Ok(meta) => {
                    state.record_audit(
                        "attachment_add",
                        actor,
                        &format!("item={item_id}, file={}, bytes={}", meta.filename, meta.size_bytes),
                    );
                    RpcResponse::ok(id, meta)
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::GetAttachment {
            item_id,
            attachment_id,
        } => match state.open_attachment(&item_id, &attachment_id) {
            Ok((meta, bytes)) => {
                let data_b64 = base64::engine::general_purpose::STANDARD.encode(bytes.as_slice());
                state.record_audit(
                    "attachment_open",
                    actor,
                    &format!("item={item_id}, file={}", meta.filename),
                );
                RpcResponse::ok(id, AttachmentPayload { meta, data_b64 })
            }
            Err(e) => RpcResponse::err(id, e),
        },
        Method::DeleteAttachment {
            item_id,
            attachment_id,
        } => match state.remove_attachment(&item_id, &attachment_id) {
            Ok(deleted) => {
                if deleted {
                    state.record_audit(
                        "attachment_delete",
                        actor,
                        &format!("item={item_id}, att={attachment_id}"),
                    );
                }
                RpcResponse::ok(id, serde_json::json!({ "deleted": deleted }))
            }
            Err(e) => RpcResponse::err(id, e),
        },

        // ── Built-in SSH Agent ──
        Method::SshAgentStatus => RpcResponse::ok(id, ssh_agent::status(state)),
        Method::InstallSshConfig => match ssh_agent::install_ssh_config(&state.home) {
            Ok(path) => {
                state.record_audit("ssh_config_install", actor, &path);
                RpcResponse::ok(id, serde_json::json!({ "path": path, "installed": true }))
            }
            Err(e) => RpcResponse::err(id, e),
        },
        Method::SshAgentListIdentities => {
            RpcResponse::ok(id, ssh_agent::list_identities_wire(state))
        }
        Method::SshAgentSign {
            key_blob_b64,
            data_b64,
            flags,
            caller,
        } => {
            let kb = match base64::engine::general_purpose::STANDARD.decode(key_blob_b64.trim()) {
                Ok(b) => b,
                Err(e) => return RpcResponse::err(id, format!("invalid key_blob_b64: {e}")),
            };
            let data = match base64::engine::general_purpose::STANDARD.decode(data_b64.trim()) {
                Ok(b) => b,
                Err(e) => return RpcResponse::err(id, format!("invalid data_b64: {e}")),
            };
            let full_actor = if caller.trim().is_empty() {
                actor.to_string()
            } else {
                format!("{actor}/{caller}")
            };
            match ssh_agent::sign_remote_challenge(state, &kb, &data, flags, &full_actor) {
                Ok(sig_blob) => RpcResponse::ok(
                    id,
                    SshAgentSignResponseWire {
                        sig_blob_b64: base64::engine::general_purpose::STANDARD.encode(sig_blob),
                    },
                ),
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── Companion Device Pairing (iOS / iPadOS) ──
        Method::PairingPayload => match state.pairing_bundle() {
            Ok(bundle) => {
                state.record_audit("pairing_exported", actor, "companion pairing bundle generated");
                RpcResponse::ok(id, bundle)
            }
            Err(e) => RpcResponse::err(id, e),
        },

        // ── Flux Browser Bridge ──
        Method::FluxBridgeStatus => RpcResponse::ok(id, flux_bridge::bridge_status(state)),
        Method::FluxImportVault { flux_password } => {
            match flux_bridge::import_from_flux_disk(state, flux_password.as_deref()) {
                Ok(res) => {
                    state.record_audit(
                        "flux_import",
                        actor,
                        &format!("imported={}, total_logins={}", res.imported, res.total_logins),
                    );
                    RpcResponse::ok(id, res)
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxPushVault { flux_password } => {
            match flux_bridge::push_to_flux_disk(state, flux_password.as_deref()) {
                Ok(res) => {
                    state.record_audit(
                        "flux_push",
                        actor,
                        &format!("pushed={}, total_logins={}", res.pushed, res.total_logins),
                    );
                    RpcResponse::ok(id, res)
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxListLogins => match flux_bridge::flux_list_logins(state) {
            Ok(list) => RpcResponse::ok(id, list),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::FluxMatchHost { host, port } => match flux_bridge::flux_match_host(state, &host, port)
        {
            Ok(list) => RpcResponse::ok(id, list),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::FluxReveal { id: cred_id } => match flux_bridge::flux_reveal(state, &cred_id) {
            Ok(payload) => RpcResponse::ok(id, payload),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::FluxUpsertLogin { credential } => {
            match flux_bridge::flux_upsert_login(state, credential) {
                Ok(axion_id) => {
                    state.record_audit("flux_upsert", actor, &format!("id={axion_id}"));
                    RpcResponse::ok(id, serde_json::json!({ "id": axion_id }))
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxRemoveLogin { id: cred_id } => {
            match flux_bridge::flux_remove_login(state, &cred_id) {
                Ok(removed) => {
                    if removed {
                        state.record_audit("flux_remove", actor, &format!("id={cred_id}"));
                    }
                    RpcResponse::ok(id, serde_json::json!({ "removed": removed }))
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxSyncMerge { entries } => {
            match state.write_open(|v| {
                let imported = merge_flux_credentials(v, entries);
                let out = export_flux_vault(v);
                (imported, out)
            }) {
                Ok((imported, out)) => {
                    state.record_audit(
                        "flux_sync_merge",
                        actor,
                        &format!("imported={}, total={}", imported, out.entries.len()),
                    );
                    RpcResponse::ok(
                        id,
                        serde_json::json!({ "imported": imported, "entries": out.entries }),
                    )
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── Local AI Assistant (Gemma 4 + Zero-Secret MCP Capabilities) ──
        Method::AiStatus => RpcResponse::ok(id, ai::status(state, actor)),
        Method::AiConfigure {
            endpoint,
            model,
            enabled,
            include_notes,
            think_enabled,
        } => match ai::configure(
            state,
            endpoint,
            model,
            enabled,
            include_notes,
            think_enabled,
            actor,
        ) {
            Ok(info) => RpcResponse::ok(id, info),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::AiCapabilities => RpcResponse::ok(id, ai::capabilities(state)),
        Method::AiReadResource { uri } => match ai::read_resource(state, &uri, actor) {
            Ok(content) => RpcResponse::ok(id, content),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::AiChat {
            messages,
            model,
            prompt_id,
            prompt_args,
            resource_uris,
            think,
        } => match ai::run_chat(
            state,
            messages,
            model,
            prompt_id,
            prompt_args,
            resource_uris,
            think,
            actor,
        ) {
            Ok(resp) => RpcResponse::ok(id, resp),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::AiListPendingActions => RpcResponse::ok(id, ai::list_pending_actions(state)),
        Method::AiResolveAction { action_id, approve } => {
            match ai::resolve_action(state, &action_id, approve, actor) {
                Ok(outcome) => RpcResponse::ok(id, outcome),
                Err(e) => RpcResponse::err(id, e),
            }
        }
    }
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}
