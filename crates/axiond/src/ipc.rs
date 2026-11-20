//! Owner-only Unix domain socket RPC server (`~/.axion/axiond.sock`, mode 0600).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use axion_proto::{
    HelloInfo, ItemSummary, Method, RpcRequest, RpcResponse, PROTOCOL_VERSION,
};
use axion_vault::generator::{generate_passphrase, generate_password};
use axion_vault::health;
use axion_vault::import::{export_flux_vault, import_bytes, merge_flux_credentials};
use axion_vault::totp;
use axion_vault::unix_ms;

use crate::flux_bridge;
use crate::peer;
use crate::state::{write_secret_atomic, DaemonState};

pub fn run_ipc_server(state: Arc<DaemonState>) -> Result<(), String> {
    let sock_path = state.home.join("axiond.sock");
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("bind {}: {e}", sock_path.display()))?;
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    eprintln!("axiond: IPC listening on {}", sock_path.display());

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&state);
                thread::spawn(move || handle_client(st, stream));
            }
            Err(e) => {
                eprintln!("axiond: accept error: {e}");
            }
        }
    }
    Ok(())
}

fn handle_client(state: Arc<DaemonState>, stream: UnixStream) {
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
                    Ok(req) => dispatch(&state, req),
                    Err(e) => RpcResponse::err(0, format!("invalid request JSON: {e}")),
                };
                if let Ok(mut encoded) = serde_json::to_string(&resp) {
                    encoded.push('\n');
                    if writer.write_all(encoded.as_bytes()).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            }
            Err(_) => break,
        }
    }
}

fn dispatch(state: &DaemonState, req: RpcRequest) -> RpcResponse {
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
                },
            )
        }
        Method::Status => RpcResponse::ok(id, state.status()),
        Method::Unlock { password } => match state.unlock(&password) {
            Ok(()) => RpcResponse::ok(id, state.status()),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::Lock => {
            state.lock();
            RpcResponse::ok(id, state.status())
        }
        Method::SetMasterPassword { password } => match state.set_master_password(&password) {
            Ok(()) => RpcResponse::ok(id, state.status()),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::DisableMasterPassword { password } => {
            match state.disable_master_password(&password) {
                Ok(()) => RpcResponse::ok(id, state.status()),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::SetSettings {
            autolock_minutes,
            clipboard_clear_seconds,
            flux_auto_sync,
            icloud_mirror,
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
            }
            match state.save_meta() {
                Ok(()) => RpcResponse::ok(id, state.status()),
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── Vault CRUD ──
        Method::ListItems { include_trashed } => {
            match state.probe_open(|v| {
                let mut list: Vec<ItemSummary> = v
                    .items
                    .iter()
                    .filter(|i| include_trashed || !i.is_trashed())
                    .map(ItemSummary::from)
                    .collect();
                list.sort_by(|a, b| {
                    b.pinned
                        .cmp(&a.pinned)
                        .then_with(|| b.favorite.cmp(&a.favorite))
                        .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
                });
                list
            }) {
                Ok(list) => RpcResponse::ok(id, list),
                Err(e) => RpcResponse::err(id, e),
            }
        }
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
            Ok(changed) => RpcResponse::ok(id, serde_json::json!({ "purged": changed })),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::EmptyTrash => match state.write_open(|v| v.empty_trash()) {
            Ok(count) => RpcResponse::ok(id, serde_json::json!({ "purged": count })),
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
        Method::HealthAudit => match state.probe_open(health::analyze) {
            Ok(report) => RpcResponse::ok(id, report),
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
                    p.peer_url = if u.trim().is_empty() { None } else { Some(u.trim().to_string()) };
                }
                if let Some(n) = peer_name {
                    p.peer_name = if n.trim().is_empty() { None } else { Some(n.trim().to_string()) };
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
                Ok(()) => RpcResponse::ok(id, state.sync_status()),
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
                Ok(Ok(count)) => RpcResponse::ok(id, serde_json::json!({ "imported": count })),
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
            let res: Result<(Vec<u8>, usize), String> = state.read_open(|v| match format.as_str() {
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
                    Ok(()) => RpcResponse::ok(
                        id,
                        serde_json::json!({ "exported": count, "path": target.display().to_string() }),
                    ),
                    Err(e) => RpcResponse::err(id, e),
                },
                Err(e) => RpcResponse::err(id, e),
            }
        }

        // ── Flux Browser Bridge ──
        Method::FluxBridgeStatus => RpcResponse::ok(id, flux_bridge::bridge_status(state)),
        Method::FluxImportVault { flux_password } => {
            match flux_bridge::import_from_flux_disk(state, flux_password.as_deref()) {
                Ok(res) => RpcResponse::ok(id, res),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxPushVault { flux_password } => {
            match flux_bridge::push_to_flux_disk(state, flux_password.as_deref()) {
                Ok(res) => RpcResponse::ok(id, res),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxListLogins => match flux_bridge::flux_list_logins(state) {
            Ok(list) => RpcResponse::ok(id, list),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::FluxMatchHost { host, port } => match flux_bridge::flux_match_host(state, &host, port) {
            Ok(list) => RpcResponse::ok(id, list),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::FluxReveal { id: cred_id } => match flux_bridge::flux_reveal(state, &cred_id) {
            Ok(payload) => RpcResponse::ok(id, payload),
            Err(e) => RpcResponse::err(id, e),
        },
        Method::FluxUpsertLogin { credential } => {
            match flux_bridge::flux_upsert_login(state, credential) {
                Ok(axion_id) => RpcResponse::ok(id, serde_json::json!({ "id": axion_id })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxRemoveLogin { id: cred_id } => {
            match flux_bridge::flux_remove_login(state, &cred_id) {
                Ok(removed) => RpcResponse::ok(id, serde_json::json!({ "removed": removed })),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        Method::FluxSyncMerge { entries } => {
            match state.write_open(|v| {
                let imported = merge_flux_credentials(v, entries);
                let out = export_flux_vault(v);
                (imported, out)
            }) {
                Ok((imported, out)) => RpcResponse::ok(
                    id,
                    serde_json::json!({ "imported": imported, "entries": out.entries }),
                ),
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
