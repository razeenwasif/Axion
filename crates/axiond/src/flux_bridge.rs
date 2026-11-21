//! Native Flux Browser Password Vault bridge.
//!
//! Works in TWO complementary ways:
//! 1. **Live RPC over `~/.axion/axiond.sock`**: Flux calls `flux_list_logins`,
//!    `flux_match_host`, `flux_reveal`, `flux_upsert_login`, `flux_remove_login`,
//!    and `flux_sync_merge` directly for live autofill, TOTP, and write-through.
//! 2. **Direct Flux Vault File Bridge**: Reads/writes Flux's encrypted
//!    `~/Library/Application Support/dev.flux.browser/vault/vault.bin` using
//!    Flux's own AES-256-GCM key (`key.bin` / macOS Keychain `"Flux"/"vault-key-v1"` /
//!    Argon2id `keywrap.json`) so existing Flux logins import & sync cleanly!

use std::fs;
use std::path::{Path, PathBuf};

use axion_proto::{FluxBridgeStatus, FluxLoginMeta, FluxRevealPayload, FluxSyncResult};
use axion_vault::import::{
    export_flux_vault, merge_flux_credentials, FluxCredential, FluxVault,
};
use axion_vault::totp;
use axion_vault::{
    decode_hex_32, unwrap_key, HostMatch, ItemPayload, KeyWrap, LoginData, VaultItem,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::state::{write_secret_atomic, DaemonState};

const FLUX_KEYRING_SERVICE: &str = "Flux";
const FLUX_KEYRING_ACCOUNT: &str = "vault-key-v1";

pub fn flux_vault_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("FLUX_VAULT_DIR") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let dir = home.join("Library/Application Support/dev.flux.browser/vault");
    Some(dir)
}

#[derive(Deserialize, Default)]
struct FluxMeta {
    #[serde(default)]
    protection: String,
}

fn read_flux_protection(dir: &Path) -> String {
    let meta: FluxMeta = fs::read_to_string(dir.join("meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if dir.join("keywrap.json").is_file() && meta.protection != "keychain" {
        "password".into()
    } else if dir.join("key.bin").is_file() {
        "file".into()
    } else {
        "keychain".into()
    }
}

fn candidate_flux_keys(
    dir: &Path,
    flux_password: Option<&str>,
    allow_keychain: bool,
) -> Result<Vec<Zeroizing<[u8; 32]>>, String> {
    let prot = read_flux_protection(dir);
    if prot == "password" {
        let pw = flux_password
            .filter(|s| !s.is_empty())
            .ok_or("Flux vault is master-password protected — enter your Flux master password")?;
        let s = fs::read_to_string(dir.join("keywrap.json")).map_err(|e| e.to_string())?;
        let wrap: KeyWrap = serde_json::from_str(&s).map_err(|e| e.to_string())?;
        let dk = unwrap_key(pw, &wrap).map_err(|_| "Incorrect Flux master password".to_string())?;
        return Ok(vec![Zeroizing::new(dk)]);
    }

    let mut keys = Vec::new();
    // 1. Check Flux's key.bin (32 raw bytes or 64-char hex) without triggering Keychain prompts.
    if let Ok(raw) = fs::read(dir.join("key.bin")) {
        if raw.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&raw);
            keys.push(Zeroizing::new(k));
        } else if let Ok(s) = std::str::from_utf8(&raw) {
            if let Ok(k) = decode_hex_32(s) {
                keys.push(Zeroizing::new(k));
            }
        }
    }
    // 2. Only touch Flux's macOS Keychain entry on explicit user action (never during passive status polls).
    if allow_keychain {
        if let Ok(entry) = keyring::Entry::new(FLUX_KEYRING_SERVICE, FLUX_KEYRING_ACCOUNT) {
            if let Ok(hex) = entry.get_password() {
                if let Ok(k) = decode_hex_32(&hex) {
                    keys.push(Zeroizing::new(k));
                }
            }
        }
    }
    if keys.is_empty() {
        return Err("Flux key lives in macOS Keychain — click 'Sync Axion' inside Flux (flux://passwords) to sync directly".into());
    }
    Ok(keys)
}

fn open_flux_vault_with_key(
    dir: &Path,
    flux_password: Option<&str>,
    allow_keychain: bool,
) -> Result<(Zeroizing<[u8; 32]>, FluxVault), String> {
    let vault_file = dir.join("vault.bin");
    let blob = fs::read(&vault_file).map_err(|e| format!("read Flux vault.bin: {e}"))?;
    let keys = candidate_flux_keys(dir, flux_password, allow_keychain)?;
    if blob.is_empty() {
        return Ok((keys.into_iter().next().unwrap(), FluxVault::default()));
    }
    for dk in keys {
        if let Ok(fv) = FluxVault::decrypt(&dk, &blob) {
            return Ok((dk, fv));
        }
    }
    Err(
        "Flux vault.bin is encrypted with Flux's macOS Keychain key — open Flux → Passwords and click 'Sync Axion' (or export a .fluxvault file) to merge directly"
            .into(),
    )
}

pub fn bridge_status(state: &DaemonState) -> FluxBridgeStatus {
    let dir = flux_vault_dir();
    let flux_dir_found = dir.as_ref().is_some_and(|d| d.is_dir());
    let flux_vault_present = dir
        .as_ref()
        .is_some_and(|d| d.join("vault.bin").is_file());
    let flux_protection = dir
        .as_ref()
        .filter(|d| d.is_dir())
        .map(|d| read_flux_protection(d))
        .unwrap_or_else(|| "none".into());

    let flux_login_count = if flux_vault_present {
        dir.as_ref()
            .and_then(|d| open_flux_vault_with_key(d, None, false).ok())
            .map(|(_, fv)| fv.entries.len())
    } else {
        None
    };

    let axion_login_count = state
        .probe_open(|v| v.active_logins().count())
        .unwrap_or(0);

    FluxBridgeStatus {
        flux_dir_found,
        flux_vault_present,
        flux_protection,
        flux_login_count,
        axion_login_count,
        auto_sync_enabled: state.meta.read().flux_auto_sync,
        socket_path: state.home.join("axiond.sock").display().to_string(),
    }
}

/// Import every login from Flux's encrypted `vault.bin` into Axion (deduplicated).
pub fn import_from_flux_disk(
    state: &DaemonState,
    flux_password: Option<&str>,
) -> Result<FluxSyncResult, String> {
    let dir = flux_vault_dir().ok_or("Could not resolve Flux data directory")?;
    let vault_file = dir.join("vault.bin");
    if !vault_file.is_file() {
        return Err("No Flux vault.bin found on this Mac".into());
    }
    let (_dk, fv) = open_flux_vault_with_key(&dir, flux_password, true)?;

    let (imported, total_logins) = state.write_open(|v| {
        let imported = merge_flux_credentials(v, fv.entries);
        let total = v.active_logins().count();
        (imported, total)
    })?;

    Ok(FluxSyncResult {
        imported,
        pushed: 0,
        total_logins,
    })
}

/// Push Axion's login items back into Flux's encrypted `vault.bin` (merged cleanly).
pub fn push_to_flux_disk(
    state: &DaemonState,
    flux_password: Option<&str>,
) -> Result<FluxSyncResult, String> {
    let dir = flux_vault_dir().ok_or("Could not resolve Flux data directory")?;
    if !dir.is_dir() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    let (dk, mut fv) = open_flux_vault_with_key(&dir, flux_password, true)?;
    let vault_file = dir.join("vault.bin");

    let axion_flux = state.read_open(export_flux_vault)?;
    let mut pushed = 0usize;
    for cred in axion_flux.entries {
        match fv.entries.iter_mut().find(|e| e.id == cred.id) {
            Some(slot) => *slot = cred,
            None => fv.entries.push(cred),
        }
        pushed += 1;
    }

    let blob = fv.encrypt(&dk).map_err(|e| e.to_string())?;
    write_secret_atomic(&vault_file, &blob)?;

    Ok(FluxSyncResult {
        imported: 0,
        pushed,
        total_logins: fv.entries.len(),
    })
}

// ─── Live RPC handlers called by Flux browser over axiond.sock ───────────────

pub fn flux_list_logins(state: &DaemonState) -> Result<Vec<FluxLoginMeta>, String> {
    state.probe_open(|v| {
        v.active_logins()
            .filter_map(|item| {
                let ItemPayload::Login(l) = &item.payload else {
                    return None;
                };
                let first_url = l.urls.first().map(String::as_str).unwrap_or("");
                let flux_id = l
                    .flux_id
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        VaultItem::flux_stable_id(&item.title, &l.username, first_url)
                    });
                Some(FluxLoginMeta {
                    id: flux_id,
                    axion_id: item.id.clone(),
                    name: item.title.clone(),
                    urls: l.urls.clone(),
                    username: l.username.clone(),
                    has_totp: item.has_totp(),
                    saved_host: None,
                    exact: None,
                })
            })
            .collect()
    })
}

pub fn flux_match_host(
    state: &DaemonState,
    host: &str,
    port: Option<u16>,
) -> Result<Vec<FluxLoginMeta>, String> {
    state.probe_open(|v| {
        let mut found: Vec<FluxLoginMeta> = v
            .active_logins()
            .filter_map(|item| {
                let (kind, saved) = item.match_host(host, port)?;
                let ItemPayload::Login(l) = &item.payload else {
                    return None;
                };
                let first_url = l.urls.first().map(String::as_str).unwrap_or("");
                let flux_id = l
                    .flux_id
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        VaultItem::flux_stable_id(&item.title, &l.username, first_url)
                    });
                Some(FluxLoginMeta {
                    id: flux_id,
                    axion_id: item.id.clone(),
                    name: item.title.clone(),
                    urls: l.urls.clone(),
                    username: l.username.clone(),
                    has_totp: item.has_totp(),
                    saved_host: Some(saved),
                    exact: Some(kind == HostMatch::Exact),
                })
            })
            .collect();
        found.sort_by_key(|m| m.exact != Some(true));
        found
    })
}

pub fn flux_reveal(state: &DaemonState, id: &str) -> Result<Option<FluxRevealPayload>, String> {
    state.read_open(|v| {
        v.active_logins().find_map(|item| {
            let ItemPayload::Login(l) = &item.payload else {
                return None;
            };
            let first_url = l.urls.first().map(String::as_str).unwrap_or("");
            let flux_id = l
                .flux_id
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| VaultItem::flux_stable_id(&item.title, &l.username, first_url));
            if item.id == id || flux_id == id {
                let totp_code = item
                    .primary_totp_uri()
                    .and_then(|uri| totp::generate_now(uri).ok());
                Some(FluxRevealPayload {
                    id: flux_id,
                    username: l.username.clone(),
                    password: l.password.clone(),
                    totp_code,
                })
            } else {
                None
            }
        })
    })
}

pub fn flux_upsert_login(state: &DaemonState, cred: FluxCredential) -> Result<String, String> {
    state.write_open(|v| {
        let now = axion_vault::unix_ms();
        let first_url = cred.urls.first().cloned().unwrap_or_default();
        let flux_id = if cred.id.trim().is_empty() {
            VaultItem::flux_stable_id(&cred.name, &cred.username, &first_url)
        } else {
            cred.id.clone()
        };

        if let Some(existing) = v.items.iter_mut().find(|it| {
            !it.is_trashed()
                && (it.id == flux_id
                    || it.id == format!("flux-{flux_id}")
                    || matches!(&it.payload, ItemPayload::Login(l) if l.flux_id.as_deref() == Some(flux_id.as_str())))
        }) {
            if !cred.name.trim().is_empty() {
                existing.title = cred.name;
            }
            if let ItemPayload::Login(l) = &mut existing.payload {
                l.username = cred.username;
                l.password = cred.password;
                if !cred.urls.is_empty() {
                    l.urls = cred.urls;
                }
                if !cred.totp.is_empty() {
                    l.totp = cred.totp;
                }
                l.flux_id = Some(flux_id.clone());
            }
            if !cred.notes.is_empty() {
                existing.notes = cred.notes;
            }
            existing.updated_ms = now;
            return existing.id.clone();
        }

        let title = if cred.name.trim().is_empty() {
            axion_vault::host_of(&first_url)
        } else {
            cred.name
        };
        let item = VaultItem {
            id: format!("flux-{flux_id}"),
            title,
            payload: ItemPayload::Login(LoginData {
                username: cred.username,
                password: cred.password,
                urls: cred.urls,
                totp: cred.totp,
                flux_id: Some(flux_id),
            }),
            notes: cred.notes,
            tags: vec!["flux".into()],
            favorite: false,
            pinned: false,
            custom_fields: vec![],
            attachments: vec![],
            created_ms: if cred.created_ms > 0 { cred.created_ms } else { now },
            updated_ms: now,
            last_used_ms: now,
            trashed_ms: None,
        };
        let saved = v.upsert(item);
        saved.id.clone()
    })
}

pub fn flux_remove_login(state: &DaemonState, id: &str) -> Result<bool, String> {
    state.write_open(|v| {
        let target = v.items.iter().find(|it| {
            !it.is_trashed()
                && (it.id == id
                    || it.id == format!("flux-{id}")
                    || matches!(&it.payload, ItemPayload::Login(l) if l.flux_id.as_deref() == Some(id)))
        });
        let Some(axion_id) = target.map(|i| i.id.clone()) else {
            return false;
        };
        v.trash(&axion_id)
    })
}
