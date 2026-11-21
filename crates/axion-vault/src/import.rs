//! Importers & Exporters: native Flux `vault.bin` / `.fluxvault`, Proton Pass
//! (JSON/CSV/ZIP), Bitwarden (JSON/CSV), Chrome/1Password CSV, and `.axionvault`.

use std::collections::HashMap;
use std::io::Read;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    host_of, new_key, open, seal, unix_ms, unwrap_key, wrap_key, ItemPayload, KeyWrap, LoginData,
    Vault, VaultError, VaultItem, EXPORT_MAGIC, FLUX_EXPORT_MAGIC,
};

const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;

// ─── Native Flux Vault wire shape (exact match with flux-vault) ──────────────

#[derive(Clone, Serialize, Deserialize)]
pub struct FluxCredential {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub created_ms: u64,
}

impl std::fmt::Debug for FluxCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FluxCredential")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("urls", &self.urls)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("totp", &if self.totp.is_empty() { "" } else { "<redacted>" })
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FluxVault {
    #[serde(default)]
    pub entries: Vec<FluxCredential>,
}

impl FluxVault {
    pub fn decrypt(key: &[u8; 32], blob: &[u8]) -> Result<Self, VaultError> {
        let pt = Zeroizing::new(open(key, blob)?);
        Ok(serde_json::from_slice(&pt)?)
    }

    pub fn encrypt(&self, key: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        let json = Zeroizing::new(serde_json::to_vec(self)?);
        seal(key, &json)
    }

    pub fn export_encrypted(&self, passphrase: &str) -> Result<Vec<u8>, VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::Import(
                "encrypted Flux export requires a passphrase".into(),
            ));
        }
        let ek = Zeroizing::new(new_key());
        let wrap = wrap_key(passphrase, &ek)?;
        let header = serde_json::to_vec(&wrap)?;
        let body = self.encrypt(&ek)?;
        let mut out = Vec::with_capacity(FLUX_EXPORT_MAGIC.len() + 4 + header.len() + body.len());
        out.extend_from_slice(FLUX_EXPORT_MAGIC);
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        Ok(out)
    }
}

pub fn vault_item_from_flux(c: FluxCredential) -> VaultItem {
    let now = unix_ms();
    let first_url = c.urls.first().cloned().unwrap_or_default();
    let flux_id = if c.id.trim().is_empty() {
        VaultItem::flux_stable_id(&c.name, &c.username, &first_url)
    } else {
        c.id.clone()
    };
    let title = if c.name.trim().is_empty() {
        c.urls
            .first()
            .map(|u| host_of(u))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| c.username.clone())
    } else {
        c.name
    };
    let created = if c.created_ms > 0 { c.created_ms } else { now };
    VaultItem {
        id: format!("flux-{flux_id}"),
        title,
        payload: ItemPayload::Login(LoginData {
            username: c.username,
            password: c.password,
            urls: c.urls,
            totp: c.totp,
            flux_id: Some(flux_id),
        }),
        notes: c.notes,
        tags: vec!["flux".into()],
        favorite: false,
        pinned: false,
        custom_fields: vec![],
        attachments: vec![],
        created_ms: created,
        updated_ms: now,
        last_used_ms: 0,
        trashed_ms: None,
    }
}

pub fn flux_credential_from_item(item: &VaultItem) -> Option<FluxCredential> {
    if item.is_trashed() {
        return None;
    }
    let ItemPayload::Login(l) = &item.payload else {
        return None;
    };
    let first_url = l.urls.first().map(String::as_str).unwrap_or("");
    let id = l
        .flux_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| VaultItem::flux_stable_id(&item.title, &l.username, first_url));
    Some(FluxCredential {
        id,
        name: item.title.clone(),
        urls: l.urls.clone(),
        username: l.username.clone(),
        password: l.password.clone(),
        totp: l.totp.clone(),
        notes: item.notes.clone(),
        created_ms: item.created_ms,
    })
}

pub fn export_flux_vault(vault: &Vault) -> FluxVault {
    let entries = vault
        .active_items()
        .filter_map(flux_credential_from_item)
        .collect();
    FluxVault { entries }
}

/// Merge Flux credentials into an Axion vault in O(N) time using HashMap indices,
/// matching existing items by `id`, `flux_id`, or exact `(primary_host, username, password)`
/// so distinct passwords on the same site/username are never collapsed.
pub fn merge_flux_credentials(vault: &mut Vault, creds: Vec<FluxCredential>) -> usize {
    let mut by_id: HashMap<String, usize> = HashMap::with_capacity(vault.items.len());
    let mut by_flux_id: HashMap<String, usize> = HashMap::with_capacity(vault.items.len());
    let mut by_exact: HashMap<(String, String, String), usize> =
        HashMap::with_capacity(vault.items.len());

    for (idx, it) in vault.items.iter().enumerate() {
        if it.is_trashed() {
            continue;
        }
        by_id.insert(it.id.clone(), idx);
        if let ItemPayload::Login(l) = &it.payload {
            if let Some(fid) = &l.flux_id {
                by_flux_id.insert(fid.clone(), idx);
            }
            if let Some(host) = it.primary_host() {
                if !l.username.is_empty() {
                    by_exact.insert((host, l.username.to_ascii_lowercase(), l.password.clone()), idx);
                }
            }
        }
    }

    let mut imported = 0usize;
    let now = unix_ms();
    for c in creds {
        if c.password.trim().is_empty() && c.username.trim().is_empty() {
            continue;
        }
        let incoming = vault_item_from_flux(c);
        let (inc_flux_id, inc_user, inc_pass) = match &incoming.payload {
            ItemPayload::Login(l) => (l.flux_id.clone(), l.username.clone(), l.password.clone()),
            _ => (None, String::new(), String::new()),
        };
        let inc_host = incoming.primary_host();

        let existing_idx = by_id
            .get(&incoming.id)
            .copied()
            .or_else(|| inc_flux_id.as_ref().and_then(|f| by_flux_id.get(f).copied()))
            .or_else(|| {
                let h = inc_host.as_ref()?;
                if inc_user.is_empty() {
                    return None;
                }
                by_exact
                    .get(&(h.clone(), inc_user.to_ascii_lowercase(), inc_pass.clone()))
                    .copied()
            });

        if let Some(idx) = existing_idx {
            let slot = &mut vault.items[idx];
            if let (ItemPayload::Login(dst), ItemPayload::Login(src)) =
                (&mut slot.payload, &incoming.payload)
            {
                if dst.password.is_empty() && !src.password.is_empty() {
                    dst.password = src.password.clone();
                }
                if dst.totp.is_empty() && !src.totp.is_empty() {
                    dst.totp = src.totp.clone();
                }
                for u in &src.urls {
                    if !dst.urls.iter().any(|e| e == u) {
                        dst.urls.push(u.clone());
                    }
                }
                if dst.flux_id.is_none() {
                    dst.flux_id = src.flux_id.clone();
                }
            }
            if slot.notes.is_empty() && !incoming.notes.is_empty() {
                slot.notes = incoming.notes.clone();
            }
            if !slot.tags.iter().any(|t| t == "flux") {
                slot.tags.push("flux".into());
            }
            slot.updated_ms = now;
        } else {
            let new_idx = vault.items.len();
            let id_key = incoming.id.clone();
            let saved = vault.upsert(incoming);
            let actual_idx = vault
                .items
                .iter()
                .position(|i| i.id == saved.id)
                .unwrap_or(new_idx);
            by_id.insert(id_key, actual_idx);
            if let Some(fid) = inc_flux_id {
                by_flux_id.insert(fid, actual_idx);
            }
            if let Some(h) = inc_host {
                if !inc_user.is_empty() {
                    by_exact.insert((h, inc_user.to_ascii_lowercase(), inc_pass), actual_idx);
                }
            }
        }
        imported += 1;
    }
    imported
}

// ─── Auto-detect multi-format importer ───────────────────────────────────────

pub fn import_bytes(
    vault: &mut Vault,
    data: &[u8],
    filename: &str,
    passphrase: Option<&str>,
) -> Result<usize, VaultError> {
    let lower = filename.to_ascii_lowercase();

    if data.starts_with(EXPORT_MAGIC) {
        let incoming = Vault::open_encrypted_export(data, passphrase.unwrap_or(""))?;
        let stats = crate::sync::merge_vaults(vault, &incoming);
        return Ok(stats.added + stats.updated);
    }

    if data.starts_with(FLUX_EXPORT_MAGIC) {
        let plain = open_flux_export(data, passphrase.unwrap_or(""))?;
        let flux: FluxVault = serde_json::from_slice(&plain)?;
        return Ok(merge_flux_credentials(vault, flux.entries));
    }

    if data.starts_with(b"PK\x03\x04") || lower.ends_with(".zip") {
        return import_zip(vault, data);
    }

    let text = std::str::from_utf8(data)
        .map_err(|_| VaultError::Import("unsupported binary import file".into()))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        import_json(vault, text)
    } else {
        import_csv(vault, text)
    }
}

fn open_flux_export(data: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let rest = data
        .strip_prefix(FLUX_EXPORT_MAGIC)
        .ok_or_else(|| VaultError::Import("truncated Flux export".into()))?;
    if rest.len() < 4 {
        return Err(VaultError::Import("truncated Flux export".into()));
    }
    let header_len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    if rest.len() < 4 + header_len {
        return Err(VaultError::Import("truncated Flux export".into()));
    }
    let wrap: KeyWrap = serde_json::from_slice(&rest[4..4 + header_len])?;
    if passphrase.is_empty() {
        return Err(VaultError::Import(
            "this is an encrypted .fluxvault export — enter its passphrase".into(),
        ));
    }
    let ek = Zeroizing::new(unwrap_key(passphrase, &wrap).map_err(|_| {
        VaultError::Import("wrong passphrase for Flux export".into())
    })?);
    Ok(Zeroizing::new(open(&ek, &rest[4 + header_len..])?))
}

fn import_zip(vault: &mut Vault, data: &[u8]) -> Result<usize, VaultError> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data))
        .map_err(|e| VaultError::Import(e.to_string()))?;
    let (mut json_idx, mut csv_idx) = (None, None);
    for i in 0..zip.len() {
        let entry = zip
            .by_index(i)
            .map_err(|e| VaultError::Import(e.to_string()))?;
        let name = entry.name().to_ascii_lowercase();
        drop(entry);
        if name.ends_with(".json") && json_idx.is_none() {
            json_idx = Some(i);
        } else if name.ends_with(".csv") && csv_idx.is_none() {
            csv_idx = Some(i);
        }
    }
    let pick = json_idx
        .or(csv_idx)
        .ok_or_else(|| VaultError::Import("no .json or .csv found in archive".into()))?;
    let is_json = Some(pick) == json_idx;
    let mut s = String::new();
    let read = zip
        .by_index(pick)
        .map_err(|e| VaultError::Import(e.to_string()))?
        .take(MAX_IMPORT_BYTES + 1)
        .read_to_string(&mut s)
        .map_err(|e| VaultError::Import(e.to_string()))?;
    if read as u64 > MAX_IMPORT_BYTES {
        return Err(VaultError::Import("export file is too large".into()));
    }
    if is_json {
        import_json(vault, &s)
    } else {
        import_csv(vault, &s)
    }
}

pub fn import_json(vault: &mut Vault, json: &str) -> Result<usize, VaultError> {
    let probe: serde_json::Value = serde_json::from_str(json)?;
    if probe.get("entries").is_some() {
        let flux: FluxVault = serde_json::from_str(json)?;
        Ok(merge_flux_credentials(vault, flux.entries))
    } else if probe.get("vaults").is_some() {
        import_proton(vault, json)
    } else if probe.get("items").is_some() && probe.get("version").is_some() {
        let incoming: Vault = serde_json::from_str(json)?;
        let stats = crate::sync::merge_vaults(vault, &incoming);
        Ok(stats.added + stats.updated)
    } else if probe.get("items").is_some() {
        import_bitwarden(vault, json)
    } else {
        Err(VaultError::Import("unrecognized JSON export schema".into()))
    }
}

pub fn import_csv(vault: &mut Vault, data: &str) -> Result<usize, VaultError> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(data.as_bytes());
    let headers = rdr
        .headers()
        .map_err(|e| VaultError::Import(e.to_string()))?
        .clone();
    let col = |names: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| names.iter().any(|n| h.trim().eq_ignore_ascii_case(n)))
    };
    let (i_name, i_url, i_user, i_email, i_pass, i_note, i_totp, i_type) = (
        col(&["name", "title"]),
        col(&["url", "urls", "website", "login_uri", "login_uris"]),
        col(&["username", "login", "user", "login_username"]),
        col(&["email"]),
        col(&["password", "pass", "login_password"]),
        col(&["note", "notes"]),
        col(&["totp", "otp", "otpauth", "totpuri", "login_totp"]),
        col(&["type"]),
    );

    let mut creds = Vec::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|e| VaultError::Import(e.to_string()))?;
        let get = |i: Option<usize>| i.and_then(|i| rec.get(i)).unwrap_or("").trim().to_string();
        if let Some(ti) = i_type {
            let t = rec.get(ti).unwrap_or("").trim().to_ascii_lowercase();
            if !t.is_empty() && t != "login" {
                continue;
            }
        }
        let password = get(i_pass);
        let username = {
            let u = get(i_user);
            if u.is_empty() { get(i_email) } else { u }
        };
        if password.is_empty() && username.is_empty() {
            continue;
        }
        let urls: Vec<String> = get(i_url)
            .split([',', ' ', '\n', '\t'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let name = {
            let nm = get(i_name);
            if !nm.is_empty() {
                nm
            } else {
                urls.first().map(|u| host_of(u)).unwrap_or_default()
            }
        };
        let first = urls.first().cloned().unwrap_or_default();
        creds.push(FluxCredential {
            id: VaultItem::flux_stable_id(&name, &username, &first),
            name,
            urls,
            username,
            password,
            totp: get(i_totp),
            notes: get(i_note),
            created_ms: 0,
        });
    }
    Ok(merge_flux_credentials(vault, creds))
}

// ─── Proton Pass & Bitwarden JSON schemas ────────────────────────────────────

#[derive(Deserialize)]
struct ProtonExport {
    #[serde(default)]
    vaults: HashMap<String, ProtonVault>,
}

#[derive(Deserialize)]
struct ProtonVault {
    #[serde(default)]
    items: Vec<ProtonItem>,
}

#[derive(Deserialize)]
struct ProtonItem {
    #[serde(default)]
    state: u8,
    data: ProtonItemData,
}

#[derive(Deserialize)]
struct ProtonItemData {
    #[serde(rename = "type", default)]
    item_type: String,
    #[serde(default)]
    metadata: ProtonMeta,
    #[serde(default)]
    content: ProtonContent,
}

#[derive(Deserialize, Default)]
struct ProtonMeta {
    #[serde(default)]
    name: String,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize, Default)]
struct ProtonContent {
    #[serde(default)]
    username: String,
    #[serde(rename = "itemUsername", default)]
    item_username: String,
    #[serde(rename = "itemEmail", default)]
    item_email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(rename = "totpUri", default)]
    totp_uri: String,
}

fn import_proton(vault: &mut Vault, json: &str) -> Result<usize, VaultError> {
    let exp: ProtonExport = serde_json::from_str(json)?;
    let mut creds = Vec::new();
    for pv in exp.vaults.values() {
        for item in &pv.items {
            if item.state == 2 || item.data.item_type != "login" {
                continue;
            }
            let c = &item.data.content;
            let username = [&c.item_username, &c.username, &c.item_email]
                .into_iter()
                .find(|s| !s.trim().is_empty())
                .cloned()
                .unwrap_or_default();
            let first = c.urls.first().cloned().unwrap_or_default();
            creds.push(FluxCredential {
                id: VaultItem::flux_stable_id(&item.data.metadata.name, &username, &first),
                name: item.data.metadata.name.clone(),
                urls: c
                    .urls
                    .iter()
                    .filter(|u| !u.trim().is_empty())
                    .cloned()
                    .collect(),
                username,
                password: c.password.clone(),
                totp: c.totp_uri.clone(),
                notes: item.data.metadata.note.clone(),
                created_ms: 0,
            });
        }
    }
    Ok(merge_flux_credentials(vault, creds))
}

#[derive(Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Deserialize)]
struct BitwardenItem {
    #[serde(rename = "type", default)]
    item_type: u8,
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(rename = "deletedDate", default)]
    deleted_date: Option<String>,
    #[serde(default)]
    login: Option<BitwardenLogin>,
}

#[derive(Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

fn import_bitwarden(vault: &mut Vault, json: &str) -> Result<usize, VaultError> {
    let exp: BitwardenExport = serde_json::from_str(json)?;
    if exp.encrypted {
        return Err(VaultError::Import(
            "encrypted Bitwarden export — export as unencrypted .json instead".into(),
        ));
    }
    let mut creds = Vec::new();
    for item in exp.items {
        if item.item_type != 1 || item.deleted_date.is_some() {
            continue;
        }
        let Some(login) = item.login else { continue };
        let urls: Vec<String> = login
            .uris
            .into_iter()
            .filter_map(|u| u.uri)
            .chain(login.uri)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let first = urls.first().cloned().unwrap_or_default();
        let name = if item.name.trim().is_empty() {
            host_of(&first)
        } else {
            item.name
        };
        creds.push(FluxCredential {
            id: VaultItem::flux_stable_id(&name, &login.username, &first),
            name,
            urls,
            username: login.username,
            password: login.password,
            totp: login.totp.unwrap_or_default(),
            notes: item.notes.unwrap_or_default(),
            created_ms: 0,
        });
    }
    Ok(merge_flux_credentials(vault, creds))
}
