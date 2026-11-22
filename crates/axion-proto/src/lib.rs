//! JSON-lines wire protocol over `~/.axion/axiond.sock`.
//!
//! Each line sent by a client is a [`RpcRequest`] JSON object; each reply is a
//! single-line [`RpcResponse`] JSON object. Secrets never appear in list
//! summaries — they are returned only by explicit item/secret RPCs.

use axion_vault::generator::{GeneratedSecret, PassphraseOptions, PasswordOptions};
use axion_vault::health::HealthReport;
use axion_vault::import::FluxCredential;
use axion_vault::sync::MergeStats;
use axion_vault::totp::TotpCode;
use axion_vault::{AttachmentMeta, HostMatch, ItemKind, VaultItem};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    #[serde(flatten)]
    pub method: Method,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Method {
    Hello,
    Status,
    Unlock {
        password: String,
    },
    Lock,
    SetMasterPassword {
        password: String,
    },
    DisableMasterPassword {
        password: String,
    },
    SetSettings {
        autolock_minutes: Option<u64>,
        clipboard_clear_seconds: Option<u64>,
        flux_auto_sync: Option<bool>,
        icloud_mirror: Option<bool>,
        #[serde(default)]
        ssh_agent_enabled: Option<bool>,
        #[serde(default)]
        ssh_agent_touchid: Option<bool>,
        #[serde(default)]
        ssh_agent_grace_seconds: Option<u64>,
    },

    // Vault CRUD
    ListItems {
        #[serde(default)]
        include_trashed: bool,
    },
    GetItem {
        id: String,
    },
    UpsertItem {
        item: VaultItem,
    },
    TrashItem {
        id: String,
    },
    RestoreItem {
        id: String,
    },
    PurgeItem {
        id: String,
    },
    EmptyTrash,
    TouchItem {
        id: String,
    },
    ToggleFavorite {
        id: String,
    },
    TogglePinned {
        id: String,
    },

    // TOTP, Generator & Health
    GetTotp {
        id: String,
    },
    ComputeTotp {
        uri: String,
    },
    GeneratePassword {
        #[serde(default)]
        options: PasswordOptions,
    },
    GeneratePassphrase {
        #[serde(default)]
        options: PassphraseOptions,
    },
    HealthAudit,

    // Multi-device Sync (Mac mini <-> MacBook)
    SyncStatus,
    SyncNow,
    ConfigurePeer {
        peer_url: Option<String>,
        peer_name: Option<String>,
        sync_token: Option<String>,
        icloud_mirror: Option<bool>,
    },

    // Import / Export
    ImportFile {
        path: String,
        #[serde(default)]
        passphrase: Option<String>,
    },
    ExportFile {
        path: String,
        /// "axionvault" | "fluxvault"
        format: String,
        passphrase: String,
    },

    // Security & Audit
    SecurityInfo,
    AuditLog {
        #[serde(default)]
        limit: Option<usize>,
    },
    MigrateKeyToKeychain,

    // Encrypted Document Attachments (stored inside AXIONDB2 & synced via AXIONSY2)
    AddAttachment {
        item_id: String,
        filename: String,
        #[serde(default)]
        mime_type: String,
        data_b64: String,
    },
    GetAttachment {
        item_id: String,
        attachment_id: String,
    },
    DeleteAttachment {
        item_id: String,
        attachment_id: String,
    },

    // Built-in SSH Agent (SSH_AUTH_SOCK + Touch ID signing approval)
    SshAgentStatus,
    InstallSshConfig,
    SshAgentListIdentities,
    SshAgentSign {
        key_blob_b64: String,
        data_b64: String,
        flags: u32,
        caller: String,
    },

    // Companion Device Pairing (iOS / iPadOS QR code over local verified IPC)
    PairingPayload,

    // Native Flux Browser Bridge
    FluxBridgeStatus,
    FluxImportVault {
        #[serde(default)]
        flux_password: Option<String>,
    },
    FluxPushVault {
        #[serde(default)]
        flux_password: Option<String>,
    },
    FluxListLogins,
    FluxMatchHost {
        host: String,
        #[serde(default)]
        port: Option<u16>,
    },
    FluxReveal {
        id: String,
    },
    FluxUpsertLogin {
        credential: FluxCredential,
    },
    FluxRemoveLogin {
        id: String,
    },
    FluxSyncMerge {
        entries: Vec<FluxCredential>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RpcResponse {
    pub fn ok(id: u64, val: impl Serialize) -> Self {
        Self {
            id,
            ok: true,
            result: Some(serde_json::to_value(val).unwrap_or(serde_json::Value::Null)),
            error: None,
        }
    }

    pub fn err(id: u64, msg: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(msg.into()),
        }
    }
}

// ─── Wire payloads ───────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HelloInfo {
    pub app: String,
    pub version: String,
    pub protocol: u32,
    pub device_name: String,
    pub locked: bool,
    pub item_count: usize,
    pub login_count: usize,
    #[serde(default = "default_local")]
    pub storage_mode: String,
    #[serde(default)]
    pub remote_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultStatus {
    pub device_name: String,
    pub vault_id: String,
    pub locked: bool,
    /// "keychain" | "password"
    pub protection: String,
    /// "keychain" | "file" | "password" | "none"
    pub key_source: String,
    pub total_items: usize,
    pub trashed_items: usize,
    pub login_count: usize,
    pub autolock_minutes: u64,
    pub clipboard_clear_seconds: u64,
    pub flux_auto_sync: bool,
    pub icloud_mirror: bool,
    #[serde(default = "default_true")]
    pub ssh_agent_enabled: bool,
    #[serde(default = "default_true")]
    pub ssh_agent_touchid: bool,
    #[serde(default)]
    pub ssh_agent_grace_seconds: u64,
    #[serde(default = "default_local")]
    pub storage_mode: String,
    #[serde(default)]
    pub remote_url: Option<String>,
    pub digest: String,
}

fn default_true() -> bool {
    true
}

fn default_local() -> String {
    "local".into()
}

/// Safe metadata-only view for item lists (never carries raw passwords/keys/CVVs).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub kind: ItemKind,
    pub subtitle: String,
    pub primary_host: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub pinned: bool,
    pub has_totp: bool,
    pub flux_synced: bool,
    #[serde(default)]
    pub attachment_count: usize,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub last_used_ms: u64,
    pub trashed_ms: Option<u64>,
}

impl From<&VaultItem> for ItemSummary {
    fn from(item: &VaultItem) -> Self {
        let flux_synced = match &item.payload {
            axion_vault::ItemPayload::Login(l) => {
                l.flux_id.is_some() || item.tags.iter().any(|t| t == "flux")
            }
            _ => false,
        };
        Self {
            id: item.id.clone(),
            title: item.title.clone(),
            kind: item.kind(),
            subtitle: item.subtitle(),
            primary_host: item.primary_host(),
            tags: item.tags.clone(),
            favorite: item.favorite,
            pinned: item.pinned,
            has_totp: item.has_totp(),
            flux_synced,
            attachment_count: item.attachments.len(),
            created_ms: item.created_ms,
            updated_ms: item.updated_ms,
            last_used_ms: item.last_used_ms,
            trashed_ms: item.trashed_ms,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncStatus {
    pub device_name: String,
    pub vault_id: String,
    pub listen_addr: Option<String>,
    pub peer_name: Option<String>,
    pub peer_url: Option<String>,
    pub peer_online: bool,
    pub icloud_mirror: bool,
    pub icloud_path: Option<String>,
    pub last_sync_ms: Option<u64>,
    pub last_error: Option<String>,
    pub local_digest: String,
    pub remote_digest: Option<String>,
    pub in_sync: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncResult {
    pub pulled: MergeStats,
    pub pushed: bool,
    pub icloud_synced: bool,
    pub peer_online: bool,
    pub digest: String,
    pub timestamp_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FluxBridgeStatus {
    pub flux_dir_found: bool,
    pub flux_vault_present: bool,
    pub flux_protection: String,
    pub flux_login_count: Option<usize>,
    pub axion_login_count: usize,
    pub auto_sync_enabled: bool,
    pub socket_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FluxLoginMeta {
    pub id: String,
    pub axion_id: String,
    pub name: String,
    pub urls: Vec<String>,
    pub username: String,
    pub has_totp: bool,
    pub saved_host: Option<String>,
    pub exact: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FluxRevealPayload {
    pub id: String,
    pub username: String,
    pub password: String,
    pub totp_code: Option<TotpCode>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FluxSyncResult {
    pub imported: usize,
    pub pushed: usize,
    pub total_logins: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: String,
    pub actor: String,
    pub detail: String,
    pub prev_hash: String,
    pub mac: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditLogReport {
    pub chain_valid: bool,
    pub total_entries: usize,
    pub entries: Vec<AuditEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityPosture {
    pub key_source: String,
    pub protection: String,
    pub vault_format: String,
    pub memory_locked: bool,
    pub core_dumps_disabled: bool,
    pub peer_auth: String,
    pub tailscale_only: bool,
    pub listen_addr: Option<String>,
    pub audit_chain_valid: bool,
    pub audit_entries: usize,
    pub unlock_failures: u32,
    #[serde(default = "default_local")]
    pub storage_mode: String,
    #[serde(default)]
    pub remote_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshAgentIdentityWire {
    pub pub_blob_b64: String,
    pub comment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshAgentSignResponseWire {
    pub sig_blob_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttachmentPayload {
    pub meta: AttachmentMeta,
    pub data_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshAgentKeyInfo {
    pub item_id: String,
    pub title: String,
    pub key_type: String,
    pub fingerprint: String,
    pub comment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshAgentInfo {
    pub enabled: bool,
    pub listening: bool,
    pub socket_path: String,
    pub require_touchid: bool,
    pub touchid_helper_ready: bool,
    pub grace_seconds: u64,
    pub keys_loaded: usize,
    pub keys: Vec<SshAgentKeyInfo>,
    pub ssh_config_installed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairingBundle {
    pub version: u32,
    pub vault_id: String,
    pub device_name: String,
    pub peer_url: Option<String>,
    pub sync_token: String,
    pub vault_key_hex: String,
    pub icloud_mirror: bool,
}

impl std::fmt::Debug for PairingBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingBundle")
            .field("version", &self.version)
            .field("vault_id", &self.vault_id)
            .field("device_name", &self.device_name)
            .field("peer_url", &self.peer_url)
            .field("sync_token", &"<redacted>")
            .field("vault_key_hex", &"<redacted>")
            .field("icloud_mirror", &self.icloud_mirror)
            .finish()
    }
}

// Re-export key types for callers.
pub type HealthAuditResponse = HealthReport;
pub type GeneratorResponse = GeneratedSecret;
pub type MatchKind = HostMatch;
