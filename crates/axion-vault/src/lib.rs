//! Axion encrypted sensitive-information vault core.
//!
//! Pure, OS-independent core: rich typed vault items (Logins, Payment Cards,
//! Identities, API Keys, SSH Keys, Crypto/Recovery Seeds, Bank Accounts, and
//! Secure Notes), AES-256-GCM at-rest encryption with fresh 96-bit CSPRNG
//! nonces, Argon2id key wrapping, RFC 6238 TOTP, password/passphrase
//! generation, security health audits, deterministic LWW + tombstone sync, and
//! native bidirectional Flux password manager compatibility.

pub mod generator;
pub mod health;
pub mod import;
pub mod sync;
pub mod totp;

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use base64::Engine;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_SCHEMA_VERSION: u32 = 2;
pub const VAULT_DB_MAGIC: &[u8; 8] = b"AXIONDB2";
pub const EXPORT_MAGIC: &[u8; 8] = b"AXIONVT1";
pub const FLUX_EXPORT_MAGIC: &[u8; 8] = b"FLUXVLT1";
pub const MAX_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;

const DOMAIN_VAULT_STORAGE: &[u8] = b"axion-v2-vault-storage";
const DOMAIN_SYNC_ENVELOPE: &[u8] = b"axion-v2-sync-envelope";
const DOMAIN_AUDIT_CHAIN: &[u8] = b"axion-v2-audit-chain";
const DOMAIN_ATTACHMENT_BLOB: &[u8] = b"axion-v2-attachment-blob";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault crypto error (bad key or corrupt data)")]
    Crypto,
    #[error("vault serialization: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("import error: {0}")]
    Import(String),
    #[error("totp error: {0}")]
    Totp(String),
    #[error("sync error: {0}")]
    Sync(String),
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Login,
    Card,
    Identity,
    ApiKey,
    SshKey,
    CryptoRecovery,
    BankAccount,
    SecureNote,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Concealed,
    Totp,
    Url,
    Date,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub id: String,
    pub label: String,
    pub value: String,
    #[zeroize(skip)]
    pub kind: FieldKind,
}

impl std::fmt::Debug for CustomField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomField")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field(
                "value",
                &if matches!(self.kind, FieldKind::Concealed | FieldKind::Totp) {
                    "<redacted>"
                } else {
                    self.value.as_str()
                },
            )
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LoginData {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub urls: Vec<String>,
    /// `otpauth://` URI or raw Base32 secret.
    #[serde(default)]
    pub totp: String,
    /// Optional stable Flux credential id for zero-duplication bidirectional sync.
    #[serde(default)]
    pub flux_id: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CardData {
    #[serde(default)]
    pub cardholder: String,
    #[serde(default)]
    pub number: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub exp_month: String,
    #[serde(default)]
    pub exp_year: String,
    #[serde(default)]
    pub cvv: String,
    #[serde(default)]
    pub pin: String,
    #[serde(default)]
    pub billing_zip: String,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IdentityData {
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub date_of_birth: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub document_type: String,
    #[serde(default)]
    pub document_number: String,
    #[serde(default)]
    pub issuing_country: String,
    #[serde(default)]
    pub issue_date: String,
    #[serde(default)]
    pub expiry_date: String,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ApiKeyData {
    #[serde(default)]
    pub provider: String,
    /// e.g. "production", "staging", "development"
    #[serde(default)]
    pub environment: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub env_var_name: String,
    #[serde(default)]
    pub expires_at: String,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SshKeyData {
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub host_alias: String,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CryptoRecoveryData {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub wallet_address: String,
    #[serde(default)]
    pub seed_phrase: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub backup_codes: Vec<String>,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BankAccountData {
    #[serde(default)]
    pub bank_name: String,
    #[serde(default)]
    pub account_holder: String,
    #[serde(default)]
    pub account_type: String,
    #[serde(default)]
    pub routing_or_bsb: String,
    #[serde(default)]
    pub account_number: String,
    #[serde(default)]
    pub swift_bic: String,
    #[serde(default)]
    pub iban: String,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecureNoteData {
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub body: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemPayload {
    Login(LoginData),
    Card(CardData),
    Identity(IdentityData),
    ApiKey(ApiKeyData),
    SshKey(SshKeyData),
    CryptoRecovery(CryptoRecoveryData),
    BankAccount(BankAccountData),
    SecureNote(SecureNoteData),
}

impl ItemPayload {
    pub fn kind(&self) -> ItemKind {
        match self {
            ItemPayload::Login(_) => ItemKind::Login,
            ItemPayload::Card(_) => ItemKind::Card,
            ItemPayload::Identity(_) => ItemKind::Identity,
            ItemPayload::ApiKey(_) => ItemKind::ApiKey,
            ItemPayload::SshKey(_) => ItemKind::SshKey,
            ItemPayload::CryptoRecovery(_) => ItemKind::CryptoRecovery,
            ItemPayload::BankAccount(_) => ItemKind::BankAccount,
            ItemPayload::SecureNote(_) => ItemKind::SecureNote,
        }
    }
}

/// Metadata for an encrypted document attachment stored inside `AXIONDB2`.
/// The binary payload stays encrypted in `Vault::attachment_blobs` with its own
/// HKDF domain-separated subkey and per-attachment AAD.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentMeta {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub created_ms: u64,
}

/// Encrypted binary attachment blob held inside `Vault::attachment_blobs`.
/// Remains encrypted even while the vault is open in RAM; decrypted on-demand
/// into a `Zeroizing<Vec<u8>>` only when previewed or exported.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedAttachment {
    pub item_id: String,
    pub sha256: String,
    pub ciphertext_b64: String,
}

impl std::fmt::Debug for EncryptedAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedAttachment")
            .field("item_id", &self.item_id)
            .field("sha256", &self.sha256)
            .field("ciphertext_len", &self.ciphertext_b64.len())
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultItem {
    pub id: String,
    pub title: String,
    pub payload: ItemPayload,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    #[serde(default)]
    pub attachments: Vec<AttachmentMeta>,
    #[serde(default)]
    pub created_ms: u64,
    #[serde(default)]
    pub updated_ms: u64,
    #[serde(default)]
    pub last_used_ms: u64,
    #[serde(default)]
    pub trashed_ms: Option<u64>,
}

impl std::fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultItem")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("kind", &self.kind())
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .field("updated_ms", &self.updated_ms)
            .finish()
    }
}

impl VaultItem {
    pub fn kind(&self) -> ItemKind {
        self.payload.kind()
    }

    pub fn is_trashed(&self) -> bool {
        self.trashed_ms.is_some()
    }

    pub fn subtitle(&self) -> String {
        match &self.payload {
            ItemPayload::Login(l) => {
                if !l.username.trim().is_empty() {
                    l.username.clone()
                } else {
                    l.urls
                        .first()
                        .map(|u| host_of(u))
                        .unwrap_or_default()
                }
            }
            ItemPayload::Card(c) => {
                let digits: String = c.number.chars().filter(|ch| ch.is_ascii_digit()).collect();
                let brand = if c.brand.trim().is_empty() {
                    detect_card_brand(&digits)
                } else {
                    c.brand.clone()
                };
                if digits.len() >= 4 {
                    let last4 = &digits[digits.len() - 4..];
                    if brand.is_empty() {
                        format!("•••• {last4}")
                    } else {
                        format!("{brand} •••• {last4}")
                    }
                } else {
                    c.cardholder.clone()
                }
            }
            ItemPayload::Identity(i) => {
                if !i.document_type.trim().is_empty() {
                    i.document_type.clone()
                } else if !i.full_name.trim().is_empty() {
                    i.full_name.clone()
                } else {
                    i.email.clone()
                }
            }
            ItemPayload::ApiKey(a) => {
                let mut parts = Vec::new();
                if !a.provider.trim().is_empty() {
                    parts.push(a.provider.trim());
                }
                if !a.environment.trim().is_empty() {
                    parts.push(a.environment.trim());
                }
                parts.join(" · ")
            }
            ItemPayload::SshKey(s) => {
                if !s.host_alias.trim().is_empty() {
                    s.host_alias.clone()
                } else if !s.key_type.trim().is_empty() {
                    s.key_type.clone()
                } else {
                    s.fingerprint.clone()
                }
            }
            ItemPayload::CryptoRecovery(c) => {
                if !c.network.trim().is_empty() {
                    c.network.clone()
                } else if !c.wallet_address.trim().is_empty() {
                    let addr = c.wallet_address.trim();
                    if addr.len() > 14 {
                        format!("{}…{}", &addr[..6], &addr[addr.len() - 4..])
                    } else {
                        addr.to_string()
                    }
                } else {
                    let words = c.seed_phrase.split_whitespace().count();
                    if words > 0 {
                        format!("{words}-word recovery phrase")
                    } else {
                        "Recovery vault".into()
                    }
                }
            }
            ItemPayload::BankAccount(b) => {
                if !b.bank_name.trim().is_empty() {
                    let digits: String = b
                        .account_number
                        .chars()
                        .filter(|ch| ch.is_ascii_alphanumeric())
                        .collect();
                    if digits.len() >= 4 {
                        format!("{} · •••• {}", b.bank_name.trim(), &digits[digits.len() - 4..])
                    } else {
                        b.bank_name.clone()
                    }
                } else {
                    b.account_holder.clone()
                }
            }
            ItemPayload::SecureNote(n) => {
                if !n.subtitle.trim().is_empty() {
                    n.subtitle.clone()
                } else {
                    n.body
                        .lines()
                        .find(|l| !l.trim().is_empty())
                        .map(|l| l.trim().chars().take(48).collect())
                        .unwrap_or_else(|| "Encrypted note".into())
                }
            }
        }
    }

    pub fn primary_host(&self) -> Option<String> {
        match &self.payload {
            ItemPayload::Login(l) => l.urls.first().map(|u| host_of(u)).filter(|h| !h.is_empty()),
            ItemPayload::ApiKey(a) => {
                let h = host_of(&a.endpoint);
                if h.is_empty() { None } else { Some(h) }
            }
            _ => None,
        }
    }

    pub fn has_totp(&self) -> bool {
        if let ItemPayload::Login(l) = &self.payload {
            if !l.totp.trim().is_empty() {
                return true;
            }
        }
        self.custom_fields
            .iter()
            .any(|f| f.kind == FieldKind::Totp && !f.value.trim().is_empty())
    }

    pub fn primary_totp_uri(&self) -> Option<&str> {
        if let ItemPayload::Login(l) = &self.payload {
            if !l.totp.trim().is_empty() {
                return Some(l.totp.trim());
            }
        }
        self.custom_fields
            .iter()
            .find(|f| f.kind == FieldKind::Totp && !f.value.trim().is_empty())
            .map(|f| f.value.trim())
    }

    pub fn primary_secret(&self) -> Option<String> {
        match &self.payload {
            ItemPayload::Login(l) if !l.password.is_empty() => Some(l.password.clone()),
            ItemPayload::Card(c) if !c.number.is_empty() => Some(c.number.clone()),
            ItemPayload::Identity(i) if !i.document_number.is_empty() => {
                Some(i.document_number.clone())
            }
            ItemPayload::ApiKey(a) if !a.secret.is_empty() => Some(a.secret.clone()),
            ItemPayload::SshKey(s) if !s.private_key.is_empty() => Some(s.private_key.clone()),
            ItemPayload::CryptoRecovery(c) if !c.seed_phrase.is_empty() => {
                Some(c.seed_phrase.clone())
            }
            ItemPayload::BankAccount(b) if !b.account_number.is_empty() => {
                Some(b.account_number.clone())
            }
            ItemPayload::SecureNote(n) if !n.body.is_empty() => Some(n.body.clone()),
            _ => None,
        }
    }

    pub fn match_host(&self, host: &str, port: Option<u16>) -> Option<(HostMatch, String)> {
        if self.is_trashed() {
            return None;
        }
        let ItemPayload::Login(l) = &self.payload else {
            return None;
        };
        match_urls_for_host(&l.urls, host, port)
    }

    /// Stable ID compatible with Flux's `Credential::stable_id` for login items.
    pub fn flux_stable_id(name: &str, username: &str, url: &str) -> String {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        name.hash(&mut h);
        username.hash(&mut h);
        url.hash(&mut h);
        format!("{:016x}", h.finish())
    }
}

pub fn detect_card_brand(digits: &str) -> String {
    if digits.starts_with('4') {
        "Visa".into()
    } else if digits.starts_with("34") || digits.starts_with("37") {
        "Amex".into()
    } else if digits.starts_with("51")
        || digits.starts_with("52")
        || digits.starts_with("53")
        || digits.starts_with("54")
        || digits.starts_with("55")
        || (digits.len() >= 4
            && digits[..4]
                .parse::<u32>()
                .is_ok_and(|n| (2221..=2720).contains(&n)))
    {
        "Mastercard".into()
    } else if digits.starts_with("6011") || digits.starts_with("65") {
        "Discover".into()
    } else {
        String::new()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMatch {
    Exact,
    Related,
}

fn strip_www(host: &str) -> &str {
    match host.strip_prefix("www.") {
        Some(rest) if rest.contains('.') => rest,
        _ => host,
    }
}

pub fn host_of(url: &str) -> String {
    let s = url.trim();
    let s = s.split("://").nth(1).unwrap_or(s);
    let s = s.split(['/', '?', '#']).next().unwrap_or(s);
    let s = s.rsplit('@').next().unwrap_or(s);
    let s = s.split(':').next().unwrap_or(s);
    strip_www(&s.to_ascii_lowercase()).to_string()
}

fn web_host_of(url: &str) -> String {
    match url.trim().split_once("://") {
        Some((scheme, _))
            if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") =>
        {
            String::new()
        }
        _ => host_of(url),
    }
}

fn web_origin_of(url: &str) -> (String, Option<u16>, bool) {
    let host = web_host_of(url);
    if host.is_empty() {
        return (host, None, false);
    }
    let s = url.trim();
    let (scheme, rest) = match s.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, s),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let written = authority
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok());
    let port = written.or(match scheme.as_deref() {
        Some("https") => Some(443),
        Some("http") => Some(80),
        _ => None,
    });
    let plain_http = written.is_none() && scheme.as_deref() == Some("http");
    (host, port, plain_http)
}

pub fn match_urls_for_host(
    urls: &[String],
    host: &str,
    port: Option<u16>,
) -> Option<(HostMatch, String)> {
    let host = host.trim().to_ascii_lowercase();
    let host = strip_www(&host);
    if host.is_empty() {
        return None;
    }
    let mut related = None;
    for url in urls {
        let (saved, saved_port, plain_http) = web_origin_of(url);
        if saved.is_empty() {
            continue;
        }
        let same_port = match (saved_port, port) {
            (Some(a), Some(b)) => a == b || (plain_http && b == 443),
            _ => true,
        };
        if saved == host && same_port {
            return Some((HostMatch::Exact, saved));
        }
        if related.is_some() {
            continue;
        }
        if saved == host {
            let named = match saved_port {
                Some(p) => format!("{saved}:{p}"),
                None => saved,
            };
            related = Some((HostMatch::Related, named));
        } else if host.ends_with(&format!(".{saved}")) || saved.ends_with(&format!(".{host}")) {
            related = Some((HostMatch::Related, saved));
        }
    }
    related
}

/// The complete decrypted Axion vault. Wiped in memory when dropped or locked.
#[derive(Clone, Serialize, Deserialize)]
pub struct Vault {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "new_vault_id")]
    pub vault_id: String,
    #[serde(default)]
    pub items: Vec<VaultItem>,
    /// Permanent deletion tombstones (`item_id -> deleted_ms`) so deletes propagate across Macs.
    #[serde(default)]
    pub tombstones: HashMap<String, u64>,
    /// Encrypted binary attachment blobs (`attachment_id -> EncryptedAttachment`),
    /// sealed with HKDF `axion-v2-attachment-blob` + per-attachment AAD and synced E2E.
    #[serde(default)]
    pub attachment_blobs: HashMap<String, EncryptedAttachment>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.vault_id.zeroize();
        for item in &mut self.items {
            item.zeroize();
        }
        self.items.clear();
        self.tombstones.clear();
        for (_, blob) in &mut self.attachment_blobs {
            blob.zeroize();
        }
        self.attachment_blobs.clear();
    }
}

#[derive(Serialize, Deserialize)]
struct VaultDbHeader {
    version: u32,
    vault_id: String,
}

fn default_version() -> u32 {
    VAULT_SCHEMA_VERSION
}

pub fn new_vault_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Default for Vault {
    fn default() -> Self {
        Self {
            version: VAULT_SCHEMA_VERSION,
            vault_id: new_vault_id(),
            items: Vec::new(),
            tombstones: HashMap::new(),
            attachment_blobs: HashMap::new(),
        }
    }
}

/// Derive a domain-separated 256-bit subkey via HKDF-SHA256.
pub fn derive_subkey(master_key: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(b"axion-hkdf-salt-v2"), master_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(domain, okm.as_mut())
        .expect("32-byte HKDF output is always valid");
    okm
}

pub fn vault_storage_key(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_subkey(master_key, DOMAIN_VAULT_STORAGE)
}

pub fn sync_envelope_key(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_subkey(master_key, DOMAIN_SYNC_ENVELOPE)
}

pub fn audit_chain_key(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_subkey(master_key, DOMAIN_AUDIT_CHAIN)
}

pub fn attachment_blob_key(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive_subkey(master_key, DOMAIN_ATTACHMENT_BLOB)
}

fn attachment_aad(vault_id: &str, item_id: &str, att_id: &str, sha256: &str) -> String {
    format!("{vault_id}:{item_id}:{att_id}:{sha256}")
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_id(vault_id: String) -> Self {
        Self {
            version: VAULT_SCHEMA_VERSION,
            vault_id,
            items: Vec::new(),
            tombstones: HashMap::new(),
            attachment_blobs: HashMap::new(),
        }
    }

    /// Seal vault into `AXIONDB2` with HKDF domain-separated storage subkey + header AAD.
    pub fn encrypt(&self, master_key: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        let json = Zeroizing::new(serde_json::to_vec(self)?);
        self.encrypt_serialized(master_key, &json)
    }

    /// Seal pre-serialized vault JSON (avoids double serialization during persist + sync).
    pub fn encrypt_serialized(
        &self,
        master_key: &[u8; 32],
        plaintext_json: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let subkey = vault_storage_key(master_key);
        let hdr = VaultDbHeader {
            version: VAULT_SCHEMA_VERSION,
            vault_id: self.vault_id.clone(),
        };
        let hdr_bytes = serde_json::to_vec(&hdr)?;
        let body = seal_with_aad(&subkey, plaintext_json, &hdr_bytes)?;
        let mut out = Vec::with_capacity(VAULT_DB_MAGIC.len() + 4 + hdr_bytes.len() + body.len());
        out.extend_from_slice(VAULT_DB_MAGIC);
        out.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&hdr_bytes);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decrypt `AXIONDB2` (HKDF subkey + AAD) or transparently open legacy v1 blobs.
    pub fn decrypt(master_key: &[u8; 32], blob: &[u8]) -> Result<Self, VaultError> {
        if let Some(rest) = blob.strip_prefix(VAULT_DB_MAGIC) {
            if rest.len() < 4 {
                return Err(VaultError::Crypto);
            }
            let hdr_len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            if hdr_len > 16_384 || rest.len() < 4 + hdr_len {
                return Err(VaultError::Crypto);
            }
            let hdr_bytes = &rest[4..4 + hdr_len];
            let body = &rest[4 + hdr_len..];
            let hdr: VaultDbHeader = serde_json::from_slice(hdr_bytes)?;
            let subkey = vault_storage_key(master_key);
            let pt = Zeroizing::new(open_with_aad(&subkey, body, hdr_bytes)?);
            let vault: Self = serde_json::from_slice(&pt)?;
            if !hdr.vault_id.is_empty() && vault.vault_id != hdr.vault_id {
                return Err(VaultError::Crypto);
            }
            return Ok(vault);
        }
        // Legacy v1 fallback (seamless upgrade on next save).
        let pt = Zeroizing::new(open(master_key, blob)?);
        Ok(serde_json::from_slice(&pt)?)
    }

    pub fn upsert(&mut self, mut item: VaultItem) -> VaultItem {
        let now = unix_ms();
        if item.id.trim().is_empty() {
            item.id = uuid::Uuid::new_v4().to_string();
        }
        if item.created_ms == 0 {
            item.created_ms = now;
        }
        if item.updated_ms == 0 {
            item.updated_ms = now;
        }
        // Re-adding supersedes an older tombstone.
        if let Some(&del_ms) = self.tombstones.get(&item.id) {
            if item.updated_ms <= del_ms {
                item.updated_ms = del_ms + 1;
            }
            self.tombstones.remove(&item.id);
        }
        match self.items.iter_mut().find(|e| e.id == item.id) {
            Some(slot) => *slot = item.clone(),
            None => self.items.push(item.clone()),
        }
        item
    }

    /// Soft-delete to Trash, or permanently purge (recording a tombstone for sync).
    pub fn trash(&mut self, id: &str) -> bool {
        let now = unix_ms();
        if let Some(item) = self.items.iter_mut().find(|e| e.id == id) {
            item.trashed_ms = Some(now);
            item.updated_ms = now;
            return true;
        }
        false
    }

    pub fn restore(&mut self, id: &str) -> bool {
        let now = unix_ms();
        if let Some(item) = self.items.iter_mut().find(|e| e.id == id) {
            item.trashed_ms = None;
            item.updated_ms = now;
            return true;
        }
        false
    }

    pub fn purge(&mut self, id: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|e| e.id != id);
        if self.items.len() != before {
            self.tombstones.insert(id.to_string(), unix_ms());
            self.gc_attachment_blobs();
            true
        } else {
            false
        }
    }

    pub fn empty_trash(&mut self) -> usize {
        let now = unix_ms();
        let trashed_ids: Vec<String> = self
            .items
            .iter()
            .filter(|i| i.is_trashed())
            .map(|i| i.id.clone())
            .collect();
        let count = trashed_ids.len();
        for id in trashed_ids {
            self.tombstones.insert(id, now);
        }
        self.items.retain(|i| !i.is_trashed());
        self.gc_attachment_blobs();
        count
    }

    /// Encrypt and attach a binary document (up to `MAX_ATTACHMENT_BYTES`) to a vault item.
    /// The blob is sealed with an HKDF-derived `axion-v2-attachment-blob` subkey and AAD
    /// binding `(vault_id, item_id, attachment_id, sha256)`.
    pub fn add_attachment(
        &mut self,
        master_key: &[u8; 32],
        item_id: &str,
        filename: String,
        mime_type: String,
        raw_bytes: &[u8],
    ) -> Result<AttachmentMeta, VaultError> {
        if raw_bytes.is_empty() {
            return Err(VaultError::Import("attachment is empty".into()));
        }
        if raw_bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(VaultError::Import(format!(
                "attachment exceeds {} MiB limit",
                MAX_ATTACHMENT_BYTES / (1024 * 1024)
            )));
        }
        let clean_name = std::path::Path::new(filename.trim())
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        let clean_mime = if mime_type.trim().is_empty() {
            "application/octet-stream".to_string()
        } else {
            mime_type.trim().to_string()
        };

        let sha256 = encode_hex(&Sha256::digest(raw_bytes));
        let att_id = uuid::Uuid::new_v4().to_string();
        let now = unix_ms();
        let aad = attachment_aad(&self.vault_id, item_id, &att_id, &sha256);
        let subkey = attachment_blob_key(master_key);
        let sealed = seal_with_aad(&subkey, raw_bytes, aad.as_bytes())?;
        let ciphertext_b64 = base64::engine::general_purpose::STANDARD.encode(&sealed);

        let item = self
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::Import("target item not found".into()))?;

        let meta = AttachmentMeta {
            id: att_id.clone(),
            filename: clean_name,
            mime_type: clean_mime,
            size_bytes: raw_bytes.len() as u64,
            sha256: sha256.clone(),
            created_ms: now,
        };
        item.attachments.push(meta.clone());
        item.updated_ms = now;

        self.attachment_blobs.insert(
            att_id,
            EncryptedAttachment {
                item_id: item_id.to_string(),
                sha256,
                ciphertext_b64,
            },
        );
        Ok(meta)
    }

    /// Decrypt and verify an attachment into a zeroizing byte buffer.
    pub fn open_attachment(
        &self,
        master_key: &[u8; 32],
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(AttachmentMeta, Zeroizing<Vec<u8>>), VaultError> {
        let item = self
            .items
            .iter()
            .find(|i| i.id == item_id)
            .ok_or_else(|| VaultError::Import("item not found".into()))?;
        let meta = item
            .attachments
            .iter()
            .find(|a| a.id == attachment_id)
            .cloned()
            .ok_or_else(|| VaultError::Import("attachment not found on item".into()))?;
        let enc = self
            .attachment_blobs
            .get(attachment_id)
            .ok_or_else(|| VaultError::Import("attachment blob missing".into()))?;
        if enc.item_id != item_id || enc.sha256 != meta.sha256 {
            return Err(VaultError::Crypto);
        }
        let raw_ct = base64::engine::general_purpose::STANDARD
            .decode(&enc.ciphertext_b64)
            .map_err(|_| VaultError::Crypto)?;
        let aad = attachment_aad(&self.vault_id, item_id, attachment_id, &meta.sha256);
        let subkey = attachment_blob_key(master_key);
        let pt = Zeroizing::new(open_with_aad(&subkey, &raw_ct, aad.as_bytes())?);
        let actual_sha = encode_hex(&Sha256::digest(&pt));
        if actual_sha != meta.sha256 {
            return Err(VaultError::Crypto);
        }
        Ok((meta, pt))
    }

    /// Remove an attachment from an item and garbage-collect its encrypted blob.
    pub fn remove_attachment(&mut self, item_id: &str, attachment_id: &str) -> bool {
        let Some(item) = self.items.iter_mut().find(|i| i.id == item_id) else {
            return false;
        };
        let before = item.attachments.len();
        item.attachments.retain(|a| a.id != attachment_id);
        if item.attachments.len() != before {
            item.updated_ms = unix_ms();
            self.gc_attachment_blobs();
            true
        } else {
            false
        }
    }

    /// Drop any encrypted attachment blobs no longer referenced by any item.
    pub fn gc_attachment_blobs(&mut self) {
        let live: std::collections::HashSet<String> = self
            .items
            .iter()
            .flat_map(|i| i.attachments.iter().map(|a| a.id.clone()))
            .collect();
        self.attachment_blobs.retain(|id, _| live.contains(id));
    }

    pub fn active_items(&self) -> impl Iterator<Item = &VaultItem> {
        self.items.iter().filter(|i| !i.is_trashed())
    }

    pub fn active_logins(&self) -> impl Iterator<Item = &VaultItem> {
        self.active_items()
            .filter(|i| matches!(i.payload, ItemPayload::Login(_)))
    }

    pub fn export_encrypted(&self, passphrase: &str) -> Result<Vec<u8>, VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::Import(
                "an encrypted export requires a passphrase".into(),
            ));
        }
        let ek = Zeroizing::new(new_key());
        let wrap = wrap_key(passphrase, &ek)?;
        let header = serde_json::to_vec(&wrap)?;
        let body = self.encrypt(&ek)?;
        let mut out = Vec::with_capacity(EXPORT_MAGIC.len() + 4 + header.len() + body.len());
        out.extend_from_slice(EXPORT_MAGIC);
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn open_encrypted_export(data: &[u8], passphrase: &str) -> Result<Self, VaultError> {
        let rest = data
            .strip_prefix(EXPORT_MAGIC)
            .ok_or_else(|| VaultError::Import("not an Axion encrypted export".into()))?;
        if rest.len() < 4 {
            return Err(VaultError::Import("truncated Axion export".into()));
        }
        let header_len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        if rest.len() < 4 + header_len {
            return Err(VaultError::Import("truncated Axion export header".into()));
        }
        let wrap: KeyWrap = serde_json::from_slice(&rest[4..4 + header_len])?;
        let ek = Zeroizing::new(unwrap_key(passphrase, &wrap)?);
        Self::decrypt(&ek, &rest[4 + header_len..])
    }
}

// ─── AES-256-GCM primitives ──────────────────────────────────────────────────

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

pub fn new_key() -> [u8; 32] {
    random_bytes::<32>()
}

pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    seal_with_aad(key, plaintext, b"")
}

pub fn seal_with_aad(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let nonce_bytes = random_bytes::<12>();
    let nonce = GenericArray::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, VaultError> {
    open_with_aad(key, blob, b"")
}

pub fn open_with_aad(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
    if blob.len() < 12 + 16 {
        return Err(VaultError::Crypto);
    }
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let nonce = GenericArray::from_slice(&blob[..12]);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &blob[12..],
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto)
}

// ─── Master-password key wrapping (Argon2id) ─────────────────────────────────

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyWrap {
    pub kdf: String,
    pub salt: Vec<u8>,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub wrapped: Vec<u8>,
}

// OWASP-strong Argon2id parameters: 64 MiB, 3 iterations, 1 lane (fast on Apple Silicon ~70ms).
const ARGON_M: u32 = 65_536;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 1;

const ARGON_M_MAX: u32 = 524_288; // 512 MiB ceiling
const ARGON_T_MAX: u32 = 16;
const ARGON_P_MAX: u32 = 8;

fn derive_kek(
    password: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = argon2::Params::new(m, t, p, Some(32)).map_err(|_| VaultError::Crypto)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, kek.as_mut())
        .map_err(|_| VaultError::Crypto)?;
    Ok(kek)
}

pub fn wrap_key(password: &str, data_key: &[u8; 32]) -> Result<KeyWrap, VaultError> {
    let salt = random_bytes::<16>();
    let kek = derive_kek(password, &salt, ARGON_M, ARGON_T, ARGON_P)?;
    let wrapped = seal(&kek, data_key)?;
    Ok(KeyWrap {
        kdf: "argon2id".into(),
        salt: salt.to_vec(),
        m_cost: ARGON_M,
        t_cost: ARGON_T,
        p_cost: ARGON_P,
        wrapped,
    })
}

pub fn unwrap_key(password: &str, w: &KeyWrap) -> Result<[u8; 32], VaultError> {
    if w.kdf != "argon2id"
        || w.m_cost > ARGON_M_MAX
        || w.t_cost > ARGON_T_MAX
        || w.p_cost > ARGON_P_MAX
    {
        return Err(VaultError::Import(
            "unsupported key-derivation parameters".into(),
        ));
    }
    let kek = derive_kek(password, &w.salt, w.m_cost, w.t_cost, w.p_cost)?;
    let dk = Zeroizing::new(open(&kek, &w.wrapped)?);
    if dk.len() != 32 {
        return Err(VaultError::Crypto);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&dk);
    Ok(out)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], VaultError> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return Err(VaultError::Crypto);
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| VaultError::Crypto)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper() {
        let key = new_key();
        let mut vault = Vault::new();
        vault.upsert(VaultItem {
            id: "item-1".into(),
            title: "GitHub".into(),
            payload: ItemPayload::Login(LoginData {
                username: "razeen".into(),
                password: "super-secret-password".into(),
                urls: vec!["https://github.com".into()],
                totp: "JBSWY3DPEHPK3PXP".into(),
                flux_id: None,
            }),
            notes: "Personal".into(),
            tags: vec!["dev".into()],
            favorite: true,
            pinned: false,
            custom_fields: vec![],
            attachments: vec![],
            created_ms: 100,
            updated_ms: 100,
            last_used_ms: 0,
            trashed_ms: None,
        });
        let blob = vault.encrypt(&key).unwrap();
        let reopened = Vault::decrypt(&key, &blob).unwrap();
        assert_eq!(reopened.items.len(), 1);
        assert_eq!(reopened.items[0].title, "GitHub");

        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(Vault::decrypt(&key, &tampered).is_err());
    }

    #[test]
    fn wrap_unwrap_master_password() {
        let dk = new_key();
        let wrap = wrap_key("correct horse battery staple", &dk).unwrap();
        let recovered = unwrap_key("correct horse battery staple", &wrap).unwrap();
        assert_eq!(recovered, dk);
        assert!(unwrap_key("wrong password", &wrap).is_err());
    }

    #[test]
    fn hkdf_domain_separation_and_v1_compat() {
        let mk = new_key();
        let k_db = vault_storage_key(&mk);
        let k_sync = sync_envelope_key(&mk);
        let k_audit = audit_chain_key(&mk);
        assert_ne!(*k_db, mk);
        assert_ne!(*k_db, *k_sync);
        assert_ne!(*k_sync, *k_audit);

        // Encrypt using AXIONDB2 and ensure header tampering fails AAD check.
        let mut v = Vault::with_id("vault-42".into());
        v.upsert(VaultItem {
            id: "a".into(),
            title: "Test".into(),
            payload: ItemPayload::SecureNote(SecureNoteData {
                subtitle: String::new(),
                body: "hello".into(),
            }),
            notes: String::new(),
            tags: vec![],
            favorite: false,
            pinned: false,
            custom_fields: vec![],
            attachments: vec![],
            created_ms: 1,
            updated_ms: 1,
            last_used_ms: 0,
            trashed_ms: None,
        });
        let mut v2_blob = v.encrypt(&mk).unwrap();
        assert!(v2_blob.starts_with(VAULT_DB_MAGIC));
        assert_eq!(Vault::decrypt(&mk, &v2_blob).unwrap().items.len(), 1);
        v2_blob[14] ^= 0x01; // flip a header byte
        assert!(Vault::decrypt(&mk, &v2_blob).is_err());

        // Legacy v1 blob (raw seal with master key) still decrypts seamlessly.
        let raw_json = serde_json::to_vec(&v).unwrap();
        let v1_blob = seal(&mk, &raw_json).unwrap();
        assert_eq!(Vault::decrypt(&mk, &v1_blob).unwrap().items.len(), 1);
    }

    #[test]
    fn attachments_encrypt_verify_and_gc() {
        let mk = new_key();
        let mut v = Vault::with_id("vault-att".into());
        v.upsert(VaultItem {
            id: "doc-1".into(),
            title: "Passport".into(),
            payload: ItemPayload::Identity(IdentityData::default()),
            notes: String::new(),
            tags: vec![],
            favorite: false,
            pinned: false,
            custom_fields: vec![],
            attachments: vec![],
            created_ms: 10,
            updated_ms: 10,
            last_used_ms: 0,
            trashed_ms: None,
        });

        let payload = b"PDF-1.7-secret-recovery-kit-contents";
        let meta = v
            .add_attachment(&mk, "doc-1", "/tmp/recovery.pdf".into(), "application/pdf".into(), payload)
            .unwrap();
        assert_eq!(meta.filename, "recovery.pdf");
        assert_eq!(meta.size_bytes, payload.len() as u64);

        // Round-trip through AXIONDB2 storage
        let db = v.encrypt(&mk).unwrap();
        let mut reopened = Vault::decrypt(&mk, &db).unwrap();
        let (opened_meta, opened_bytes) = reopened.open_attachment(&mk, "doc-1", &meta.id).unwrap();
        assert_eq!(opened_meta.filename, "recovery.pdf");
        assert_eq!(opened_bytes.as_slice(), payload);

        // Tampering with item_id binding fails AAD check
        reopened
            .attachment_blobs
            .get_mut(&meta.id)
            .unwrap()
            .item_id = "other-item".into();
        assert!(reopened.open_attachment(&mk, "doc-1", &meta.id).is_err());

        // Removing attachment garbage-collects blob
        assert!(reopened.remove_attachment("doc-1", &meta.id));
        assert!(reopened.attachment_blobs.is_empty());
    }
}
