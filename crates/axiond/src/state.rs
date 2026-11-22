//! Persistent vault state, process/memory hardening (`RLIMIT_CORE=0`, `mlock`),
//! key management (Keychain-first / 0600 headless fallback / Argon2id master password),
//! unlock brute-force backoff, tamper-evident audit logging, and generation-tagged
//! read caches for sub-millisecond RPC responses.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use axion_proto::{AuditLogReport, ItemSummary, SecurityPosture, SyncStatus, VaultStatus};
use axion_vault::health::{self, HealthReport};
use axion_vault::sync::{
    content_digest, merge_vaults, open_envelope, seal_envelope_from_serialized, MergeStats,
};
use axion_vault::{
    decode_hex_32, encode_hex, new_key, random_bytes, unix_ms, unwrap_key, wrap_key, KeyWrap,
    Vault, VAULT_DB_MAGIC,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::audit::AuditLog;

const KEYRING_SERVICE: &str = "dev.axion.vault";
const KEYRING_ACCOUNT: &str = "vault-data-key-v1";

static CORE_DUMPS_DISABLED: AtomicBool = AtomicBool::new(false);

/// Harden the daemon process at boot: disable core dumps and tighten umask to 0077.
pub fn harden_process() {
    unsafe {
        libc::umask(0o077);
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0 {
            CORE_DUMPS_DISABLED.store(true, Ordering::Relaxed);
        }
    }
}

/// 256-bit key buffer pinned in physical RAM via `mlock` (preventing swap) and
/// explicitly zeroized + `munlock`ed on Drop.
pub struct PinnedKey {
    buf: Box<[u8; 32]>,
    locked: bool,
}

impl PinnedKey {
    pub fn new(raw: [u8; 32]) -> Self {
        let buf = Box::new(raw);
        let locked = unsafe { libc::mlock(buf.as_ptr() as *const libc::c_void, 32) == 0 };
        Self { buf, locked }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.buf
    }

    pub fn is_mlocked(&self) -> bool {
        self.locked
    }
}

impl Drop for PinnedKey {
    fn drop(&mut self) {
        self.buf.zeroize();
        if self.locked {
            unsafe {
                let _ = libc::munlock(self.buf.as_ptr() as *const libc::c_void, 32);
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MetaConfig {
    #[serde(default = "default_protection")]
    pub protection: String, // "keychain" | "password"
    #[serde(default = "default_autolock")]
    pub autolock_minutes: u64,
    #[serde(default = "default_clipboard_clear")]
    pub clipboard_clear_seconds: u64,
    #[serde(default = "default_true")]
    pub flux_auto_sync: bool,
    #[serde(default)]
    pub icloud_mirror: bool,
    #[serde(default = "default_true")]
    pub ssh_agent_enabled: bool,
    #[serde(default = "default_true")]
    pub ssh_agent_touchid: bool,
    #[serde(default)]
    pub ssh_agent_grace_seconds: u64,
    #[serde(default = "default_true")]
    pub ai_enabled: bool,
    #[serde(default = "default_ai_endpoint")]
    pub ai_endpoint: String,
    #[serde(default = "default_ai_model")]
    pub ai_model: String,
    #[serde(default)]
    pub ai_include_notes: bool,
    #[serde(default)]
    pub ai_think_enabled: bool,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub vault_id: String,
}

fn default_protection() -> String {
    "keychain".into()
}
fn default_autolock() -> u64 {
    15
}
fn default_clipboard_clear() -> u64 {
    30
}
fn default_true() -> bool {
    true
}
fn default_ai_endpoint() -> String {
    "http://100.109.107.16:11434".into()
}
fn default_ai_model() -> String {
    "gemma4:12b-it-qat".into()
}

impl Default for MetaConfig {
    fn default() -> Self {
        Self {
            protection: default_protection(),
            autolock_minutes: default_autolock(),
            clipboard_clear_seconds: default_clipboard_clear(),
            flux_auto_sync: true,
            icloud_mirror: false,
            ssh_agent_enabled: true,
            ssh_agent_touchid: true,
            ssh_agent_grace_seconds: 0,
            ai_enabled: true,
            ai_endpoint: default_ai_endpoint(),
            ai_model: default_ai_model(),
            ai_include_notes: false,
            ai_think_enabled: false,
            device_name: host_short_name(),
            vault_id: String::new(),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PeerConfig {
    #[serde(default)]
    pub listen_addr: Option<String>,
    #[serde(default)]
    pub peer_name: Option<String>,
    #[serde(default)]
    pub peer_url: Option<String>,
    /// When set on a thin-client MacBook, `axiond` proxies all RPCs to this remote
    /// Tailscale vault server without initializing any local `vault.bin`.
    #[serde(default)]
    pub remote_url: Option<String>,
    /// 64-char hex HMAC secret shared between paired Macs (never sent over the wire).
    #[serde(default)]
    pub sync_token: String,
}

#[derive(Clone, Default)]
pub struct SyncRuntime {
    pub peer_online: bool,
    pub last_sync_ms: Option<u64>,
    pub last_error: Option<String>,
    pub remote_digest: Option<String>,
}

pub struct Unlocked {
    pub vault: Vault,
    pub dk: PinnedKey,
}

#[derive(Default)]
struct ReadCache {
    gen: u64,
    all_summaries: Vec<ItemSummary>,
    active_summaries: Vec<ItemSummary>,
    health: Option<HealthReport>,
}

#[derive(Default)]
struct UnlockLimiter {
    failures: u32,
    locked_until_ms: u64,
}

pub struct DaemonState {
    pub home: PathBuf,
    pub vault_path: PathBuf,
    pub open: RwLock<Option<Unlocked>>,
    pub meta: RwLock<MetaConfig>,
    pub peer: RwLock<PeerConfig>,
    pub sync_rt: RwLock<SyncRuntime>,
    pub key_source: RwLock<String>,
    pub cached_digest: RwLock<String>,
    pub audit: AuditLog,
    pub ai_actions: Mutex<HashMap<String, crate::ai::PendingAction>>,
    cache: RwLock<ReadCache>,
    unlock_guard: Mutex<UnlockLimiter>,
    boot: Instant,
    last_activity_ms: AtomicU64,
    pub vault_gen: AtomicU64,
    pub dirty_gen: AtomicU64,
}

impl DaemonState {
    pub fn init(home: PathBuf, listen_override: Option<String>) -> Arc<Self> {
        let _ = fs::create_dir_all(&home);
        set_dir_owner_only(&home);

        let vault_path = home.join("vault.bin");
        let mut meta = read_meta(&home);
        if meta.device_name.trim().is_empty() {
            meta.device_name = host_short_name();
        }
        let mut peer = read_peer(&home);
        if let Some(addr) = listen_override {
            peer.listen_addr = Some(addr);
        }
        if peer.sync_token.trim().is_empty() {
            peer.sync_token = encode_hex(&new_key());
            let _ = write_peer(&home, &peer);
        }

        let password_mode = home.join("keywrap.json").is_file() && meta.protection != "keychain";
        if password_mode {
            meta.protection = "password".into();
        }

        let state = Arc::new(Self {
            home: home.clone(),
            vault_path,
            open: RwLock::new(None),
            meta: RwLock::new(meta),
            peer: RwLock::new(peer),
            sync_rt: RwLock::new(SyncRuntime::default()),
            key_source: RwLock::new(if password_mode {
                "password".into()
            } else {
                "loading".into()
            }),
            cached_digest: RwLock::new(String::new()),
            audit: AuditLog::new(&home),
            ai_actions: Mutex::new(HashMap::new()),
            cache: RwLock::new(ReadCache::default()),
            unlock_guard: Mutex::new(UnlockLimiter::default()),
            boot: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            vault_gen: AtomicU64::new(1),
            dirty_gen: AtomicU64::new(0),
        });

        if !password_mode {
            state.hydrate_keychain_or_file();
        }
        state.touch();
        state.record_audit(
            "daemon_start",
            "axiond",
            &format!(
                "protection={}, key_source={}, mlock={}",
                state.meta.read().protection,
                state.key_source.read(),
                state.is_memory_locked()
            ),
        );
        state
    }

    pub fn now_elapsed_ms(&self) -> u64 {
        self.boot.elapsed().as_millis() as u64
    }

    pub fn touch(&self) {
        self.last_activity_ms
            .store(self.now_elapsed_ms(), Ordering::Relaxed);
    }

    pub fn is_memory_locked(&self) -> bool {
        self.open
            .read()
            .as_ref()
            .is_some_and(|u| u.dk.is_mlocked())
    }

    pub fn record_audit(&self, event: &str, actor: &str, detail: &str) {
        let dk_copy = self.open.read().as_ref().map(|u| *u.dk.as_bytes());
        self.audit
            .record(dk_copy.as_ref(), event, actor, detail);
    }

    pub fn audit_report(&self, limit: usize) -> AuditLogReport {
        let dk_copy = self.open.read().as_ref().map(|u| *u.dk.as_bytes());
        self.audit.report(dk_copy.as_ref(), limit)
    }

    pub fn security_posture(&self) -> SecurityPosture {
        let meta = self.meta.read().clone();
        let peer = self.peer.read().clone();
        let audit = self.audit_report(1);
        let vault_format = match fs::read(&self.vault_path) {
            Ok(b) if b.starts_with(VAULT_DB_MAGIC) => "AXIONDB2 (AES-256-GCM + HKDF-SHA256 + AAD)".into(),
            Ok(b) if !b.is_empty() => "v1 (legacy — upgrades on next write)".into(),
            _ => "AXIONDB2 (pending first write)".into(),
        };
        let tailscale_only = peer
            .listen_addr
            .as_deref()
            .is_some_and(|a| a.starts_with("100.") || a.starts_with("127."));
        SecurityPosture {
            key_source: self.key_source.read().clone(),
            protection: meta.protection,
            vault_format,
            memory_locked: self.is_memory_locked(),
            core_dumps_disabled: CORE_DUMPS_DISABLED.load(Ordering::Relaxed),
            peer_auth: "HMAC-SHA256 + Nonce Replay Guard + AXIONSY2".into(),
            tailscale_only,
            listen_addr: peer.listen_addr,
            audit_chain_valid: audit.chain_valid,
            audit_entries: audit.total_entries,
            unlock_failures: self.unlock_guard.lock().failures,
            storage_mode: "local".into(),
            remote_url: None,
        }
    }

    pub fn status(&self) -> VaultStatus {
        let meta = self.meta.read().clone();
        let guard = self.open.read();
        let (locked, total_items, trashed_items, login_count, vault_id, digest) =
            if let Some(u) = guard.as_ref() {
                let active = u.vault.active_items().count();
                let trashed = u.vault.items.len().saturating_sub(active);
                let logins = u.vault.active_logins().count();
                (
                    false,
                    active,
                    trashed,
                    logins,
                    u.vault.vault_id.clone(),
                    self.cached_digest.read().clone(),
                )
            } else {
                (
                    true,
                    0,
                    0,
                    0,
                    meta.vault_id.clone(),
                    self.cached_digest.read().clone(),
                )
            };

        VaultStatus {
            device_name: meta.device_name,
            vault_id,
            locked,
            protection: meta.protection,
            key_source: self.key_source.read().clone(),
            total_items,
            trashed_items,
            login_count,
            autolock_minutes: meta.autolock_minutes,
            clipboard_clear_seconds: meta.clipboard_clear_seconds,
            flux_auto_sync: meta.flux_auto_sync,
            icloud_mirror: meta.icloud_mirror,
            ssh_agent_enabled: meta.ssh_agent_enabled,
            ssh_agent_touchid: meta.ssh_agent_touchid,
            ssh_agent_grace_seconds: meta.ssh_agent_grace_seconds,
            storage_mode: "local".into(),
            remote_url: None,
            digest,
        }
    }

    pub fn sync_status(&self) -> SyncStatus {
        let meta = self.meta.read().clone();
        let peer = self.peer.read().clone();
        let rt = self.sync_rt.read().clone();
        let local_digest = self.cached_digest.read().clone();
        let in_sync = match &rt.remote_digest {
            Some(rd) if !local_digest.is_empty() => rd == &local_digest,
            _ => false,
        };
        SyncStatus {
            device_name: meta.device_name,
            vault_id: meta.vault_id,
            listen_addr: peer.listen_addr,
            peer_name: peer.peer_name,
            peer_url: peer.peer_url,
            peer_online: rt.peer_online,
            icloud_mirror: meta.icloud_mirror,
            icloud_path: icloud_sync_path().map(|p| p.display().to_string()),
            last_sync_ms: rt.last_sync_ms,
            last_error: rt.last_error,
            local_digest,
            remote_digest: rt.remote_digest,
            in_sync,
        }
    }

    fn hydrate_keychain_or_file(&self) {
        let (dk_opt, source) = obtain_key(&self.home);
        let Some(dk) = dk_opt else {
            *self.key_source.write() = "none".into();
            return;
        };

        let mut legacy_v1 = false;
        let mut vault = match fs::read(&self.vault_path) {
            Ok(blob) if !blob.is_empty() => {
                legacy_v1 = !blob.starts_with(VAULT_DB_MAGIC);
                match Vault::decrypt(&dk, &blob) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("axiond: failed to decrypt vault.bin: {e}");
                        *self.key_source.write() = "error".into();
                        return;
                    }
                }
            }
            Ok(_) => self.make_fresh_vault(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.make_fresh_vault(),
            Err(e) => {
                eprintln!("axiond: failed to read vault.bin: {e}");
                *self.key_source.write() = "error".into();
                return;
            }
        };

        if self.meta.read().vault_id.is_empty() {
            let mut m = self.meta.write();
            m.vault_id = vault.vault_id.clone();
            let _ = write_meta(&self.home, &m);
        } else if vault.vault_id != self.meta.read().vault_id && vault.items.is_empty() {
            vault.vault_id = self.meta.read().vault_id.clone();
        }

        let pending_merged = self.apply_pending_envelope_inner(&mut vault, &dk);

        let digest = content_digest(&vault);
        *self.cached_digest.write() = digest;
        *self.open.write() = Some(Unlocked {
            vault,
            dk: PinnedKey::new(dk),
        });
        *self.key_source.write() = source.into();
        self.invalidate_cache();

        // Automatically upgrade legacy v1 vault.bin to AXIONDB2 + HKDF-SHA256 + AAD!
        if legacy_v1 || pending_merged || !self.vault_path.exists() {
            let _ = self.persist();
        }
    }

    fn make_fresh_vault(&self) -> Vault {
        let id = self.meta.read().vault_id.clone();
        if id.is_empty() {
            Vault::new()
        } else {
            Vault::with_id(id)
        }
    }

    fn apply_pending_envelope_inner(&self, vault: &mut Vault, dk: &[u8; 32]) -> bool {
        let pending = self.home.join("sync-pending.bin");
        if let Ok(blob) = fs::read(&pending) {
            if let Ok((_hdr, incoming)) = open_envelope(&blob, dk) {
                let stats = merge_vaults(vault, &incoming);
                let _ = fs::remove_file(&pending);
                return stats.changed();
            }
        }
        false
    }

    /// Migrate vault data key from `~/.axion/key.bin` into macOS Keychain and securely
    /// shred + remove `key.bin`.
    pub fn migrate_key_to_keychain(&self, actor: &str) -> Result<String, String> {
        if self.meta.read().protection == "password" {
            return Err("Vault is in master-password mode (stronger than Keychain)".into());
        }
        let dk = {
            let guard = self.open.read();
            *guard.as_ref().ok_or("Vault must be unlocked to migrate key")?.dk.as_bytes()
        };
        let entry =
            keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).map_err(|e| e.to_string())?;
        entry
            .set_password(&encode_hex(&dk))
            .map_err(|e| format!("macOS Keychain write failed: {e}"))?;

        // Read back and verify byte-for-byte before touching key.bin!
        let verify_hex = entry
            .get_password()
            .map_err(|e| format!("macOS Keychain verification failed: {e}"))?;
        let verified = decode_hex_32(&verify_hex)
            .map_err(|_| "macOS Keychain verification returned corrupt key".to_string())?;
        if verified != dk {
            return Err("macOS Keychain verification mismatch — keeping key.bin intact".into());
        }

        let key_path = self.home.join("key.bin");
        if key_path.exists() {
            shred_file(&key_path)?;
        }
        *self.key_source.write() = "keychain".into();
        self.record_audit("keychain_migrated", actor, "key moved to macOS Keychain and key.bin shredded");
        Ok("keychain".into())
    }

    pub fn unlock(&self, password: &str, actor: &str) -> Result<(), String> {
        if self.open.read().is_some() {
            return Ok(());
        }
        // Exponential brute-force cooldown guard.
        {
            let lim = self.unlock_guard.lock();
            let now = self.now_elapsed_ms();
            if now < lim.locked_until_ms {
                let wait = ((lim.locked_until_ms - now) + 999) / 1000;
                return Err(format!("Too many failed attempts — wait {wait}s before trying again"));
            }
        }

        let wrap = read_keywrap(&self.home)?;
        let dk = match unwrap_key(password, &wrap) {
            Ok(dk) => {
                let mut lim = self.unlock_guard.lock();
                lim.failures = 0;
                lim.locked_until_ms = 0;
                dk
            }
            Err(_) => {
                let mut lim = self.unlock_guard.lock();
                lim.failures = lim.failures.saturating_add(1);
                if lim.failures >= 3 {
                    let exp = (lim.failures - 3).min(4);
                    let backoff_ms = (2_000u64 << exp).min(30_000);
                    lim.locked_until_ms = self.now_elapsed_ms().saturating_add(backoff_ms);
                }
                let fails = lim.failures;
                drop(lim);
                self.record_audit("unlock_fail", actor, &format!("attempt #{fails}"));
                return Err("Incorrect master password".to_string());
            }
        };

        let mut vault = match fs::read(&self.vault_path) {
            Ok(blob) if !blob.is_empty() => Vault::decrypt(&dk, &blob).map_err(|e| e.to_string())?,
            Ok(_) => self.make_fresh_vault(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.make_fresh_vault(),
            Err(e) => return Err(format!("Could not read vault: {e}")),
        };
        let pending_merged = self.apply_pending_envelope_inner(&mut vault, &dk);
        let digest = content_digest(&vault);
        *self.cached_digest.write() = digest;
        *self.open.write() = Some(Unlocked {
            vault,
            dk: PinnedKey::new(dk),
        });
        self.invalidate_cache();
        self.touch();
        if pending_merged {
            let _ = self.persist();
        }
        self.record_audit("unlock_ok", actor, "master password verified");
        Ok(())
    }

    pub fn lock(&self, actor: &str) {
        *self.open.write() = None;
        self.ai_actions.lock().clear();
        self.invalidate_cache();
        self.record_audit("lock", actor, "vault locked and memory zeroized");
    }

    pub fn set_master_password(&self, password: &str, actor: &str) -> Result<(), String> {
        if password.trim().len() < 8 {
            return Err("Master password must be at least 8 characters".into());
        }
        let dk = {
            let guard = self.open.read();
            *guard.as_ref().ok_or("Unlock the vault first")?.dk.as_bytes()
        };
        let wrap = wrap_key(password, &dk).map_err(|e| e.to_string())?;
        let json = serde_json::to_string_pretty(&wrap).map_err(|e| e.to_string())?;
        write_secret_atomic(&self.home.join("keywrap.json"), json.as_bytes())?;
        {
            let mut m = self.meta.write();
            m.protection = "password".into();
            write_meta(&self.home, &m)?;
        }
        purge_unlocked_keys(&self.home);
        *self.key_source.write() = "password".into();
        self.record_audit("master_pw_set", actor, "Argon2id keywrap enabled; unlocked keys purged");
        Ok(())
    }

    pub fn disable_master_password(&self, password: &str, actor: &str) -> Result<(), String> {
        let dk = {
            let guard = self.open.read();
            *guard.as_ref().ok_or("Unlock the vault first")?.dk.as_bytes()
        };
        let wrap = read_keywrap(&self.home)?;
        let check = unwrap_key(password, &wrap).map_err(|_| "Incorrect master password".to_string())?;
        if check != dk {
            return Err("Incorrect master password".into());
        }
        let source = store_key(&self.home, &dk);
        if source == "none" {
            return Err("Failed to persist vault key to Keychain or key file".into());
        }
        {
            let mut m = self.meta.write();
            m.protection = "keychain".into();
            write_meta(&self.home, &m)?;
        }
        let _ = shred_file(&self.home.join("keywrap.json"));
        *self.key_source.write() = source.into();
        self.record_audit("master_pw_disabled", actor, &format!("reverted to {source}"));
        Ok(())
    }

    pub fn maybe_autolock(&self) -> bool {
        let meta = self.meta.read().clone();
        if meta.protection != "password" || meta.autolock_minutes == 0 {
            return false;
        }
        if self.open.read().is_none() {
            return false;
        }
        let idle = self
            .now_elapsed_ms()
            .saturating_sub(self.last_activity_ms.load(Ordering::Relaxed));
        if idle >= meta.autolock_minutes * 60_000 {
            self.lock("autolock");
            return true;
        }
        false
    }

    pub fn read_open<R>(&self, f: impl FnOnce(&Vault) -> R) -> Result<R, String> {
        let guard = self.open.read();
        let u = guard.as_ref().ok_or("Vault is locked")?;
        self.touch();
        Ok(f(&u.vault))
    }

    pub fn probe_open<R>(&self, f: impl FnOnce(&Vault) -> R) -> Result<R, String> {
        let guard = self.open.read();
        let u = guard.as_ref().ok_or("Vault is locked")?;
        Ok(f(&u.vault))
    }

    pub fn write_open<R>(&self, f: impl FnOnce(&mut Vault) -> R) -> Result<R, String> {
        let result = {
            let mut guard = self.open.write();
            let u = guard.as_mut().ok_or("Vault is locked")?;
            f(&mut u.vault)
        };
        self.touch();
        self.invalidate_cache();
        self.persist()?;
        self.dirty_gen.fetch_add(1, Ordering::Relaxed);
        Ok(result)
    }

    // ─── Cached fast-path reads (O(1) clone on unchanged generation) ─────────

    fn invalidate_cache(&self) {
        self.vault_gen.fetch_add(1, Ordering::Relaxed);
        let mut c = self.cache.write();
        c.gen = 0;
        c.all_summaries.clear();
        c.active_summaries.clear();
        c.health = None;
    }

    pub fn list_summaries_cached(&self, include_trashed: bool) -> Result<Vec<ItemSummary>, String> {
        let cur_gen = self.vault_gen.load(Ordering::Relaxed);
        {
            let c = self.cache.read();
            if c.gen == cur_gen && !c.all_summaries.is_empty() {
                return Ok(if include_trashed {
                    c.all_summaries.clone()
                } else {
                    c.active_summaries.clone()
                });
            }
        }
        let all: Vec<ItemSummary> = self.probe_open(|v| {
            let mut list: Vec<ItemSummary> = v.items.iter().map(ItemSummary::from).collect();
            list.sort_by(|a, b| {
                b.pinned
                    .cmp(&a.pinned)
                    .then_with(|| b.favorite.cmp(&a.favorite))
                    .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            });
            list
        })?;
        let active: Vec<ItemSummary> = all.iter().filter(|i| i.trashed_ms.is_none()).cloned().collect();
        {
            let mut c = self.cache.write();
            c.gen = cur_gen;
            c.all_summaries = all.clone();
            c.active_summaries = active.clone();
        }
        Ok(if include_trashed { all } else { active })
    }

    pub fn health_audit_cached(&self) -> Result<HealthReport, String> {
        let cur_gen = self.vault_gen.load(Ordering::Relaxed);
        {
            let c = self.cache.read();
            if c.gen == cur_gen {
                if let Some(ref rep) = c.health {
                    return Ok(rep.clone());
                }
            }
        }
        let rep = self.probe_open(health::analyze)?;
        {
            let mut c = self.cache.write();
            if c.gen != cur_gen {
                c.gen = cur_gen;
                c.all_summaries.clear();
                c.active_summaries.clear();
            }
            c.health = Some(rep.clone());
        }
        Ok(rep)
    }

    /// Single-serialization persist: serializes vault JSON ONCE into a zeroizing buffer
    /// and seals both `AXIONDB2` `vault.bin` and `AXIONSY2` `sync-envelope.bin`.
    pub fn persist(&self) -> Result<(), String> {
        let guard = self.open.read();
        let u = guard.as_ref().ok_or("Vault is locked")?;
        let plaintext = Zeroizing::new(serde_json::to_vec(&u.vault).map_err(|e| e.to_string())?);
        let blob = u
            .vault
            .encrypt_serialized(u.dk.as_bytes(), &plaintext)
            .map_err(|e| e.to_string())?;
        write_secret_atomic(&self.vault_path, &blob)?;

        let device = self.meta.read().device_name.clone();
        let (hdr, env) =
            seal_envelope_from_serialized(&u.vault, &plaintext, u.dk.as_bytes(), &device)
                .map_err(|e| e.to_string())?;
        write_secret_atomic(&self.home.join("sync-envelope.bin"), &env)?;
        *self.cached_digest.write() = hdr.digest;
        Ok(())
    }

    /// Read the latest encrypted sync envelope (works even when locked!).
    pub fn current_envelope(&self) -> Result<Vec<u8>, String> {
        if let Ok(env) = fs::read(self.home.join("sync-envelope.bin")) {
            if !env.is_empty() {
                return Ok(env);
            }
        }
        let guard = self.open.read();
        if let Some(u) = guard.as_ref() {
            let plaintext =
                Zeroizing::new(serde_json::to_vec(&u.vault).map_err(|e| e.to_string())?);
            let device = self.meta.read().device_name.clone();
            let (hdr, env) =
                seal_envelope_from_serialized(&u.vault, &plaintext, u.dk.as_bytes(), &device)
                    .map_err(|e| e.to_string())?;
            *self.cached_digest.write() = hdr.digest;
            return Ok(env);
        }
        Err("No encrypted sync envelope available yet".into())
    }

    /// Accept an encrypted `AXIONSY2`/`AXIONSY1` envelope from a peer or iCloud mirror.
    pub fn ingest_envelope(&self, blob: &[u8]) -> Result<MergeStats, String> {
        let local_vid = self.meta.read().vault_id.clone();
        let hdr = axion_vault::sync::peek_envelope_header(blob).map_err(|e| e.to_string())?;
        if !local_vid.is_empty() && !hdr.vault_id.is_empty() && hdr.vault_id != local_vid {
            return Err("Rejected envelope from a different vault_id".into());
        }

        let is_open = self.open.read().is_some();
        if !is_open {
            write_secret_atomic(&self.home.join("sync-pending.bin"), blob)?;
            write_secret_atomic(&self.home.join("sync-envelope.bin"), blob)?;
            let mut rt = self.sync_rt.write();
            rt.remote_digest = Some(hdr.digest);
            rt.last_sync_ms = Some(unix_ms());
            rt.last_error = None;
            return Ok(MergeStats::default());
        }

        let (stats, changed) = {
            let mut guard = self.open.write();
            let u = guard.as_mut().ok_or("Vault is locked")?;
            let (hdr, incoming) = open_envelope(blob, u.dk.as_bytes()).map_err(|e| e.to_string())?;
            let stats = merge_vaults(&mut u.vault, &incoming);
            let mut rt = self.sync_rt.write();
            rt.remote_digest = Some(hdr.digest);
            rt.last_sync_ms = Some(unix_ms());
            rt.last_error = None;
            let changed = stats.changed();
            (stats, changed)
        };
        if changed {
            self.invalidate_cache();
            self.persist()?;
        }
        Ok(stats)
    }

    pub fn save_meta(&self) -> Result<(), String> {
        let m = self.meta.read().clone();
        write_meta(&self.home, &m)
    }

    pub fn save_peer(&self) -> Result<(), String> {
        let p = self.peer.read().clone();
        write_peer(&self.home, &p)
    }

    pub fn add_attachment(
        &self,
        item_id: &str,
        filename: String,
        mime_type: String,
        raw_bytes: &[u8],
    ) -> Result<axion_vault::AttachmentMeta, String> {
        let meta = {
            let mut guard = self.open.write();
            let u = guard.as_mut().ok_or("Vault is locked")?;
            let dk = *u.dk.as_bytes();
            u.vault
                .add_attachment(&dk, item_id, filename, mime_type, raw_bytes)
                .map_err(|e| e.to_string())?
        };
        self.touch();
        self.invalidate_cache();
        self.persist()?;
        self.dirty_gen.fetch_add(1, Ordering::Relaxed);
        Ok(meta)
    }

    pub fn open_attachment(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(axion_vault::AttachmentMeta, Zeroizing<Vec<u8>>), String> {
        let guard = self.open.read();
        let u = guard.as_ref().ok_or("Vault is locked")?;
        self.touch();
        u.vault
            .open_attachment(u.dk.as_bytes(), item_id, attachment_id)
            .map_err(|e| e.to_string())
    }

    pub fn remove_attachment(&self, item_id: &str, attachment_id: &str) -> Result<bool, String> {
        self.write_open(|v| v.remove_attachment(item_id, attachment_id))
    }

    pub fn pairing_bundle(&self) -> Result<axion_proto::PairingBundle, String> {
        let (vault_id, vault_key_hex) = {
            let guard = self.open.read();
            let u = guard.as_ref().ok_or("Vault must be unlocked to pair a device")?;
            (u.vault.vault_id.clone(), encode_hex(u.dk.as_bytes()))
        };
        let meta = self.meta.read().clone();
        let peer = self.peer.read().clone();
        let peer_url = peer
            .listen_addr
            .as_deref()
            .filter(|a| !a.trim().is_empty())
            .map(|a| {
                if a.starts_with("http://") || a.starts_with("https://") {
                    a.to_string()
                } else {
                    format!("http://{a}")
                }
            })
            .or(peer.peer_url);

        Ok(axion_proto::PairingBundle {
            version: 1,
            vault_id,
            device_name: meta.device_name,
            peer_url,
            sync_token: peer.sync_token,
            vault_key_hex,
            icloud_mirror: meta.icloud_mirror,
        })
    }
}

// ─── Keychain-first key acquisition & secure shred ───────────────────────────

fn obtain_key(home: &Path) -> (Option<[u8; 32]>, &'static str) {
    // 1. Prefer macOS Keychain first (zero plaintext key file on disk).
    if let Ok(Some(k)) = keychain_get() {
        return (Some(k), "keychain");
    }
    // 2. Headless / paired fallback: 0600 key.bin.
    if let Some(k) = read_file_key(home) {
        return (Some(k), "file");
    }
    // 3. Never mint a new key if vault.bin already exists.
    if home.join("vault.bin").is_file()
        && fs::metadata(home.join("vault.bin"))
            .map(|m| m.len() > 0)
            .unwrap_or(true)
    {
        eprintln!("axiond: vault.bin exists but data key is missing");
        return (None, "none");
    }
    // 4. First launch: mint fresh 256-bit data key.
    let k = new_key();
    let src = store_key(home, &k);
    if src == "none" {
        (None, "none")
    } else {
        (Some(k), src)
    }
}

fn keychain_get() -> Result<Option<[u8; 32]>, String> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).map_err(|e| e.to_string())?;
    match entry.get_password() {
        Ok(hex) => decode_hex_32(&hex)
            .map(Some)
            .map_err(|e| e.to_string()),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn read_file_key(home: &Path) -> Option<[u8; 32]> {
    let raw = fs::read(home.join("key.bin")).ok()?;
    if raw.len() == 32 {
        raw.try_into().ok()
    } else if let Ok(s) = std::str::from_utf8(&raw) {
        decode_hex_32(s).ok()
    } else {
        None
    }
}

fn store_key(home: &Path, dk: &[u8; 32]) -> &'static str {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        if entry.set_password(&encode_hex(dk)).is_ok() {
            return "keychain";
        }
    }
    if write_secret_atomic(&home.join("key.bin"), dk).is_ok() {
        return "file";
    }
    "none"
}

fn purge_unlocked_keys(home: &Path) {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        let _ = entry.delete_credential();
    }
    let _ = shred_file(&home.join("key.bin"));
}

/// Overwrite a secret file with random bytes, then zeros, fsync, and unlink.
pub fn shred_file(path: &Path) -> Result<(), String> {
    if !path.is_file() {
        return Ok(());
    }
    let len = fs::metadata(path).map(|m| m.len() as usize).unwrap_or(64).max(64);
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        let mut junk = vec![0u8; len];
        for chunk in junk.chunks_mut(32) {
            let rnd = random_bytes::<32>();
            chunk.copy_from_slice(&rnd[..chunk.len()]);
        }
        let _ = f.write_all(&junk);
        let _ = f.sync_all();
        drop(f);
    }
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        let zeros = vec![0u8; len];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    fs::remove_file(path).map_err(|e| e.to_string())
}

pub fn write_secret_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn set_dir_owner_only(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

fn read_meta(home: &Path) -> MetaConfig {
    fs::read_to_string(home.join("meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(crate) fn write_meta(home: &Path, meta: &MetaConfig) -> Result<(), String> {
    let s = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())?;
    write_secret_atomic(&home.join("meta.json"), s.as_bytes())
}

pub fn read_peer_config(home: &Path) -> PeerConfig {
    read_peer(home)
}

fn read_peer(home: &Path) -> PeerConfig {
    fs::read_to_string(home.join("sync.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_peer(home: &Path, peer: &PeerConfig) -> Result<(), String> {
    let s = serde_json::to_string_pretty(peer).map_err(|e| e.to_string())?;
    write_secret_atomic(&home.join("sync.json"), s.as_bytes())
}

fn read_keywrap(home: &Path) -> Result<KeyWrap, String> {
    let s = fs::read_to_string(home.join("keywrap.json")).map_err(|e| e.to_string())?;
    serde_json::from_str(&s).map_err(|e| e.to_string())
}

pub fn icloud_sync_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let cloud_docs = home.join("Library/Mobile Documents/com~apple~CloudDocs");
    if cloud_docs.is_dir() {
        Some(cloud_docs.join("AxionVault/vault.axionsync"))
    } else {
        None
    }
}

pub fn host_short_name() -> String {
    std::process::Command::new("scutil")
        .args(["--get", "ComputerName"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                String::from_utf8(o.stdout).ok()
            } else {
                None
            }
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::process::Command::new("hostname")
                .arg("-s")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "Mac".into())
}
