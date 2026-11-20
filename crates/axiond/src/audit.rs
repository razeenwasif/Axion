//! Tamper-evident HMAC-SHA256 hash-chained security audit log (`~/.axion/audit.jsonl`).
//!
//! Records security-relevant events (unlocks, failed unlocks, locks, syncs,
//! exports, key migrations, Flux syncs, purges) without ever writing secrets.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use axion_proto::{AuditEntry, AuditLogReport};
use axion_vault::{audit_chain_key, encode_hex, unix_ms};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(home: &Path) -> Self {
        Self {
            path: home.join("audit.jsonl"),
            lock: Mutex::new(()),
        }
    }

    pub fn record(
        &self,
        master_key: Option<&[u8; 32]>,
        event: &str,
        actor: &str,
        detail: &str,
    ) {
        let _guard = self.lock.lock();
        let existing = read_entries(&self.path);
        let (seq, prev_hash) = match existing.last() {
            Some(last) => (last.seq + 1, entry_digest(last)),
            None => (1, GENESIS_HASH.to_string()),
        };
        let timestamp_ms = unix_ms();
        let mac = compute_mac(master_key, seq, timestamp_ms, event, actor, detail, &prev_hash);
        let entry = AuditEntry {
            seq,
            timestamp_ms,
            event: event.to_string(),
            actor: actor.to_string(),
            detail: detail.to_string(),
            prev_hash,
            mac,
        };
        if let Ok(mut line) = serde_json::to_string(&entry) {
            line.push('\n');
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&self.path)
            {
                let _ = f.write_all(line.as_bytes());
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
            }
        }
    }

    pub fn report(&self, master_key: Option<&[u8; 32]>, limit: usize) -> AuditLogReport {
        let _guard = self.lock.lock();
        let entries = read_entries(&self.path);
        let chain_valid = verify_chain(&entries, master_key);
        let total = entries.len();
        let start = total.saturating_sub(limit.clamp(1, 500));
        let mut recent: Vec<AuditEntry> = entries[start..].to_vec();
        recent.reverse(); // newest first for UI display
        AuditLogReport {
            chain_valid,
            total_entries: total,
            entries: recent,
        }
    }
}

fn read_entries(path: &Path) -> Vec<AuditEntry> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<AuditEntry>(l).ok())
        .collect()
}

fn entry_digest(e: &AuditEntry) -> String {
    let canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        e.seq, e.timestamp_ms, e.event, e.actor, e.detail, e.prev_hash, e.mac
    );
    encode_hex(&Sha256::digest(canonical.as_bytes()))
}

fn compute_mac(
    master_key: Option<&[u8; 32]>,
    seq: u64,
    timestamp_ms: u64,
    event: &str,
    actor: &str,
    detail: &str,
    prev_hash: &str,
) -> String {
    let msg = format!("{seq}|{timestamp_ms}|{event}|{actor}|{detail}|{prev_hash}");
    if let Some(mk) = master_key {
        let subkey = audit_chain_key(mk);
        let mut mac =
            Hmac::<Sha256>::new_from_slice(subkey.as_ref()).expect("HMAC accepts 32-byte key");
        mac.update(msg.as_bytes());
        format!("hmac:{}", encode_hex(&mac.finalize().into_bytes()))
    } else {
        format!("sha256:{}", encode_hex(&Sha256::digest(msg.as_bytes())))
    }
}

fn verify_chain(entries: &[AuditEntry], master_key: Option<&[u8; 32]>) -> bool {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;
    for e in entries {
        if e.seq != expected_seq || e.prev_hash != expected_prev {
            return false;
        }
        if e.mac.starts_with("hmac:") {
            if let Some(mk) = master_key {
                let want = compute_mac(
                    Some(mk),
                    e.seq,
                    e.timestamp_ms,
                    &e.event,
                    &e.actor,
                    &e.detail,
                    &e.prev_hash,
                );
                if !constant_time_eq(e.mac.as_bytes(), want.as_bytes()) {
                    return false;
                }
            }
        } else if e.mac.starts_with("sha256:") {
            let want = compute_mac(
                None,
                e.seq,
                e.timestamp_ms,
                &e.event,
                &e.actor,
                &e.detail,
                &e.prev_hash,
            );
            if !constant_time_eq(e.mac.as_bytes(), want.as_bytes()) {
                return false;
            }
        } else {
            return false;
        }
        expected_prev = entry_digest(e);
        expected_seq += 1;
    }
    true
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    diff == 0
}
