//! Multi-device E2E encrypted sync: deterministic LWW + tombstone merge,
//! canonical content digests (so idle syncs write zero bytes), and authenticated
//! `AXIONSY1` envelopes whose metadata header is bound as AES-GCM AAD.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    encode_hex, open_with_aad, seal_with_aad, sync_envelope_key, unix_ms, Vault, VaultError,
    VaultItem,
};

pub const SYNC_MAGIC_V1: &[u8; 8] = b"AXIONSY1";
pub const SYNC_MAGIC: &[u8; 8] = b"AXIONSY2";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MergeStats {
    pub added: usize,
    pub updated: usize,
    pub deleted: usize,
    pub unchanged: usize,
}

impl MergeStats {
    pub fn changed(&self) -> bool {
        self.added > 0 || self.updated > 0 || self.deleted > 0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncHeader {
    pub vault_id: String,
    pub source_device: String,
    pub updated_ms: u64,
    pub digest: String,
    pub item_count: usize,
}

/// Deterministic SHA-256 digest of the canonical sorted vault state (items + tombstones + attachments).
/// Identical vault content produces the identical digest across Macs so idle syncs skip transfer.
pub fn content_digest(vault: &Vault) -> String {
    let mut items_sorted: Vec<&VaultItem> = vault.items.iter().collect();
    items_sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let tombstones_sorted: BTreeMap<&String, &u64> = vault.tombstones.iter().collect();
    let blobs_sorted: BTreeMap<&String, &String> = vault
        .attachment_blobs
        .iter()
        .map(|(k, v)| (k, &v.sha256))
        .collect();

    #[derive(Serialize)]
    struct Canonical<'a> {
        version: u32,
        items: &'a [&'a VaultItem],
        tombstones: &'a BTreeMap<&'a String, &'a u64>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        attachments: BTreeMap<&'a String, &'a String>,
    }

    let bytes = Zeroizing::new(
        serde_json::to_vec(&Canonical {
            version: vault.version,
            items: &items_sorted,
            tombstones: &tombstones_sorted,
            attachments: blobs_sorted,
        })
        .unwrap_or_default(),
    );
    let mut h = Sha256::new();
    h.update(&bytes);
    encode_hex(&h.finalize())
}

/// Deterministic Last-Write-Wins (LWW) + Tombstone merge.
/// Safe to apply in any order (commutative & idempotent).
pub fn merge_vaults(local: &mut Vault, incoming: &Vault) -> MergeStats {
    let mut stats = MergeStats::default();

    // 1. Merge tombstones (newest deletion timestamp wins per id).
    for (id, &del_ms) in &incoming.tombstones {
        local
            .tombstones
            .entry(id.clone())
            .and_modify(|cur| {
                if del_ms > *cur {
                    *cur = del_ms;
                }
            })
            .or_insert(del_ms);
    }

    // 2. Index local items by id.
    let mut by_id: HashMap<String, VaultItem> =
        local.items.drain(..).map(|i| (i.id.clone(), i)).collect();

    // Suppress any local item superseded by a tombstone.
    let mut removed_by_tombstone = 0usize;
    by_id.retain(|id, item| {
        if let Some(&del_ms) = local.tombstones.get(id) {
            if del_ms >= item.updated_ms {
                removed_by_tombstone += 1;
                return false;
            }
        }
        true
    });
    stats.deleted += removed_by_tombstone;

    // 3. Merge incoming items.
    for inc in &incoming.items {
        if let Some(&del_ms) = local.tombstones.get(&inc.id) {
            if del_ms >= inc.updated_ms {
                continue;
            }
        }
        match by_id.get(&inc.id) {
            None => {
                by_id.insert(inc.id.clone(), inc.clone());
                stats.added += 1;
            }
            Some(cur) => {
                if inc == cur {
                    stats.unchanged += 1;
                } else if inc.updated_ms > cur.updated_ms
                    || (inc.updated_ms == cur.updated_ms
                        && serde_json::to_vec(inc).unwrap_or_default()
                            > serde_json::to_vec(cur).unwrap_or_default())
                {
                    by_id.insert(inc.id.clone(), inc.clone());
                    stats.updated += 1;
                } else {
                    stats.unchanged += 1;
                }
            }
        }
    }

    let mut merged: Vec<VaultItem> = by_id.into_values().collect();
    merged.sort_by(|a, b| a.id.cmp(&b.id));
    local.items = merged;

    // 4. Merge encrypted attachment blobs and GC any unreferenced orphans.
    for (att_id, blob) in &incoming.attachment_blobs {
        local
            .attachment_blobs
            .entry(att_id.clone())
            .or_insert_with(|| blob.clone());
    }
    local.gc_attachment_blobs();
    stats
}

/// Seal a vault into an authenticated `AXIONSY2` E2E sync envelope using an
/// HKDF-derived sync subkey, with the metadata header authenticated as AES-GCM AAD.
pub fn seal_envelope(
    vault: &Vault,
    master_key: &[u8; 32],
    source_device: &str,
) -> Result<(SyncHeader, Vec<u8>), VaultError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(vault)?);
    seal_envelope_from_serialized(vault, &plaintext, master_key, source_device)
}

/// Fast path: seal an already-serialized vault JSON buffer (avoids redundant serialization).
pub fn seal_envelope_from_serialized(
    vault: &Vault,
    plaintext_json: &[u8],
    master_key: &[u8; 32],
    source_device: &str,
) -> Result<(SyncHeader, Vec<u8>), VaultError> {
    let header = SyncHeader {
        vault_id: vault.vault_id.clone(),
        source_device: source_device.to_string(),
        updated_ms: unix_ms(),
        digest: content_digest(vault),
        item_count: vault.active_items().count(),
    };
    let header_bytes = serde_json::to_vec(&header)?;
    let subkey = sync_envelope_key(master_key);
    let body = seal_with_aad(&subkey, plaintext_json, &header_bytes)?;

    let mut out = Vec::with_capacity(SYNC_MAGIC.len() + 4 + header_bytes.len() + body.len());
    out.extend_from_slice(SYNC_MAGIC);
    out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&body);
    Ok((header, out))
}

/// Peek at an envelope's unencrypted header without decrypting (for fast digest comparison).
pub fn peek_envelope_header(blob: &[u8]) -> Result<SyncHeader, VaultError> {
    let (_, header_bytes, _) = split_envelope(blob)?;
    Ok(serde_json::from_slice(header_bytes)?)
}

/// Verify AAD + decrypt an `AXIONSY2` (HKDF subkey) or legacy `AXIONSY1` sync envelope.
pub fn open_envelope(blob: &[u8], master_key: &[u8; 32]) -> Result<(SyncHeader, Vault), VaultError> {
    let (is_v2, header_bytes, body) = split_envelope(blob)?;
    let header: SyncHeader = serde_json::from_slice(header_bytes)?;
    let pt = if is_v2 {
        let subkey = sync_envelope_key(master_key);
        Zeroizing::new(open_with_aad(&subkey, body, header_bytes)?)
    } else {
        Zeroizing::new(open_with_aad(master_key, body, header_bytes)?)
    };
    let vault: Vault = serde_json::from_slice(&pt)?;
    if !header.vault_id.is_empty() && !vault.vault_id.is_empty() && header.vault_id != vault.vault_id {
        return Err(VaultError::Sync("envelope vault_id mismatch".into()));
    }
    Ok((header, vault))
}

fn split_envelope(blob: &[u8]) -> Result<(bool, &[u8], &[u8]), VaultError> {
    let (is_v2, rest) = if let Some(r) = blob.strip_prefix(SYNC_MAGIC) {
        (true, r)
    } else if let Some(r) = blob.strip_prefix(SYNC_MAGIC_V1) {
        (false, r)
    } else {
        return Err(VaultError::Sync("invalid sync envelope magic".into()));
    };
    if rest.len() < 4 {
        return Err(VaultError::Sync("truncated sync envelope".into()));
    }
    let header_len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    if header_len > 65_536 || rest.len() < 4 + header_len {
        return Err(VaultError::Sync("corrupt sync envelope header".into()));
    }
    Ok((is_v2, &rest[4..4 + header_len], &rest[4 + header_len..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{new_key, ItemPayload, SecureNoteData};

    fn note(id: &str, title: &str, updated_ms: u64) -> VaultItem {
        VaultItem {
            id: id.into(),
            title: title.into(),
            payload: ItemPayload::SecureNote(SecureNoteData {
                subtitle: String::new(),
                body: title.into(),
            }),
            notes: String::new(),
            tags: vec![],
            favorite: false,
            pinned: false,
            custom_fields: vec![],
            attachments: vec![],
            created_ms: 10,
            updated_ms,
            last_used_ms: 0,
            trashed_ms: None,
        }
    }

    #[test]
    fn lww_and_tombstone_merge_is_deterministic() {
        let mut a = Vault::with_id("v1".into());
        a.items.push(note("1", "old", 100));
        a.items.push(note("2", "keep-a", 200));

        let mut b = Vault::with_id("v1".into());
        b.items.push(note("1", "new", 150));
        b.tombstones.insert("2".into(), 250);
        b.items.push(note("3", "from-b", 300));

        let stats = merge_vaults(&mut a, &b);
        assert_eq!(stats.added, 1);
        assert_eq!(stats.updated, 1);
        assert_eq!(stats.deleted, 1);
        assert_eq!(a.items.len(), 2);
        assert_eq!(a.items.iter().find(|i| i.id == "1").unwrap().title, "new");
        assert!(a.items.iter().find(|i| i.id == "2").is_none());
    }

    #[test]
    fn envelope_aad_rejects_header_tamper() {
        let key = new_key();
        let mut v = Vault::with_id("v1".into());
        v.items.push(note("1", "secret", 100));
        let (hdr, mut blob) = seal_envelope(&v, &key, "tsukuyomi").unwrap();
        let (opened_hdr, opened_v) = open_envelope(&blob, &key).unwrap();
        assert_eq!(opened_hdr.digest, hdr.digest);
        assert_eq!(opened_v.items.len(), 1);

        // Flip a byte inside the JSON header (keeping valid length): AAD check must fail.
        blob[14] ^= 0x01;
        assert!(open_envelope(&blob, &key).is_err());
    }
}
