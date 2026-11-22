//! Built-in OpenSSH Agent (`~/.axion/agent.sock`, 0600) with Touch ID signing approval.
//!
//! Implements `draft-miller-ssh-agent`:
//! - `SSH_AGENTC_REQUEST_IDENTITIES` (11) -> `SSH_AGENT_IDENTITIES_ANSWER` (12)
//! - `SSH_AGENTC_SIGN_REQUEST` (13)       -> `SSH_AGENT_SIGN_RESPONSE` (14)
//! - Peer UID verified via `getpeereid` + caller process identified via `LOCAL_PEERPID` / `proc_pidpath`
//! - Keys are parsed on-demand from the unlocked vault and zeroized immediately after signing
//! - Optional macOS Touch ID / Apple Watch confirmation via `~/.axion/bin/axion-touchid`
//! - Every signing attempt is logged into the HMAC-SHA256 tamper-evident audit chain

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axion_proto::{SshAgentIdentityWire, SshAgentInfo, SshAgentKeyInfo};
use axion_vault::{unix_ms, ItemPayload};
use base64::Engine;
use parking_lot::Mutex;
use signature::{SignatureEncoding, Signer};
use ssh_key::{HashAlg, PrivateKey};

use crate::ipc::verify_peer;
use crate::state::DaemonState;

pub(crate) const SSH_AGENT_FAILURE: u8 = 5;
pub(crate) const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub(crate) const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub(crate) const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub(crate) const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

const MAX_AGENT_MSG_BYTES: usize = 1024 * 1024;
const MAX_AGENT_CLIENTS: usize = 24;
const AGENT_IO_TIMEOUT: Duration = Duration::from_secs(60);

static AGENT_LISTENING: AtomicBool = AtomicBool::new(false);

pub fn agent_socket_path(home: &Path) -> PathBuf {
    home.join("agent.sock")
}

pub fn touchid_helper_path(home: &Path) -> PathBuf {
    home.join("bin/axion-touchid")
}

pub fn is_ssh_config_installed(home: &Path) -> bool {
    let Some(user_home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return false;
    };
    let cfg_path = user_home.join(".ssh/config");
    let Ok(text) = fs::read_to_string(&cfg_path) else {
        return false;
    };
    let sock = agent_socket_path(home);
    let sock_str = sock.display().to_string();
    text.contains("~/.axion/agent.sock") || text.contains(&sock_str)
}

/// Idempotently add an Axion `IdentityAgent` block to `~/.ssh/config` (mode 0600).
pub fn install_ssh_config(home: &Path) -> Result<String, String> {
    let user_home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME not set")?;
    let ssh_dir = user_home.join(".ssh");
    fs::create_dir_all(&ssh_dir).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700));
    let cfg_path = ssh_dir.join("config");
    let existing = fs::read_to_string(&cfg_path).unwrap_or_default();

    let sock = agent_socket_path(home);
    let sock_line = if sock == user_home.join(".axion/agent.sock") {
        "~/.axion/agent.sock".to_string()
    } else {
        sock.display().to_string()
    };

    if existing.contains(&sock_line) || existing.contains("~/.axion/agent.sock") {
        return Ok(cfg_path.display().to_string());
    }

    let block = format!(
        "# >>> Axion Built-in SSH Agent >>>\n\
         Host *\n\
         \tIdentityAgent {sock_line}\n\
         # <<< Axion Built-in SSH Agent <<<\n\n"
    );
    let updated = format!("{block}{existing}");
    crate::state::write_secret_atomic(&cfg_path, updated.as_bytes())?;
    Ok(cfg_path.display().to_string())
}

struct ParsedSshEntry {
    item_id: String,
    title: String,
    key_type: String,
    fingerprint: String,
    comment: String,
    pub_blob: Vec<u8>,
}

fn load_active_key_metadata(state: &DaemonState) -> Vec<ParsedSshEntry> {
    let Ok(entries) = state.probe_open(|vault| {
        let mut out = Vec::new();
        for item in vault.active_items() {
            let ItemPayload::SshKey(sk) = &item.payload else {
                continue;
            };
            if sk.private_key.trim().is_empty() {
                continue;
            }
            if let Some(pk) = parse_private_key(&sk.private_key, &sk.passphrase) {
                if let Ok(pub_blob) = pk.public_key().to_bytes() {
                    let fp = pk.public_key().fingerprint(HashAlg::Sha256).to_string();
                    let alg = pk.algorithm().to_string();
                    out.push(ParsedSshEntry {
                        item_id: item.id.clone(),
                        title: item.title.clone(),
                        key_type: alg,
                        fingerprint: fp,
                        comment: format!("axion:{}", item.title),
                        pub_blob,
                    });
                }
            }
        }
        out
    }) else {
        return Vec::new();
    };
    entries
}

fn parse_private_key(pem: &str, passphrase: &str) -> Option<PrivateKey> {
    let pk = PrivateKey::from_openssh(pem.trim()).ok()?;
    if pk.is_encrypted() {
        if passphrase.is_empty() {
            return None;
        }
        pk.decrypt(passphrase).ok()
    } else {
        Some(pk)
    }
}

pub fn status(state: &DaemonState) -> SshAgentInfo {
    let meta = state.meta.read().clone();
    let sock = agent_socket_path(&state.home);
    let helper = touchid_helper_path(&state.home);
    let keys: Vec<SshAgentKeyInfo> = if meta.ssh_agent_enabled {
        load_active_key_metadata(state)
            .into_iter()
            .map(|e| SshAgentKeyInfo {
                item_id: e.item_id,
                title: e.title,
                key_type: e.key_type,
                fingerprint: e.fingerprint,
                comment: e.comment,
            })
            .collect()
    } else {
        Vec::new()
    };

    SshAgentInfo {
        enabled: meta.ssh_agent_enabled,
        listening: AGENT_LISTENING.load(Ordering::Relaxed),
        socket_path: sock.display().to_string(),
        require_touchid: meta.ssh_agent_touchid,
        touchid_helper_ready: helper.is_file(),
        grace_seconds: meta.ssh_agent_grace_seconds,
        keys_loaded: keys.len(),
        keys,
        ssh_config_installed: is_ssh_config_installed(&state.home),
    }
}

struct AgentApprovalCache {
    /// fingerprint -> last approved unix_ms
    approved: Mutex<HashMap<String, u64>>,
}

impl AgentApprovalCache {
    fn new() -> Self {
        Self {
            approved: Mutex::new(HashMap::new()),
        }
    }

    fn is_within_grace(&self, fp: &str, grace_secs: u64) -> bool {
        if grace_secs == 0 {
            return false;
        }
        let now = unix_ms();
        let map = self.approved.lock();
        map.get(fp)
            .is_some_and(|&ts| now.saturating_sub(ts) < grace_secs * 1000)
    }

    fn record_approved(&self, fp: &str) {
        self.approved.lock().insert(fp.to_string(), unix_ms());
    }
}

pub fn spawn_ssh_agent(state: Arc<DaemonState>) {
    let sock_path = agent_socket_path(&state.home);
    let approvals = Arc::new(AgentApprovalCache::new());
    thread::spawn(move || {
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("axiond: ssh-agent bind {} failed: {e}", sock_path.display());
                return;
            }
        };
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        AGENT_LISTENING.store(true, Ordering::Relaxed);
        eprintln!("axiond: hardened SSH agent listening on {}", sock_path.display());

        let active = Arc::new(AtomicUsize::new(0));
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let Some(actor) = verify_peer(&stream) else {
                        state.record_audit("ssh_agent_rejected", "unknown", "peer UID mismatch");
                        continue;
                    };
                    if active.fetch_add(1, Ordering::AcqRel) >= MAX_AGENT_CLIENTS {
                        active.fetch_sub(1, Ordering::AcqRel);
                        continue;
                    }
                    let st = Arc::clone(&state);
                    let act = Arc::clone(&active);
                    let app = Arc::clone(&approvals);
                    thread::spawn(move || {
                        handle_agent_client(st, app, stream, actor);
                        act.fetch_sub(1, Ordering::AcqRel);
                    });
                }
                Err(e) => {
                    eprintln!("axiond: ssh-agent accept error: {e}");
                }
            }
        }
    });
}

fn handle_agent_client(
    state: Arc<DaemonState>,
    approvals: Arc<AgentApprovalCache>,
    mut stream: UnixStream,
    actor: String,
) {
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
            SSH_AGENTC_REQUEST_IDENTITIES => handle_list_identities(&state),
            SSH_AGENTC_SIGN_REQUEST => handle_sign_request(&state, &approvals, payload, &actor),
            _ => vec![SSH_AGENT_FAILURE],
        };

        if send_frame(&mut stream, &reply).is_err() {
            break;
        }
    }
}

pub(crate) fn send_frame(stream: &mut UnixStream, body: &[u8]) -> std::io::Result<()> {
    let len = (body.len() as u32).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(body)?;
    stream.flush()
}

/// Export active SSH public keys + comments for remote thin-client SSH Agent proxies.
pub fn list_identities_wire(state: &DaemonState) -> Vec<SshAgentIdentityWire> {
    if !state.meta.read().ssh_agent_enabled {
        return Vec::new();
    }
    load_active_key_metadata(state)
        .into_iter()
        .map(|k| SshAgentIdentityWire {
            pub_blob_b64: base64::engine::general_purpose::STANDARD.encode(&k.pub_blob),
            comment: k.comment,
        })
        .collect()
}

/// Sign an SSH challenge on behalf of an authenticated remote thin-client proxy.
/// Touch ID approval is enforced locally on the thin client before forwarding.
pub fn sign_remote_challenge(
    state: &DaemonState,
    key_blob: &[u8],
    data: &[u8],
    flags: u32,
    actor: &str,
) -> Result<Vec<u8>, String> {
    if !state.meta.read().ssh_agent_enabled {
        state.record_audit("ssh_sign_denied", actor, "SSH agent disabled");
        return Err("SSH agent disabled".into());
    }
    let Some((title, fp, pk)) = find_matching_key(state, key_blob) else {
        state.record_audit("ssh_sign_denied", actor, "key not found or vault locked");
        return Err("SSH key not found or vault locked".into());
    };
    match sign_with_key(&pk, data, flags) {
        Ok(sig_blob) => {
            state.record_audit(
                "ssh_sign_ok",
                actor,
                &format!("signed (remote) with '{title}' ({fp})"),
            );
            Ok(sig_blob)
        }
        Err(e) => {
            state.record_audit("ssh_sign_fail", actor, &format!("'{title}': {e}"));
            Err(e)
        }
    }
}

fn find_matching_key(state: &DaemonState, key_blob: &[u8]) -> Option<(String, String, PrivateKey)> {
    state
        .read_open(|vault| {
            for item in vault.active_items() {
                let ItemPayload::SshKey(sk) = &item.payload else {
                    continue;
                };
                if sk.private_key.trim().is_empty() {
                    continue;
                }
                if let Some(pk) = parse_private_key(&sk.private_key, &sk.passphrase) {
                    if let Ok(pub_blob) = pk.public_key().to_bytes() {
                        if pub_blob == key_blob {
                            let fp = pk.public_key().fingerprint(HashAlg::Sha256).to_string();
                            return Some((item.title.clone(), fp, pk));
                        }
                    }
                }
            }
            None
        })
        .ok()
        .flatten()
}

fn handle_list_identities(state: &DaemonState) -> Vec<u8> {
    if !state.meta.read().ssh_agent_enabled {
        return empty_identities_reply();
    }
    let keys = load_active_key_metadata(state);
    let mut out = Vec::with_capacity(64 + keys.len() * 128);
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for k in keys {
        write_ssh_string(&mut out, &k.pub_blob);
        write_ssh_string(&mut out, k.comment.as_bytes());
    }
    out
}

fn empty_identities_reply() -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

fn handle_sign_request(
    state: &DaemonState,
    approvals: &AgentApprovalCache,
    mut payload: &[u8],
    actor: &str,
) -> Vec<u8> {
    let meta = state.meta.read().clone();
    if !meta.ssh_agent_enabled {
        state.record_audit("ssh_sign_denied", actor, "SSH agent disabled");
        return vec![SSH_AGENT_FAILURE];
    }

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

    // Locate matching private key in unlocked vault.
    let Some((title, fp, pk)) = find_matching_key(state, key_blob) else {
        state.record_audit("ssh_sign_denied", actor, "key not found or vault locked");
        return vec![SSH_AGENT_FAILURE];
    };

    // Touch ID / Apple Watch confirmation gate.
    if meta.ssh_agent_touchid && !approvals.is_within_grace(&fp, meta.ssh_agent_grace_seconds) {
        let reason = format!("Allow {actor} to sign SSH request with \"{title}\" ({fp})");
        if !request_touchid_approval(&state.home, &reason) {
            state.record_audit(
                "ssh_sign_denied",
                actor,
                &format!("Touch ID denied for '{title}' ({fp})"),
            );
            return vec![SSH_AGENT_FAILURE];
        }
        approvals.record_approved(&fp);
    }

    match sign_with_key(&pk, data, flags) {
        Ok(sig_blob) => {
            state.record_audit(
                "ssh_sign_ok",
                actor,
                &format!("signed with '{title}' ({fp})"),
            );
            let mut out = Vec::with_capacity(5 + sig_blob.len());
            out.push(SSH_AGENT_SIGN_RESPONSE);
            write_ssh_string(&mut out, &sig_blob);
            out
        }
        Err(e) => {
            state.record_audit("ssh_sign_fail", actor, &format!("'{title}': {e}"));
            vec![SSH_AGENT_FAILURE]
        }
    }
}

pub(crate) fn request_touchid_approval(home: &Path, reason: &str) -> bool {
    let helper = touchid_helper_path(home);
    if !helper.is_file() {
        eprintln!("axiond: Touch ID helper missing at {}", helper.display());
        return false;
    }
    match Command::new(&helper).args(["--reason", reason]).status() {
        Ok(st) => st.success(),
        Err(e) => {
            eprintln!("axiond: failed to launch axion-touchid: {e}");
            false
        }
    }
}

fn sign_with_key(pk: &PrivateKey, data: &[u8], flags: u32) -> Result<Vec<u8>, String> {
    use ssh_key::private::{EcdsaKeypair, KeypairData};
    let mut sig_blob = Vec::new();
    match pk.key_data() {
        KeypairData::Ed25519(kp) => {
            let signing = ed25519_dalek::SigningKey::from_bytes(&kp.private.to_bytes());
            let sig = signing.sign(data);
            write_ssh_string(&mut sig_blob, b"ssh-ed25519");
            write_ssh_string(&mut sig_blob, &sig.to_bytes());
            Ok(sig_blob)
        }
        KeypairData::Rsa(kp) => {
            let rsa_priv = rsa::RsaPrivateKey::try_from(kp).map_err(|e| format!("rsa key: {e}"))?;
            if (flags & SSH_AGENT_RSA_SHA2_512) != 0 {
                let sk = rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rsa_priv);
                let sig = sk.sign(data);
                write_ssh_string(&mut sig_blob, b"rsa-sha2-512");
                write_ssh_string(&mut sig_blob, &sig.to_bytes());
            } else if (flags & SSH_AGENT_RSA_SHA2_256) != 0 {
                let sk = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_priv);
                let sig = sk.sign(data);
                write_ssh_string(&mut sig_blob, b"rsa-sha2-256");
                write_ssh_string(&mut sig_blob, &sig.to_bytes());
            } else {
                let sk = rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(rsa_priv);
                let sig = sk.sign(data);
                write_ssh_string(&mut sig_blob, b"ssh-rsa");
                write_ssh_string(&mut sig_blob, &sig.to_bytes());
            }
            Ok(sig_blob)
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => {
            let sk = p256::ecdsa::SigningKey::from_slice(private.as_slice())
                .map_err(|e| format!("p256 key: {e}"))?;
            let sig: p256::ecdsa::Signature = sk.sign(data);
            let (r, s) = sig.split_bytes();
            let mut inner = Vec::new();
            write_ssh_mpint(&mut inner, r.as_slice());
            write_ssh_mpint(&mut inner, s.as_slice());
            write_ssh_string(&mut sig_blob, b"ecdsa-sha2-nistp256");
            write_ssh_string(&mut sig_blob, &inner);
            Ok(sig_blob)
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) => {
            let sk = p384::ecdsa::SigningKey::from_slice(private.as_slice())
                .map_err(|e| format!("p384 key: {e}"))?;
            let sig: p384::ecdsa::Signature = sk.sign(data);
            let (r, s) = sig.split_bytes();
            let mut inner = Vec::new();
            write_ssh_mpint(&mut inner, r.as_slice());
            write_ssh_mpint(&mut inner, s.as_slice());
            write_ssh_string(&mut sig_blob, b"ecdsa-sha2-nistp384");
            write_ssh_string(&mut sig_blob, &inner);
            Ok(sig_blob)
        }
        _ => Err("unsupported SSH key algorithm".into()),
    }
}

pub(crate) fn write_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn write_ssh_mpint(buf: &mut Vec<u8>, raw: &[u8]) {
    let trimmed = raw
        .iter()
        .position(|&b| b != 0)
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        buf.extend_from_slice(&0u32.to_be_bytes());
    } else if (trimmed[0] & 0x80) != 0 {
        buf.extend_from_slice(&((trimmed.len() + 1) as u32).to_be_bytes());
        buf.push(0x00);
        buf.extend_from_slice(trimmed);
    } else {
        write_ssh_string(buf, trimmed);
    }
}

pub(crate) fn read_ssh_string<'a>(slice: &mut &'a [u8]) -> Option<&'a [u8]> {
    if slice.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    if slice.len() < 4 + len {
        return None;
    }
    let out = &slice[4..4 + len];
    *slice = &slice[4 + len..];
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{Algorithm, LineEnding};

    #[test]
    fn ed25519_sign_and_wire_verify() {
        let mut rng = ssh_key::rand_core::OsRng;
        let pk = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let pem = pk.to_openssh(LineEnding::LF).unwrap();
        let parsed = parse_private_key(&pem, "").unwrap();
        let msg = b"axion-ssh-agent-challenge";
        let sig_blob = sign_with_key(&parsed, msg, 0).unwrap();

        let mut cursor = sig_blob.as_slice();
        let alg = read_ssh_string(&mut cursor).unwrap();
        let raw_sig = read_ssh_string(&mut cursor).unwrap();
        assert_eq!(alg, b"ssh-ed25519");
        assert_eq!(raw_sig.len(), 64);

        // Verify signature against public key using ed25519-dalek.
        let ssh_key::public::KeyData::Ed25519(ed_pub) = parsed.public_key().key_data() else {
            panic!("expected ed25519");
        };
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&ed_pub.0).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(raw_sig).unwrap();
        use signature::Verifier;
        vk.verify(msg, &sig).unwrap();
    }
}
