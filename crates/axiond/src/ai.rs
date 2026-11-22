//! Zero-secret local AI Assistant & MCP-style Capability Engine for Axion.
//!
//! Architecture & security invariants:
//! - Connects ONLY to Tailscale CGNAT (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) or loopback
//!   Ollama endpoints (default: `http://100.109.107.16:11434` on Amaterasu RTX 4090).
//! - Enforces a strict Zero-Secret Redaction Boundary: raw passwords, TOTP seeds,
//!   card numbers/CVVs/PINs, SSH private keys/passphrases, API secrets, recovery seeds,
//!   bank account numbers, ID document numbers, Secure Note bodies, concealed fields, and
//!   attachment binaries NEVER leave `axiond` toward the LLM.
//! - Exposes typed **Resources** (`axion://...`), **Tools** (read-only + human-approved
//!   mutation proposals), and **Prompt Playbooks**.
//! - Vault mutations are NEVER executed autonomously: tools emit ephemeral `PendingAction`
//!   proposals (10-min TTL, cleared on lock) that require explicit user approval. Upon
//!   approval of `propose_rotate_password`, the new password is generated locally in RAM via
//!   CSPRNG and written straight to `AXIONDB2`, never entering the model's context.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use axion_proto::{
    AiActionOutcome, AiBoundaryPolicy, AiCapabilityCatalog, AiChatMessage, AiChatResponse,
    AiPromptArg, AiPromptDescriptor, AiProposedAction, AiResourceContent, AiResourceDescriptor,
    AiStatusInfo, AiToolDescriptor, AiToolTraceEntry,
};
use axion_vault::generator::{generate_passphrase, generate_password, score_password, PassphraseOptions, PasswordOptions};
use axion_vault::{encode_hex, host_of, random_bytes, unix_ms, ItemKind, ItemPayload, Vault, VaultItem};
use sha2::{Digest, Sha256};

use crate::flux_bridge;
use crate::peer;
use crate::ssh_agent;
use crate::state::DaemonState;

const MAX_TOOL_ROUNDS: u32 = 6;
const ACTION_TTL_MS: u64 = 10 * 60 * 1000;
const MAX_AI_RESP_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_PORT: u16 = 11434;

#[derive(Clone, Debug)]
pub enum PendingOp {
    UpdateTags {
        item_id: String,
        add_tags: Vec<String>,
        remove_tags: Vec<String>,
    },
    UpdateMetadata {
        item_id: String,
        title: Option<String>,
        urls: Option<Vec<String>>,
        favorite: Option<bool>,
        pinned: Option<bool>,
    },
    RotatePassword {
        item_id: String,
        length: usize,
        symbols: bool,
    },
    TrashItem {
        item_id: String,
    },
}

#[derive(Clone, Debug)]
pub struct PendingAction {
    pub wire: AiProposedAction,
    pub expires_ms: u64,
    pub op: PendingOp,
}

pub fn boundary_policy(state: &DaemonState) -> AiBoundaryPolicy {
    let meta = state.meta.read();
    AiBoundaryPolicy {
        secrets_redacted: true,
        tailscale_only: true,
        mutations_require_approval: true,
        include_notes: meta.ai_include_notes,
        max_tool_rounds: MAX_TOOL_ROUNDS,
    }
}

// ─── Endpoint Validation & Tailscale HTTP/1.1 Client ─────────────────────────

/// Parse and strictly validate an HTTP endpoint so only Tailscale CGNAT or loopback
/// addresses are permitted. Never resolves or connects to public IPs.
pub fn validate_ai_endpoint(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| "AI endpoint must use http:// over Tailscale WireGuard".to_string())?;
    let host_port = rest.split('/').next().unwrap_or("").trim();
    if host_port.is_empty() {
        return Err("AI endpoint host is empty".into());
    }

    let (host, port) = split_host_port(host_port)?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if !peer::is_allowed_peer_ip(ip) {
            return Err(format!(
                "Refusing non-Tailscale AI endpoint IP {ip} (Tailscale 100.64.0.0/10 or loopback only)"
            ));
        }
        return Ok(format!("http://{host}:{port}"));
    }

    let lookup = format!("{host}:{port}");
    let addrs: Vec<_> = lookup
        .to_socket_addrs()
        .map_err(|e| format!("Resolve AI host {lookup}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No IP addresses resolved for AI host {lookup}"));
    }
    for addr in &addrs {
        if !peer::is_allowed_peer_ip(addr.ip()) {
            return Err(format!(
                "Refusing non-Tailscale resolved AI IP {} for {host}",
                addr.ip()
            ));
        }
    }
    Ok(format!("http://{host}:{port}"))
}

fn split_host_port(host_port: &str) -> Result<(String, u16), String> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return Err("Invalid IPv6 host syntax".into());
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "Invalid port".to_string())?
        } else if after.is_empty() {
            DEFAULT_PORT
        } else {
            return Err("Invalid host/port suffix".into());
        };
        return Ok((format!("[{inner}]"), port));
    }
    match host_port.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => {
            let port = p.parse::<u16>().map_err(|_| format!("Invalid port '{p}'"))?;
            Ok((h.to_string(), port))
        }
        _ => Ok((host_port.to_string(), DEFAULT_PORT)),
    }
}

fn ollama_request(
    state: Option<&DaemonState>,
    endpoint: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    actor: &str,
) -> Result<(u16, Vec<u8>), String> {
    let normalized = match validate_ai_endpoint(endpoint) {
        Ok(u) => u,
        Err(e) => {
            if let Some(st) = state {
                st.record_audit("ai_blocked_endpoint", actor, &e);
            }
            return Err(e);
        }
    };
    let host_port = normalized.strip_prefix("http://").unwrap_or(&normalized);
    let addrs: Vec<_> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("Resolve {host_port}: {e}"))?
        .collect();
    let target = addrs
        .into_iter()
        .find(|a| peer::is_allowed_peer_ip(a.ip()))
        .ok_or_else(|| format!("No Tailscale-allowed address for {host_port}"))?;

    let mut stream =
        TcpStream::connect_timeout(&target, Duration::from_secs(4)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let payload = body.unwrap_or(&[]);
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if !payload.is_empty() || method == "POST" {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    if !payload.is_empty() {
        stream.write_all(payload).map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;

    read_http_response(stream)
}

fn read_http_response<R: Read>(stream: R) -> Result<(u16, Vec<u8>), String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .map_err(|e| format!("Read HTTP status: {e}"))?
        == 0
    {
        return Err("Empty HTTP response from Ollama server".into());
    }
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("Malformed HTTP status line: {}", status_line.trim()))?;

    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("Read HTTP header: {e}"))?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > 64 * 1024 {
            return Err("HTTP response headers exceed 64 KiB".into());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_len = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let mut raw_body = Vec::new();
    let mut limited = reader.take((MAX_AI_RESP_BYTES + 4096) as u64);
    limited
        .read_to_end(&mut raw_body)
        .map_err(|e| format!("Read HTTP body: {e}"))?;
    if raw_body.len() > MAX_AI_RESP_BYTES {
        return Err("Ollama response exceeds 4 MiB cap".into());
    }

    if chunked {
        let decoded = decode_chunked_body(&raw_body)?;
        Ok((code, decoded))
    } else if let Some(len) = content_len {
        let keep = len.min(raw_body.len());
        raw_body.truncate(keep);
        Ok((code, raw_body))
    } else {
        Ok((code, raw_body))
    }
}

pub(crate) fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| pos + p)
            .ok_or_else(|| "Malformed chunked header (missing CRLF)".to_string())?;
        let size_line = std::str::from_utf8(&raw[pos..line_end])
            .map_err(|_| "Non-UTF8 chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| format!("Invalid chunk size '{size_line}'"))?;
        pos = line_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if pos + chunk_len > raw.len() {
            return Err("Truncated HTTP chunk".into());
        }
        if out.len() + chunk_len > MAX_AI_RESP_BYTES {
            return Err("Chunked response exceeds 4 MiB cap".into());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

// ─── Status & Configuration RPCs ─────────────────────────────────────────────

pub fn status(state: &DaemonState, actor: &str) -> AiStatusInfo {
    let meta = state.meta.read().clone();
    let catalog = capabilities(state);
    let boundary = boundary_policy(state);

    if !meta.ai_enabled {
        return AiStatusInfo {
            enabled: false,
            endpoint: meta.ai_endpoint,
            default_model: meta.ai_model,
            online: false,
            latency_ms: None,
            available_models: Vec::new(),
            error: Some("AI assistant is disabled in settings".into()),
            boundary,
            think_enabled: meta.ai_think_enabled,
            tool_count: catalog.tools.len(),
            resource_count: catalog.resources.len(),
            prompt_count: catalog.prompts.len(),
        };
    }

    let t0 = Instant::now();
    match ollama_request(
        Some(state),
        &meta.ai_endpoint,
        "GET",
        "/api/tags",
        None,
        Duration::from_secs(5),
        actor,
    ) {
        Ok((200, body)) => {
            let latency_ms = Some(t0.elapsed().as_millis() as u64);
            let mut models = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("models").and_then(|m| m.as_array()).cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(String::from))
                .filter(|n| !n.ends_with(":cloud") && !n.to_ascii_lowercase().contains("embed"))
                .collect::<Vec<_>>();
            models.sort();
            AiStatusInfo {
                enabled: true,
                endpoint: meta.ai_endpoint,
                default_model: meta.ai_model,
                online: true,
                latency_ms,
                available_models: models,
                error: None,
                boundary,
                think_enabled: meta.ai_think_enabled,
                tool_count: catalog.tools.len(),
                resource_count: catalog.resources.len(),
                prompt_count: catalog.prompts.len(),
            }
        }
        Ok((code, body)) => AiStatusInfo {
            enabled: true,
            endpoint: meta.ai_endpoint,
            default_model: meta.ai_model,
            online: false,
            latency_ms: None,
            available_models: Vec::new(),
            error: Some(format!(
                "HTTP {code}: {}",
                String::from_utf8_lossy(&body).trim()
            )),
            boundary,
            think_enabled: meta.ai_think_enabled,
            tool_count: catalog.tools.len(),
            resource_count: catalog.resources.len(),
            prompt_count: catalog.prompts.len(),
        },
        Err(e) => AiStatusInfo {
            enabled: true,
            endpoint: meta.ai_endpoint,
            default_model: meta.ai_model,
            online: false,
            latency_ms: None,
            available_models: Vec::new(),
            error: Some(e),
            boundary,
            think_enabled: meta.ai_think_enabled,
            tool_count: catalog.tools.len(),
            resource_count: catalog.resources.len(),
            prompt_count: catalog.prompts.len(),
        },
    }
}

pub fn configure(
    state: &DaemonState,
    endpoint: Option<String>,
    model: Option<String>,
    enabled: Option<bool>,
    include_notes: Option<bool>,
    think_enabled: Option<bool>,
    actor: &str,
) -> Result<AiStatusInfo, String> {
    let validated_ep = match endpoint {
        Some(ref ep) => match validate_ai_endpoint(ep) {
            Ok(norm) => Some(norm),
            Err(e) => {
                state.record_audit("ai_blocked_endpoint", actor, &e);
                return Err(e);
            }
        },
        None => None,
    };

    {
        let mut m = state.meta.write();
        if let Some(ep) = validated_ep {
            m.ai_endpoint = ep;
        }
        if let Some(mod_name) = model {
            let trimmed = mod_name.trim();
            if trimmed.is_empty() {
                return Err("AI model name cannot be empty".into());
            }
            m.ai_model = trimmed.to_string();
        }
        if let Some(en) = enabled {
            m.ai_enabled = en;
        }
        if let Some(inc) = include_notes {
            m.ai_include_notes = inc;
        }
        if let Some(tk) = think_enabled {
            m.ai_think_enabled = tk;
        }
    }
    state.save_meta()?;
    state.record_audit("ai_configured", actor, "AI endpoint/policy updated");
    Ok(status(state, actor))
}

// ─── Zero-Secret Vault Redaction ─────────────────────────────────────────────

pub(crate) fn build_pw_reuse_map(vault: &Vault) -> HashMap<[u8; 32], usize> {
    let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
    for item in vault.active_items() {
        if let ItemPayload::Login(l) = &item.payload {
            if !l.password.is_empty() {
                let d: [u8; 32] = Sha256::digest(l.password.as_bytes()).into();
                *counts.entry(d).or_insert(0) += 1;
            }
        }
    }
    counts
}

pub(crate) fn redact_item_meta(
    item: &VaultItem,
    pw_reuse_map: &HashMap<[u8; 32], usize>,
    include_notes: bool,
) -> serde_json::Value {
    let mut urls: Vec<String> = Vec::new();
    let mut username = String::new();
    let mut provider = String::new();
    let mut environment = String::new();
    let mut host_alias = String::new();
    let mut key_type = String::new();
    let mut fingerprint = String::new();
    let mut card_brand = String::new();
    let mut exp_month = String::new();
    let mut exp_year = String::new();
    let mut has_password = false;
    let mut pw_tier: Option<String> = None;
    let mut pw_entropy: Option<f64> = None;
    let mut pw_reuse_count: Option<usize> = None;

    match &item.payload {
        ItemPayload::Login(l) => {
            urls = l.urls.clone();
            username = l.username.clone();
            has_password = !l.password.is_empty();
            if has_password {
                let s = score_password(&l.password);
                pw_tier = serde_json::to_value(s.tier)
                    .ok()
                    .and_then(|v| v.as_str().map(String::from));
                pw_entropy = Some((s.entropy_bits * 10.0).round() / 10.0);
                let d: [u8; 32] = Sha256::digest(l.password.as_bytes()).into();
                pw_reuse_count = pw_reuse_map.get(&d).copied();
            }
        }
        ItemPayload::Card(c) => {
            card_brand = c.brand.clone();
            exp_month = c.exp_month.clone();
            exp_year = c.exp_year.clone();
        }
        ItemPayload::Identity(_) => {}
        ItemPayload::ApiKey(a) => {
            provider = a.provider.clone();
            environment = a.environment.clone();
            if !a.endpoint.trim().is_empty() {
                urls.push(a.endpoint.clone());
            }
        }
        ItemPayload::SshKey(s) => {
            key_type = s.key_type.clone();
            fingerprint = s.fingerprint.clone();
            host_alias = s.host_alias.clone();
        }
        ItemPayload::CryptoRecovery(c) => {
            provider = c.network.clone();
        }
        ItemPayload::BankAccount(b) => {
            provider = b.bank_name.clone();
            environment = b.account_type.clone();
        }
        ItemPayload::SecureNote(n) => {
            provider = n.subtitle.clone();
        }
    }

    let attachment_names: Vec<String> = item
        .attachments
        .iter()
        .map(|a| a.filename.clone())
        .collect();

    let notes_view = if item.notes.is_empty() {
        String::new()
    } else if include_notes {
        item.notes.clone()
    } else {
        format!("[redacted: {} chars]", item.notes.chars().count())
    };

    serde_json::json!({
        "id": item.id,
        "kind": item.kind(),
        "title": item.title,
        "urls": urls,
        "username": username,
        "provider": provider,
        "environment": environment,
        "host_alias": host_alias,
        "key_type": key_type,
        "fingerprint": fingerprint,
        "card_brand": card_brand,
        "exp_month": exp_month,
        "exp_year": exp_year,
        "tags": item.tags,
        "favorite": item.favorite,
        "pinned": item.pinned,
        "has_totp": item.has_totp(),
        "has_password": has_password,
        "password_strength_tier": pw_tier,
        "password_entropy_bits": pw_entropy,
        "password_reuse_count": pw_reuse_count,
        "attachment_names": attachment_names,
        "notes": notes_view,
        "created_ms": item.created_ms,
        "updated_ms": item.updated_ms,
        "last_used_ms": item.last_used_ms,
        "trashed": item.is_trashed(),
    })
}

// ─── Capabilities Catalog (Tools, Resources, Prompt Playbooks) ───────────────

pub fn capabilities(state: &DaemonState) -> AiCapabilityCatalog {
    AiCapabilityCatalog {
        tools: catalog_tools(),
        resources: catalog_resources(),
        prompts: catalog_prompts(),
        boundary: boundary_policy(state),
    }
}

fn catalog_resources() -> Vec<AiResourceDescriptor> {
    vec![
        AiResourceDescriptor {
            uri: "axion://vault/overview".into(),
            name: "Vault Overview".into(),
            description: "Category counts, trashed/pinned counts, TOTP coverage, and top tags (no secrets).".into(),
            mime_type: "application/json".into(),
        },
        AiResourceDescriptor {
            uri: "axion://health/report".into(),
            name: "Health Audit Report".into(),
            description: "Security score and findings for weak/reused/old passwords, missing 2FA, and expiring items.".into(),
            mime_type: "application/json".into(),
        },
        AiResourceDescriptor {
            uri: "axion://security/posture".into(),
            name: "Security Posture".into(),
            description: "Encryption format, mlock status, Argon2id wrap state, Tailscale binding, and AI privacy boundary.".into(),
            mime_type: "application/json".into(),
        },
        AiResourceDescriptor {
            uri: "axion://audit/recent".into(),
            name: "Recent Audit Chain".into(),
            description: "Latest 40 entries from the HMAC-SHA256 hash-chained security audit log.".into(),
            mime_type: "application/json".into(),
        },
        AiResourceDescriptor {
            uri: "axion://ssh/inventory".into(),
            name: "SSH Key & Agent Inventory".into(),
            description: "SSH agent configuration and public SSH key fingerprints/aliases (no private keys).".into(),
            mime_type: "application/json".into(),
        },
        AiResourceDescriptor {
            uri: "axion://tags/taxonomy".into(),
            name: "Tag Taxonomy".into(),
            description: "Tag frequencies, untagged item counts, and Flux-synced login count.".into(),
            mime_type: "application/json".into(),
        },
        AiResourceDescriptor {
            uri: "axion://flux/bridge".into(),
            name: "Flux Browser Bridge".into(),
            description: "Flux socket/vault bridge status and login synchronization counts.".into(),
            mime_type: "application/json".into(),
        },
    ]
}

fn catalog_tools() -> Vec<AiToolDescriptor> {
    vec![
        AiToolDescriptor {
            name: "read_resource".into(),
            title: "Read Axion Resource".into(),
            description: "Read a structured axion:// resource URI (vault/overview, health/report, security/posture, audit/recent, ssh/inventory, tags/taxonomy, flux/bridge).".into(),
            category: "Resources".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "uri": { "type": "string", "description": "Resource URI starting with axion://" }
                },
                "required": ["uri"]
            }),
        },
        AiToolDescriptor {
            name: "search_vault".into(),
            title: "Search Vault Metadata".into(),
            description: "Search active vault items by title, username, host, URL, provider, or tag. Returns redacted metadata only.".into(),
            category: "Vault Read".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Case-insensitive substring query" },
                    "kind": { "type": "string", "description": "Optional ItemKind filter (login, card, identity, api_key, ssh_key, crypto_recovery, bank_account, secure_note)" },
                    "tag": { "type": "string", "description": "Optional tag filter" },
                    "limit": { "type": "integer", "description": "Max items to return (1..50, default 20)" }
                },
                "required": ["query"]
            }),
        },
        AiToolDescriptor {
            name: "get_item_metadata".into(),
            title: "Get Item Metadata".into(),
            description: "Inspect full redacted metadata for a specific vault item ID (never exposes secrets).".into(),
            category: "Vault Read".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "item_id": { "type": "string" }
                },
                "required": ["item_id"]
            }),
        },
        AiToolDescriptor {
            name: "list_health_findings".into(),
            title: "List Health Audit Findings".into(),
            description: "Filter vault health findings by severity (critical, warning, info) and/or finding kind (weak_password, reused_password, missing_two_factor, expiring_soon, expired, old_password).".into(),
            category: "Security Audit".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "severity": { "type": "string" },
                    "kind": { "type": "string" },
                    "limit": { "type": "integer", "description": "Max findings (1..100, default 30)" }
                },
                "required": []
            }),
        },
        AiToolDescriptor {
            name: "find_duplicate_accounts".into(),
            title: "Find Duplicate Accounts".into(),
            description: "Detect multiple login items sharing the same domain+username or multiple items for the same domain.".into(),
            category: "Hygiene".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Optional host/domain substring filter" }
                },
                "required": []
            }),
        },
        AiToolDescriptor {
            name: "find_stale_or_untagged".into(),
            title: "Find Stale or Untagged Items".into(),
            description: "Locate items missing tags or not updated/used within stale_days (default 180).".into(),
            category: "Hygiene".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "stale_days": { "type": "integer", "description": "Age threshold in days (default 180)" },
                    "untagged_only": { "type": "boolean", "description": "If true, return only items with empty tags" },
                    "kind": { "type": "string" },
                    "limit": { "type": "integer", "description": "Max items (default 25)" }
                },
                "required": []
            }),
        },
        AiToolDescriptor {
            name: "analyze_audit_log".into(),
            title: "Analyze Audit Chain".into(),
            description: "Inspect recent tamper-evident HMAC audit events with optional event filter (unlock_fail, peer_sync_rejected, ssh_sign_denied, etc.).".into(),
            category: "Security Audit".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "Recent entries to inspect (default 40)" },
                    "event_filter": { "type": "string", "description": "Optional substring filter on event name" }
                },
                "required": []
            }),
        },
        AiToolDescriptor {
            name: "preview_password_policy".into(),
            title: "Evaluate Password Policy".into(),
            description: "Compute entropy bits, score (0-100), and tier for a candidate password or passphrase policy without exposing raw secrets.".into(),
            category: "Crypto Utility".into(),
            read_only: true,
            requires_approval: false,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "length": { "type": "integer", "description": "Password length (8..64, default 22) or word count if mode='passphrase' (3..10)" },
                    "symbols": { "type": "boolean", "description": "Include symbols (default true)" },
                    "digits": { "type": "boolean", "description": "Include digits/number (default true)" },
                    "mode": { "type": "string", "description": "'password' (default) or 'passphrase'" }
                },
                "required": []
            }),
        },
        AiToolDescriptor {
            name: "propose_update_tags".into(),
            title: "Propose Tag Update".into(),
            description: "Propose adding or removing tags on a vault item. Creates a pending approval card for the user.".into(),
            category: "Approval Action".into(),
            read_only: false,
            requires_approval: true,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "item_id": { "type": "string" },
                    "add_tags": { "type": "array", "items": { "type": "string" } },
                    "remove_tags": { "type": "array", "items": { "type": "string" } },
                    "reason": { "type": "string" }
                },
                "required": ["item_id", "reason"]
            }),
        },
        AiToolDescriptor {
            name: "propose_update_metadata".into(),
            title: "Propose Metadata Update".into(),
            description: "Propose updating non-secret metadata (title, URLs for logins/API keys, favorite, pinned) pending user approval.".into(),
            category: "Approval Action".into(),
            read_only: false,
            requires_approval: true,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "item_id": { "type": "string" },
                    "title": { "type": "string" },
                    "urls": { "type": "array", "items": { "type": "string" } },
                    "favorite": { "type": "boolean" },
                    "pinned": { "type": "boolean" },
                    "reason": { "type": "string" }
                },
                "required": ["item_id", "reason"]
            }),
        },
        AiToolDescriptor {
            name: "propose_rotate_password".into(),
            title: "Propose Password Rotation".into(),
            description: "Propose generating a fresh CSPRNG vault-grade password locally on approval (generated secret stays inside AXIONDB2).".into(),
            category: "Approval Action".into(),
            read_only: false,
            requires_approval: true,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "item_id": { "type": "string" },
                    "length": { "type": "integer", "description": "12..64 (default 24)" },
                    "symbols": { "type": "boolean", "description": "Include symbols (default true)" },
                    "reason": { "type": "string" }
                },
                "required": ["item_id", "reason"]
            }),
        },
        AiToolDescriptor {
            name: "propose_trash_item".into(),
            title: "Propose Move to Trash".into(),
            description: "Propose moving a duplicate or obsolete item to Trash (reversible). Never permanently purges.".into(),
            category: "Approval Action".into(),
            read_only: false,
            requires_approval: true,
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "item_id": { "type": "string" },
                    "reason": { "type": "string" }
                },
                "required": ["item_id", "reason"]
            }),
        },
    ]
}

fn catalog_prompts() -> Vec<AiPromptDescriptor> {
    vec![
        AiPromptDescriptor {
            id: "security-triage".into(),
            title: "Security Posture & Remediation Plan".into(),
            description: "Audit weak/reused passwords, missing 2FA, and system hardening; prioritize fixes and propose rotations where warranted.".into(),
            icon: "checkmark.shield.fill".into(),
            suggested_resources: vec!["axion://health/report".into(), "axion://security/posture".into()],
            arguments: vec![],
        },
        AiPromptDescriptor {
            id: "duplicate-cleanup".into(),
            title: "Find & Clean Duplicate Logins".into(),
            description: "Scan for duplicate domain/username logins, compare recency & metadata, and propose safe Trash cleanup.".into(),
            icon: "square.on.square".into(),
            suggested_resources: vec!["axion://vault/overview".into()],
            arguments: vec![],
        },
        AiPromptDescriptor {
            id: "auto-organize".into(),
            title: "Tag & Taxonomy Organizer".into(),
            description: "Inspect untagged items and current tag conventions, then propose clean consistent tags for approval.".into(),
            icon: "tag.fill".into(),
            suggested_resources: vec!["axion://tags/taxonomy".into()],
            arguments: vec![AiPromptArg {
                name: "scope".into(),
                description: "Optional category or domain focus (e.g., finance, dev, work)".into(),
                required: false,
                default_value: Some("all".into()),
            }],
        },
        AiPromptDescriptor {
            id: "ssh-audit".into(),
            title: "SSH Key & Agent Security Review".into(),
            description: "Review Ed25519/RSA SSH keys, Touch ID policy, host aliases, and recent SSH signing audit events.".into(),
            icon: "terminal.fill".into(),
            suggested_resources: vec!["axion://ssh/inventory".into(), "axion://audit/recent".into()],
            arguments: vec![],
        },
        AiPromptDescriptor {
            id: "audit-anomaly-scan".into(),
            title: "Tamper-Evident Audit Log Check".into(),
            description: "Verify audit chain integrity and inspect failed unlocks, rejected peer syncs, or suspicious activity.".into(),
            icon: "waveform.path.ecg".into(),
            suggested_resources: vec!["axion://audit/recent".into(), "axion://security/posture".into()],
            arguments: vec![],
        },
        AiPromptDescriptor {
            id: "expiring-check".into(),
            title: "Expiring Cards, IDs & Stale Credentials".into(),
            description: "Surface cards/IDs nearing expiry and logins untouched for >180 days with missing 2FA.".into(),
            icon: "calendar.badge.exclamationmark".into(),
            suggested_resources: vec!["axion://health/report".into()],
            arguments: vec![],
        },
        AiPromptDescriptor {
            id: "autofill-fixer".into(),
            title: "Fix Missing URLs for Flux & iOS AutoFill".into(),
            description: "Identify logins lacking URLs or using inconsistent domains and propose URL updates for seamless AutoFill.".into(),
            icon: "bolt.shield.fill".into(),
            suggested_resources: vec!["axion://flux/bridge".into(), "axion://vault/overview".into()],
            arguments: vec![],
        },
    ]
}

fn render_prompt_playbook(id: &str, args: Option<&HashMap<String, String>>) -> Result<String, String> {
    let scope = args
        .and_then(|m| m.get("scope"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("all");
    let text = match id {
        "security-triage" => {
            "Run a comprehensive vault security triage using `axion://health/report`, `axion://security/posture`, and `list_health_findings`. Group findings by severity, highlight top weak/reused password risks and high-value accounts missing TOTP, and propose up to 3 high-impact `propose_rotate_password` actions if appropriate.".to_string()
        }
        "duplicate-cleanup" => {
            "Use `find_duplicate_accounts` and `get_item_metadata` to identify duplicate login entries sharing domains and usernames. Recommend which record to keep (based on updated_ms, last_used_ms, TOTP, and URLs) and propose `propose_trash_item` only when a clear obsolete duplicate is confirmed.".to_string()
        }
        "auto-organize" => format!(
            "Inspect `axion://tags/taxonomy` and call `find_stale_or_untagged` (untagged_only=true, scope='{scope}'). Suggest a concise tag taxonomy aligned with existing tags and create up to 5 `propose_update_tags` proposals for the clearest items."
        ),
        "ssh-audit" => {
            "Inspect `axion://ssh/inventory` and `analyze_audit_log` for `ssh_`. Summarize loaded SSH keys, key types/fingerprints, Touch ID enforcement, and whether any keys lack host_alias metadata or tags.".to_string()
        }
        "audit-anomaly-scan" => {
            "Inspect `axion://audit/recent` and `axion://security/posture`. Confirm HMAC audit chain validity, count key security events, and flag any `unlock_fail`, `peer_sync_rejected`, `ssh_sign_denied`, or `ai_blocked_endpoint` entries.".to_string()
        }
        "expiring-check" => {
            "Check `list_health_findings` for `expiring_soon`, `expired`, and `old_password`, plus `find_stale_or_untagged`. List payment cards/identities/API keys needing renewal and old high-priority logins.".to_string()
        }
        "autofill-fixer" => {
            "Check `axion://flux/bridge` and `search_vault` / `find_stale_or_untagged` to find login items missing clean `https://` URLs needed by Flux and iOS AutoFill. Propose `propose_update_metadata` fixes where the intended domain is obvious from the title or username.".to_string()
        }
        other => return Err(format!("Unknown prompt playbook '{other}'")),
    };
    Ok(text)
}

// ─── Resource Readers (Zero Secrets) ─────────────────────────────────────────

pub fn read_resource(state: &DaemonState, uri: &str, actor: &str) -> Result<AiResourceContent, String> {
    let json = match uri.trim() {
        "axion://vault/overview" => {
            let overview = state.probe_open(|v| {
                let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
                let mut tag_counts: BTreeMap<String, usize> = BTreeMap::new();
                let mut favorites = 0usize;
                let mut pinned = 0usize;
                let mut totp_logins = 0usize;
                let mut total_logins = 0usize;
                for item in v.active_items() {
                    let k = serde_json::to_value(item.kind())
                        .ok()
                        .and_then(|val| val.as_str().map(String::from))
                        .unwrap_or_else(|| "other".into());
                    *by_kind.entry(k).or_insert(0) += 1;
                    if item.favorite {
                        favorites += 1;
                    }
                    if item.pinned {
                        pinned += 1;
                    }
                    if matches!(item.payload, ItemPayload::Login(_)) {
                        total_logins += 1;
                        if item.has_totp() {
                            totp_logins += 1;
                        }
                    }
                    for t in &item.tags {
                        let tr = t.trim().to_string();
                        if !tr.is_empty() {
                            *tag_counts.entry(tr).or_insert(0) += 1;
                        }
                    }
                }
                let trashed = v.items.len().saturating_sub(v.active_items().count());
                let mut top_tags: Vec<_> = tag_counts.into_iter().collect();
                top_tags.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                top_tags.truncate(15);
                let totp_pct = if total_logins == 0 {
                    0.0
                } else {
                    ((totp_logins as f64 / total_logins as f64) * 1000.0).round() / 10.0
                };
                serde_json::json!({
                    "active_items": v.active_items().count(),
                    "trashed_items": trashed,
                    "by_kind": by_kind,
                    "favorites": favorites,
                    "pinned": pinned,
                    "totp_login_coverage_pct": totp_pct,
                    "top_tags": top_tags.into_iter().map(|(tag, count)| serde_json::json!({"tag": tag, "count": count})).collect::<Vec<_>>(),
                })
            })?;
            let health_summary = state.health_audit_cached().ok().map(|h| {
                serde_json::json!({
                    "score": h.score,
                    "weak_count": h.weak_count,
                    "reused_count": h.reused_count,
                    "missing_2fa_count": h.missing_2fa_count,
                    "expiring_count": h.expiring_count,
                    "old_count": h.old_count,
                })
            });
            serde_json::json!({
                "overview": overview,
                "health_summary": health_summary,
            })
        }
        "axion://health/report" => {
            let mut rep = state.health_audit_cached()?;
            rep.findings.truncate(120);
            serde_json::to_value(rep).map_err(|e| e.to_string())?
        }
        "axion://security/posture" => serde_json::json!({
            "posture": state.security_posture(),
            "ai_boundary": boundary_policy(state),
        }),
        "axion://audit/recent" => {
            let rep = state.audit_report(40);
            serde_json::to_value(rep).map_err(|e| e.to_string())?
        }
        "axion://ssh/inventory" => {
            let status = ssh_agent::status(state);
            serde_json::json!({
                "agent": {
                    "enabled": status.enabled,
                    "listening": status.listening,
                    "require_touchid": status.require_touchid,
                    "grace_seconds": status.grace_seconds,
                    "keys_loaded": status.keys_loaded,
                },
                "keys": status.keys,
            })
        }
        "axion://tags/taxonomy" => state.probe_open(|v| {
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut untagged = 0usize;
            let mut flux_logins = 0usize;
            for item in v.active_items() {
                if item.tags.is_empty() {
                    untagged += 1;
                }
                for t in &item.tags {
                    let tr = t.trim().to_string();
                    if !tr.is_empty() {
                        *counts.entry(tr).or_insert(0) += 1;
                    }
                }
                if let ItemPayload::Login(l) = &item.payload {
                    if l.flux_id.is_some() || item.tags.iter().any(|t| t == "flux") {
                        flux_logins += 1;
                    }
                }
            }
            serde_json::json!({
                "total_tags": counts.len(),
                "untagged_active_items": untagged,
                "flux_synced_logins": flux_logins,
                "tags": counts,
            })
        })?,
        "axion://flux/bridge" => {
            let st = flux_bridge::bridge_status(state);
            serde_json::to_value(st).map_err(|e| e.to_string())?
        }
        other => return Err(format!("Unknown Axion resource URI: {other}")),
    };

    state.record_audit("ai_resource_read", actor, uri);
    Ok(AiResourceContent {
        uri: uri.to_string(),
        mime_type: "application/json".into(),
        text: serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?,
        redacted: true,
    })
}

// ─── Tool Schemas & Execution ────────────────────────────────────────────────

fn ollama_tool_schemas() -> Vec<serde_json::Value> {
    catalog_tools()
        .into_iter()
        .map(|t| {
            serde_json::json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters_schema,
                }
            })
        })
        .collect()
}

fn kind_matches(item_kind: ItemKind, filter: &str) -> bool {
    let serialized = serde_json::to_value(item_kind)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default();
    serialized.eq_ignore_ascii_case(filter.trim())
}

fn execute_tool(
    state: &DaemonState,
    name: &str,
    args: &serde_json::Value,
    actor: &str,
) -> (serde_json::Value, bool, String, Option<AiProposedAction>) {
    let include_notes = state.meta.read().ai_include_notes;
    match name {
        "read_resource" => {
            let uri = args.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            match read_resource(state, uri, actor) {
                Ok(res) => {
                    let parsed = serde_json::from_str::<serde_json::Value>(&res.text)
                        .unwrap_or_else(|_| serde_json::Value::String(res.text.clone()));
                    (parsed, true, format!("Read {uri}"), None)
                }
                Err(e) => (serde_json::json!({"error": e}), false, e, None),
            }
        }
        "search_vault" => {
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let kind_filter = args.get("kind").and_then(|v| v.as_str()).map(str::trim);
            let tag_filter = args.get("tag").and_then(|v| v.as_str()).map(str::trim);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .clamp(1, 50) as usize;
            let res = state.probe_open(|v| {
                let reuse = build_pw_reuse_map(v);
                let mut matches = Vec::new();
                for item in v.active_items() {
                    if let Some(kf) = kind_filter.filter(|s| !s.is_empty()) {
                        if !kind_matches(item.kind(), kf) {
                            continue;
                        }
                    }
                    if let Some(tf) = tag_filter.filter(|s| !s.is_empty()) {
                        if !item.tags.iter().any(|t| t.eq_ignore_ascii_case(tf)) {
                            continue;
                        }
                    }
                    if !q.is_empty() {
                        let hay = format!(
                            "{} {} {} {}",
                            item.title,
                            item.subtitle(),
                            item.primary_host().unwrap_or_default(),
                            item.tags.join(" ")
                        )
                        .to_ascii_lowercase();
                        if !hay.contains(&q) {
                            continue;
                        }
                    }
                    matches.push(redact_item_meta(item, &reuse, include_notes));
                    if matches.len() >= limit {
                        break;
                    }
                }
                matches
            });
            match res {
                Ok(items) => {
                    let count = items.len();
                    (
                        serde_json::json!({ "count": count, "items": items }),
                        true,
                        format!("Matched {count} item(s)"),
                        None,
                    )
                }
                Err(e) => (serde_json::json!({"error": e}), false, e, None),
            }
        }
        "get_item_metadata" => {
            let item_id = args.get("item_id").and_then(|v| v.as_str()).unwrap_or("");
            let res = state.probe_open(|v| {
                let reuse = build_pw_reuse_map(v);
                v.items
                    .iter()
                    .find(|i| i.id == item_id)
                    .map(|i| redact_item_meta(i, &reuse, include_notes))
            });
            match res {
                Ok(Some(meta)) => (meta, true, format!("Loaded metadata for {item_id}"), None),
                Ok(None) => {
                    let msg = format!("Item '{item_id}' not found");
                    (serde_json::json!({"error": msg}), false, msg, None)
                }
                Err(e) => (serde_json::json!({"error": e}), false, e, None),
            }
        }
        "list_health_findings" => {
            let sev_filter = args.get("severity").and_then(|v| v.as_str()).map(str::trim);
            let kind_filter = args.get("kind").and_then(|v| v.as_str()).map(str::trim);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(30)
                .clamp(1, 100) as usize;
            match state.health_audit_cached() {
                Ok(rep) => {
                    let filtered: Vec<_> = rep
                        .findings
                        .into_iter()
                        .filter(|f| {
                            if let Some(sf) = sev_filter.filter(|s| !s.is_empty()) {
                                let sev_s = serde_json::to_value(f.severity)
                                    .ok()
                                    .and_then(|v| v.as_str().map(String::from))
                                    .unwrap_or_default();
                                if !sev_s.eq_ignore_ascii_case(sf) {
                                    return false;
                                }
                            }
                            if let Some(kf) = kind_filter.filter(|s| !s.is_empty()) {
                                let k_s = serde_json::to_value(f.kind)
                                    .ok()
                                    .and_then(|v| v.as_str().map(String::from))
                                    .unwrap_or_default();
                                if !k_s.eq_ignore_ascii_case(kf) {
                                    return false;
                                }
                            }
                            true
                        })
                        .take(limit)
                        .collect();
                    let count = filtered.len();
                    (
                        serde_json::json!({
                            "score": rep.score,
                            "returned": count,
                            "findings": filtered,
                        }),
                        true,
                        format!("Returned {count} health finding(s) (score {}/100)", rep.score),
                        None,
                    )
                }
                Err(e) => (serde_json::json!({"error": e}), false, e, None),
            }
        }
        "find_duplicate_accounts" => {
            let domain_filter = args
                .get("domain")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let res = state.probe_open(|v| {
                let mut groups: HashMap<(String, String), Vec<serde_json::Value>> = HashMap::new();
                for item in v.active_items() {
                    let ItemPayload::Login(l) = &item.payload else {
                        continue;
                    };
                    let host = l
                        .urls
                        .first()
                        .map(|u| host_of(u))
                        .filter(|h| !h.is_empty())
                        .unwrap_or_else(|| item.title.to_ascii_lowercase());
                    if let Some(df) = &domain_filter {
                        if !host.contains(df) {
                            continue;
                        }
                    }
                    let key = (host.clone(), l.username.trim().to_ascii_lowercase());
                    groups.entry(key).or_default().push(serde_json::json!({
                        "item_id": item.id,
                        "title": item.title,
                        "username": l.username,
                        "urls": l.urls,
                        "has_totp": item.has_totp(),
                        "updated_ms": item.updated_ms,
                        "last_used_ms": item.last_used_ms,
                    }));
                }
                let mut dupes: Vec<_> = groups
                    .into_iter()
                    .filter(|(_, list)| list.len() > 1)
                    .map(|((domain, username), items)| {
                        serde_json::json!({
                            "domain": domain,
                            "username": username,
                            "count": items.len(),
                            "items": items,
                        })
                    })
                    .collect();
                dupes.sort_by(|a, b| {
                    b["count"]
                        .as_u64()
                        .unwrap_or(0)
                        .cmp(&a["count"].as_u64().unwrap_or(0))
                });
                dupes.truncate(25);
                dupes
            });
            match res {
                Ok(dupes) => {
                    let n = dupes.len();
                    (
                        serde_json::json!({ "duplicate_groups": n, "groups": dupes }),
                        true,
                        format!("Found {n} duplicate account group(s)"),
                        None,
                    )
                }
                Err(e) => (serde_json::json!({"error": e}), false, e, None),
            }
        }
        "find_stale_or_untagged" => {
            let stale_days = args.get("stale_days").and_then(|v| v.as_u64()).unwrap_or(180);
            let untagged_only = args
                .get("untagged_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let kind_filter = args.get("kind").and_then(|v| v.as_str()).map(str::trim);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(25)
                .clamp(1, 60) as usize;
            let now = unix_ms();
            let cutoff_ms = now.saturating_sub(stale_days.saturating_mul(24 * 60 * 60 * 1000));
            let res = state.probe_open(|v| {
                let reuse = build_pw_reuse_map(v);
                let mut out = Vec::new();
                for item in v.active_items() {
                    if let Some(kf) = kind_filter.filter(|s| !s.is_empty()) {
                        if !kind_matches(item.kind(), kf) {
                            continue;
                        }
                    }
                    let is_untagged = item.tags.is_empty();
                    let latest = item.updated_ms.max(item.last_used_ms);
                    let is_stale = latest > 0 && latest < cutoff_ms;
                    let include = if untagged_only {
                        is_untagged
                    } else {
                        is_untagged || is_stale
                    };
                    if include {
                        out.push(redact_item_meta(item, &reuse, include_notes));
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
                out
            });
            match res {
                Ok(items) => {
                    let n = items.len();
                    (
                        serde_json::json!({ "count": n, "stale_days": stale_days, "items": items }),
                        true,
                        format!("Found {n} stale/untagged item(s)"),
                        None,
                    )
                }
                Err(e) => (serde_json::json!({"error": e}), false, e, None),
            }
        }
        "analyze_audit_log" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(40)
                .clamp(1, 200) as usize;
            let filter = args
                .get("event_filter")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let rep = state.audit_report(limit);
            let entries: Vec<_> = rep
                .entries
                .into_iter()
                .filter(|e| {
                    filter
                        .as_ref()
                        .is_none_or(|f| e.event.to_ascii_lowercase().contains(f))
                })
                .collect();
            let count = entries.len();
            (
                serde_json::json!({
                    "chain_valid": rep.chain_valid,
                    "total_entries": rep.total_entries,
                    "matched_entries": count,
                    "entries": entries,
                }),
                true,
                format!("Inspected {count} audit entries (chain_valid={})", rep.chain_valid),
                None,
            )
        }
        "preview_password_policy" => {
            let mode = args
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("password");
            let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(22) as usize;
            let symbols = args.get("symbols").and_then(|v| v.as_bool()).unwrap_or(true);
            let digits = args.get("digits").and_then(|v| v.as_bool()).unwrap_or(true);

            let (policy_desc, strength) = if mode.eq_ignore_ascii_case("passphrase") {
                let words = length.clamp(3, 10);
                let gen = generate_passphrase(&PassphraseOptions {
                    words,
                    separator: "-".into(),
                    capitalize: true,
                    include_number: digits,
                });
                (format!("passphrase ({words} words, digits={digits})"), gen.strength)
            } else {
                let len = length.clamp(8, 64);
                let gen = generate_password(&PasswordOptions {
                    length: len,
                    uppercase: true,
                    lowercase: true,
                    digits,
                    symbols,
                    exclude_ambiguous: true,
                });
                (format!("password ({len} chars, digits={digits}, symbols={symbols})"), gen.strength)
            };
            (
                serde_json::json!({
                    "policy": policy_desc,
                    "entropy_bits": (strength.entropy_bits * 10.0).round() / 10.0,
                    "score": strength.score,
                    "tier": strength.tier,
                    "note": "CSPRNG strength evaluated without persisting or returning a secret."
                }),
                true,
                format!("Evaluated {policy_desc}: {:.0} bits", strength.entropy_bits),
                None,
            )
        }
        "propose_update_tags" | "propose_update_metadata" | "propose_rotate_password" | "propose_trash_item" => {
            enqueue_proposal(state, name, args)
        }
        other => {
            let msg = format!("Unknown tool '{other}'");
            (serde_json::json!({"error": msg}), false, msg, None)
        }
    }
}

fn enqueue_proposal(
    state: &DaemonState,
    tool: &str,
    args: &serde_json::Value,
) -> (serde_json::Value, bool, String, Option<AiProposedAction>) {
    let item_id = args
        .get("item_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let reason = args
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("Requested by Axion AI review")
        .trim()
        .to_string();

    let item_info = state.probe_open(|v| {
        v.items
            .iter()
            .find(|i| i.id == item_id && !i.is_trashed())
            .map(|i| (i.title.clone(), i.kind()))
    });
    let (item_title, item_kind) = match item_info {
        Ok(Some(info)) => info,
        Ok(None) => {
            let msg = format!("Active item '{item_id}' not found");
            return (serde_json::json!({"error": msg}), false, msg, None);
        }
        Err(e) => return (serde_json::json!({"error": e}), false, e, None),
    };

    let (title, summary, changes, op) = match tool {
        "propose_update_tags" => {
            let add_tags = parse_str_array(args.get("add_tags"));
            let remove_tags = parse_str_array(args.get("remove_tags"));
            if add_tags.is_empty() && remove_tags.is_empty() {
                let msg = "propose_update_tags requires add_tags or remove_tags".to_string();
                return (serde_json::json!({"error": msg}), false, msg, None);
            }
            let mut ch = Vec::new();
            if !add_tags.is_empty() {
                ch.push(format!("Add tags: {}", add_tags.join(", ")));
            }
            if !remove_tags.is_empty() {
                ch.push(format!("Remove tags: {}", remove_tags.join(", ")));
            }
            (
                format!("Update Tags on {item_title}"),
                format!("Modify tags on '{item_title}'"),
                ch,
                PendingOp::UpdateTags {
                    item_id: item_id.clone(),
                    add_tags,
                    remove_tags,
                },
            )
        }
        "propose_update_metadata" => {
            let new_title = args
                .get("title")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let new_urls = args.get("urls").map(|_| parse_str_array(args.get("urls")));
            let fav = args.get("favorite").and_then(|v| v.as_bool());
            let pinned = args.get("pinned").and_then(|v| v.as_bool());
            let mut ch = Vec::new();
            if let Some(t) = &new_title {
                ch.push(format!("Rename title -> \"{t}\""));
            }
            if let Some(u) = &new_urls {
                ch.push(format!("Set URLs: {}", u.join(", ")));
            }
            if let Some(f) = fav {
                ch.push(format!("Set favorite = {f}"));
            }
            if let Some(p) = pinned {
                ch.push(format!("Set pinned = {p}"));
            }
            if ch.is_empty() {
                let msg = "propose_update_metadata requires at least one field".to_string();
                return (serde_json::json!({"error": msg}), false, msg, None);
            }
            (
                format!("Update Metadata on {item_title}"),
                format!("Update metadata on '{item_title}'"),
                ch,
                PendingOp::UpdateMetadata {
                    item_id: item_id.clone(),
                    title: new_title,
                    urls: new_urls,
                    favorite: fav,
                    pinned,
                },
            )
        }
        "propose_rotate_password" => {
            if item_kind != ItemKind::Login {
                let msg = "Password rotation applies to Login items only".to_string();
                return (serde_json::json!({"error": msg}), false, msg, None);
            }
            let length = args
                .get("length")
                .and_then(|v| v.as_u64())
                .unwrap_or(24)
                .clamp(12, 64) as usize;
            let symbols = args.get("symbols").and_then(|v| v.as_bool()).unwrap_or(true);
            (
                format!("Rotate Password on {item_title}"),
                format!("Generate a new {length}-char CSPRNG password locally on approval"),
                vec![
                    format!("Length: {length} characters, symbols={symbols}"),
                    "Generated secret stays inside AXIONDB2 (never sent to Gemma 4)".into(),
                ],
                PendingOp::RotatePassword {
                    item_id: item_id.clone(),
                    length,
                    symbols,
                },
            )
        }
        "propose_trash_item" => (
            format!("Move {item_title} to Trash"),
            format!("Soft-delete '{item_title}' to Trash (reversible)"),
            vec!["Moves item to Trash (not permanently purged)".into()],
            PendingOp::TrashItem {
                item_id: item_id.clone(),
            },
        ),
        _ => unreachable!(),
    };

    let now = unix_ms();
    let action_id = format!("act_{}", encode_hex(&random_bytes::<6>()));
    let wire = AiProposedAction {
        id: action_id.clone(),
        tool: tool.to_string(),
        title,
        summary: summary.clone(),
        reason,
        item_id,
        item_title,
        changes,
        status: "pending".into(),
        created_ms: now,
    };

    let mut actions = state.ai_actions.lock();
    prune_expired_actions(&mut actions, now);
    actions.insert(
        action_id.clone(),
        PendingAction {
            wire: wire.clone(),
            expires_ms: now + ACTION_TTL_MS,
            op,
        },
    );

    (
        serde_json::json!({
            "proposed": true,
            "requires_user_approval": true,
            "action_id": action_id,
            "summary": summary,
        }),
        true,
        format!("Queued approval proposal {action_id}"),
        Some(wire),
    )
}

fn parse_str_array(val: Option<&serde_json::Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn prune_expired_actions(map: &mut HashMap<String, PendingAction>, now: u64) {
    map.retain(|_, a| a.wire.status == "pending" && a.expires_ms > now);
}

pub fn list_pending_actions(state: &DaemonState) -> Vec<AiProposedAction> {
    let now = unix_ms();
    let mut actions = state.ai_actions.lock();
    prune_expired_actions(&mut actions, now);
    let mut out: Vec<_> = actions.values().map(|a| a.wire.clone()).collect();
    out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms));
    out
}

pub fn resolve_action(
    state: &DaemonState,
    action_id: &str,
    approve: bool,
    actor: &str,
) -> Result<AiActionOutcome, String> {
    let now = unix_ms();
    let pending = {
        let mut actions = state.ai_actions.lock();
        prune_expired_actions(&mut actions, now);
        actions
            .remove(action_id)
            .ok_or_else(|| format!("Pending action '{action_id}' not found or expired"))?
    };

    if !approve {
        state.record_audit(
            "ai_action_rejected",
            actor,
            &format!("{} ({})", pending.wire.tool, pending.wire.item_id),
        );
        return Ok(AiActionOutcome {
            action_id: action_id.to_string(),
            approved: false,
            status: "rejected".into(),
            message: format!("Dismissed '{}'", pending.wire.title),
            updated_item_id: None,
        });
    }

    let outcome_msg = apply_pending_op(state, &pending.op)?;
    state.record_audit(
        "ai_action_approved",
        actor,
        &format!("{} ({}): {}", pending.wire.tool, pending.wire.item_id, outcome_msg),
    );
    Ok(AiActionOutcome {
        action_id: action_id.to_string(),
        approved: true,
        status: "applied".into(),
        message: outcome_msg,
        updated_item_id: Some(pending.wire.item_id),
    })
}

fn apply_pending_op(state: &DaemonState, op: &PendingOp) -> Result<String, String> {
    match op {
        PendingOp::UpdateTags {
            item_id,
            add_tags,
            remove_tags,
        } => state.write_open(|v| {
            let Some(item) = v.items.iter_mut().find(|i| i.id == *item_id) else {
                return Err(format!("Item '{item_id}' not found"));
            };
            for r in remove_tags {
                item.tags.retain(|t| !t.eq_ignore_ascii_case(r));
            }
            for a in add_tags {
                if !item.tags.iter().any(|t| t.eq_ignore_ascii_case(a)) {
                    item.tags.push(a.clone());
                }
            }
            item.updated_ms = unix_ms();
            Ok(format!("Updated tags on '{}'", item.title))
        })?,
        PendingOp::UpdateMetadata {
            item_id,
            title,
            urls,
            favorite,
            pinned,
        } => state.write_open(|v| {
            let Some(item) = v.items.iter_mut().find(|i| i.id == *item_id) else {
                return Err(format!("Item '{item_id}' not found"));
            };
            if let Some(t) = title {
                item.title = t.clone();
            }
            if let Some(new_urls) = urls {
                match &mut item.payload {
                    ItemPayload::Login(l) => l.urls = new_urls.clone(),
                    ItemPayload::ApiKey(a) => {
                        if let Some(first) = new_urls.first() {
                            a.endpoint = first.clone();
                        }
                    }
                    _ => {}
                }
            }
            if let Some(f) = favorite {
                item.favorite = *f;
            }
            if let Some(p) = pinned {
                item.pinned = *p;
            }
            item.updated_ms = unix_ms();
            Ok(format!("Updated metadata on '{}'", item.title))
        })?,
        PendingOp::RotatePassword {
            item_id,
            length,
            symbols,
        } => {
            let generated = generate_password(&PasswordOptions {
                length: *length,
                uppercase: true,
                lowercase: true,
                digits: true,
                symbols: *symbols,
                exclude_ambiguous: true,
            });
            state.write_open(|v| {
                let Some(item) = v.items.iter_mut().find(|i| i.id == *item_id) else {
                    return Err(format!("Item '{item_id}' not found"));
                };
                let ItemPayload::Login(l) = &mut item.payload else {
                    return Err("Password rotation requires a Login item".into());
                };
                l.password = generated.value;
                item.updated_ms = unix_ms();
                Ok(format!(
                    "Rotated password on '{}' locally ({:.0} bits, {:?})",
                    item.title, generated.strength.entropy_bits, generated.strength.tier
                ))
            })?
        }
        PendingOp::TrashItem { item_id } => state.write_open(|v| {
            if v.trash(item_id) {
                Ok("Moved item to Trash".to_string())
            } else {
                Err(format!("Item '{item_id}' not found"))
            }
        })?,
    }
}

// ─── Bounded Agentic Chat Loop (Ollama /api/chat + Tool Calls) ───────────────

pub fn run_chat(
    state: &DaemonState,
    messages: Vec<AiChatMessage>,
    model_override: Option<String>,
    prompt_id: Option<String>,
    prompt_args: Option<HashMap<String, String>>,
    resource_uris: Vec<String>,
    think_override: Option<bool>,
    actor: &str,
) -> Result<AiChatResponse, String> {
    let meta = state.meta.read().clone();
    if !meta.ai_enabled {
        return Err("Axion AI is disabled in settings".into());
    }

    let model = model_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(meta.ai_model);
    let think = think_override.unwrap_or(meta.ai_think_enabled);
    let vault_locked = state.open.read().is_none();

    let mut attached_resources = Vec::new();
    let mut resource_context = String::new();
    for uri in &resource_uris {
        if let Ok(rc) = read_resource(state, uri, actor) {
            attached_resources.push(rc.uri.clone());
            resource_context.push_str(&format!("\n\n[Attached Resource: {}]\n{}", rc.uri, rc.text));
        }
    }

    let system_prompt = format!(
        "You are Axion AI, a private local vault & security assistant running strictly over Tailscale ({model} on Amaterasu).\n\
         Privacy Boundary: Zero-Secret Redaction is active. You NEVER receive raw passwords, TOTP seeds, private keys, CVVs, API secrets, recovery phrases, or note bodies.\n\
         Vault state: {}.\n\
         Use the provided read-only tools and `axion://` resources to inspect metadata, health findings, SSH key inventory, and audit logs directly.\n\
         For any vault change, NEVER claim a change happened directly — call a `propose_*` tool to create an approval card for the user.\n\
         Be concise, specific (cite item titles and IDs when helpful), and use clean Markdown.{}",
        if vault_locked {
            "LOCKED (vault read/mutation tools require unlocking first; axion://security/posture and axion://audit/recent remain readable)"
        } else {
            "UNLOCKED"
        },
        resource_context
    );

    let mut wire_messages: Vec<serde_json::Value> = vec![serde_json::json!({
        "role": "system",
        "content": system_prompt,
    })];

    for m in &messages {
        let role = if m.role == "assistant" { "assistant" } else { "user" };
        wire_messages.push(serde_json::json!({
            "role": role,
            "content": m.content,
        }));
    }

    if let Some(pid) = prompt_id.as_deref().filter(|s| !s.trim().is_empty()) {
        let expanded = render_prompt_playbook(pid.trim(), prompt_args.as_ref())?;
        wire_messages.push(serde_json::json!({
            "role": "user",
            "content": expanded,
        }));
    }

    let tools = ollama_tool_schemas();
    let mut tool_trace = Vec::new();
    let mut proposed_actions = Vec::new();
    let mut final_reply = String::new();
    let mut thinking_parts = Vec::new();
    let chat_start = Instant::now();

    for round in 0..=MAX_TOOL_ROUNDS {
        let req_body = serde_json::json!({
            "model": model,
            "stream": false,
            "think": think,
            "messages": wire_messages,
            "tools": tools,
            "options": { "temperature": 0.2 },
        });
        let req_bytes = serde_json::to_vec(&req_body).map_err(|e| e.to_string())?;
        let (code, resp_bytes) = ollama_request(
            Some(state),
            &meta.ai_endpoint,
            "POST",
            "/api/chat",
            Some(&req_bytes),
            Duration::from_secs(115),
            actor,
        )?;
        if code != 200 {
            return Err(format!(
                "Ollama HTTP {code}: {}",
                String::from_utf8_lossy(&resp_bytes).trim()
            ));
        }

        let resp_json: serde_json::Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("Invalid Ollama response JSON: {e}"))?;
        let msg = resp_json
            .get("message")
            .ok_or_else(|| "Ollama response missing 'message'".to_string())?;

        if let Some(th) = msg.get("thinking").and_then(|v| v.as_str()) {
            if !th.trim().is_empty() {
                thinking_parts.push(th.trim().to_string());
            }
        }
        let content = msg
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let tool_calls = msg
            .get("tool_calls")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        if tool_calls.is_empty() || round == MAX_TOOL_ROUNDS {
            final_reply = if content.is_empty() && !proposed_actions.is_empty() {
                format!(
                    "Prepared {} approval proposal(s) above for your review.",
                    proposed_actions.len()
                )
            } else {
                content
            };
            break;
        }

        wire_messages.push(serde_json::json!({
            "role": "assistant",
            "content": content,
            "tool_calls": tool_calls,
        }));

        for call in tool_calls {
            let func = call.get("function").unwrap_or(&serde_json::Value::Null);
            let tool_name = func
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let raw_args = func.get("arguments").cloned().unwrap_or(serde_json::json!({}));
            let args = match &raw_args {
                serde_json::Value::String(s) => {
                    serde_json::from_str::<serde_json::Value>(s).unwrap_or(serde_json::json!({}))
                }
                serde_json::Value::Object(_) => raw_args.clone(),
                _ => serde_json::json!({}),
            };

            let t0 = Instant::now();
            let (result_json, ok, summary, proposal) = execute_tool(state, &tool_name, &args, actor);
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            let proposed_id = proposal.as_ref().map(|p| p.id.clone());
            if let Some(p) = proposal {
                proposed_actions.push(p);
            }

            state.record_audit("ai_tool_call", actor, &format!("{tool_name}: {summary}"));
            tool_trace.push(AiToolTraceEntry {
                tool: tool_name.clone(),
                arguments: args,
                ok,
                summary,
                elapsed_ms,
                proposed_action_id: proposed_id,
            });

            let mut tool_msg = serde_json::json!({
                "role": "tool",
                "tool_name": tool_name,
                "content": serde_json::to_string(&result_json).unwrap_or_else(|_| "{}".into()),
            });
            if let Some(cid) = call.get("id").and_then(|v| v.as_str()) {
                if !cid.is_empty() {
                    tool_msg["tool_call_id"] = serde_json::Value::String(cid.to_string());
                }
            }
            wire_messages.push(tool_msg);
        }
    }

    let latency_ms = chat_start.elapsed().as_millis() as u64;
    state.record_audit(
        "ai_chat",
        actor,
        &format!(
            "model={model}, tools={}, proposals={}, ms={latency_ms}",
            tool_trace.len(),
            proposed_actions.len()
        ),
    );

    let thinking = if thinking_parts.is_empty() {
        None
    } else {
        Some(thinking_parts.join("\n\n"))
    };

    Ok(AiChatResponse {
        reply: final_reply,
        thinking,
        model,
        latency_ms,
        tool_trace,
        proposed_actions,
        attached_resources,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::*;
    use axion_vault::{
        ApiKeyData, BankAccountData, CardData, CryptoRecoveryData, CustomField, FieldKind,
        IdentityData, LoginData, SecureNoteData, SshKeyData,
    };

    struct TempHome(PathBuf);
    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_state() -> (TempHome, Arc<DaemonState>) {
        let dir = std::env::temp_dir().join(format!(
            "axion-ai-test-{}",
            encode_hex(&random_bytes::<8>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let meta = crate::state::MetaConfig {
            protection: "password".into(),
            ..Default::default()
        };
        crate::state::write_meta(&dir, &meta).unwrap();
        let dk = axion_vault::new_key();
        let wrap = axion_vault::wrap_key("TestMasterPass!99", &dk).unwrap();
        crate::state::write_secret_atomic(
            &dir.join("keywrap.json"),
            serde_json::to_string_pretty(&wrap).unwrap().as_bytes(),
        )
        .unwrap();
        let st = DaemonState::init(dir.clone(), None);
        st.unlock("TestMasterPass!99", "test").unwrap();
        (TempHome(dir), st)
    }

    #[test]
    fn redaction_never_leaks_any_secret_across_all_item_kinds() {
        let canaries = [
            "CANARY_LOGIN_PW_987",
            "JBSWY3DPEHPK3PXP",
            "4111222233334444",
            "CANARY_CVV_918",
            "CANARY_PIN_4321",
            "CANARY_PASSPORT_XYZ",
            "sk_live_CANARY_API_SECRET",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY_SSH_KEY",
            "CANARY_SSH_PASSPHRASE",
            "canary alpha bravo charlie delta seed phrase",
            "CANARY_CRYPTO_PRIVKEY",
            "CANARY_BACKUP_CODE_777",
            "CANARY_BANK_ACCT_555",
            "CANARY_ROUTING_111",
            "DE89CANARYIBAN999",
            "CANARY_SECURE_NOTE_BODY",
            "CANARY_CUSTOM_CONCEALED",
            "CANARY_ITEM_NOTES_SECRET",
        ];

        let mut vault = Vault::new();
        let base_item = |id: &str, title: &str, payload: ItemPayload| VaultItem {
            id: id.into(),
            title: title.into(),
            payload,
            notes: "CANARY_ITEM_NOTES_SECRET".into(),
            tags: vec!["work".into()],
            favorite: false,
            pinned: false,
            custom_fields: vec![CustomField {
                id: "cf1".into(),
                label: "Pin".into(),
                value: "CANARY_CUSTOM_CONCEALED".into(),
                kind: FieldKind::Concealed,
            }],
            attachments: Vec::new(),
            created_ms: 1,
            updated_ms: 2,
            last_used_ms: 3,
            trashed_ms: None,
        };

        vault.upsert(base_item(
            "i_login",
            "GitHub",
            ItemPayload::Login(LoginData {
                username: "razeen".into(),
                password: "CANARY_LOGIN_PW_987".into(),
                urls: vec!["https://github.com".into()],
                totp: "JBSWY3DPEHPK3PXP".into(),
                flux_id: None,
            }),
        ));
        vault.upsert(base_item(
            "i_card",
            "Corporate Visa",
            ItemPayload::Card(CardData {
                cardholder: "Razeen".into(),
                number: "4111222233334444".into(),
                brand: "Visa".into(),
                exp_month: "12".into(),
                exp_year: "2028".into(),
                cvv: "CANARY_CVV_918".into(),
                pin: "CANARY_PIN_4321".into(),
                billing_zip: "2000".into(),
            }),
        ));
        let mut id_data = IdentityData::default();
        id_data.full_name = "Razeen".into();
        id_data.document_number = "CANARY_PASSPORT_XYZ".into();
        vault.upsert(base_item("i_id", "Passport", ItemPayload::Identity(id_data)));

        let mut api_data = ApiKeyData::default();
        api_data.provider = "Stripe".into();
        api_data.environment = "production".into();
        api_data.secret = "sk_live_CANARY_API_SECRET".into();
        api_data.endpoint = "https://api.stripe.com".into();
        vault.upsert(base_item("i_api", "Stripe Prod", ItemPayload::ApiKey(api_data)));
        vault.upsert(base_item(
            "i_ssh",
            "Mini Key",
            ItemPayload::SshKey(SshKeyData {
                key_type: "ssh-ed25519".into(),
                public_key: "ssh-ed25519 AAAA... test".into(),
                private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY_SSH_KEY".into(),
                passphrase: "CANARY_SSH_PASSPHRASE".into(),
                fingerprint: "SHA256:safe_fp".into(),
                host_alias: "mini".into(),
            }),
        ));
        vault.upsert(base_item(
            "i_crypto",
            "Hardware Seed",
            ItemPayload::CryptoRecovery(CryptoRecoveryData {
                network: "Bitcoin".into(),
                wallet_address: "bc1qsafe".into(),
                seed_phrase: "canary alpha bravo charlie delta seed phrase".into(),
                private_key: "CANARY_CRYPTO_PRIVKEY".into(),
                backup_codes: vec!["CANARY_BACKUP_CODE_777".into()],
            }),
        ));
        vault.upsert(base_item(
            "i_bank",
            "Checking",
            ItemPayload::BankAccount(BankAccountData {
                bank_name: "Macquarie".into(),
                account_holder: "Razeen".into(),
                account_type: "Everyday".into(),
                routing_or_bsb: "CANARY_ROUTING_111".into(),
                account_number: "CANARY_BANK_ACCT_555".into(),
                swift_bic: "MACQAU2S".into(),
                iban: "DE89CANARYIBAN999".into(),
            }),
        ));
        vault.upsert(base_item(
            "i_note",
            "Recovery Note",
            ItemPayload::SecureNote(SecureNoteData {
                subtitle: "Emergency".into(),
                body: "CANARY_SECURE_NOTE_BODY".into(),
            }),
        ));

        let reuse = build_pw_reuse_map(&vault);
        let serialized_all = serde_json::to_string(
            &vault
                .active_items()
                .map(|it| redact_item_meta(it, &reuse, false))
                .collect::<Vec<_>>(),
        )
        .unwrap();

        for canary in canaries {
            assert!(
                !serialized_all.contains(canary),
                "SECRET LEAK DETECTED: redacted output contained '{canary}'"
            );
        }
        assert!(serialized_all.contains("[redacted:"));
        assert!(serialized_all.contains("SHA256:safe_fp"));
    }

    #[test]
    fn ai_endpoint_rejects_public_ips_and_allows_tailscale() {
        assert!(validate_ai_endpoint("http://100.109.107.16:11434").is_ok());
        assert!(validate_ai_endpoint("http://127.0.0.1:11434").is_ok());
        assert!(validate_ai_endpoint("http://1.1.1.1:11434").is_err());
        assert!(validate_ai_endpoint("http://8.8.8.8:11434").is_err());
        assert!(validate_ai_endpoint("https://100.109.107.16:11434").is_err());
    }

    #[test]
    fn chunked_http_decoder_handles_ollama_chunks() {
        let chunked = b"5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(chunked).unwrap();
        assert_eq!(decoded, br#"{"ok":true}"#);
    }

    #[test]
    fn proposal_approve_rotates_password_locally_and_updates_tags() {
        let (_dir, st) = test_state();
        st.write_open(|v| {
            v.upsert(VaultItem {
                id: "login_1".into(),
                title: "Acme".into(),
                payload: ItemPayload::Login(LoginData {
                    username: "user@acme.test".into(),
                    password: "weak".into(),
                    urls: vec!["https://acme.test".into()],
                    totp: String::new(),
                    flux_id: None,
                }),
                notes: String::new(),
                tags: vec!["old".into()],
                favorite: false,
                pinned: false,
                custom_fields: Vec::new(),
                attachments: Vec::new(),
                created_ms: 1,
                updated_ms: 1,
                last_used_ms: 0,
                trashed_ms: None,
            });
        })
        .unwrap();

        let (_v, ok_tag, _sum, prop_tag) = execute_tool(
            &st,
            "propose_update_tags",
            &serde_json::json!({
                "item_id": "login_1",
                "add_tags": ["security", "verified"],
                "remove_tags": ["old"],
                "reason": "Clean taxonomy"
            }),
            "test",
        );
        assert!(ok_tag);
        let tag_id = prop_tag.unwrap().id;
        let out_tag = resolve_action(&st, &tag_id, true, "test").unwrap();
        assert_eq!(out_tag.status, "applied");

        let (_v, ok_rot, _sum, prop_rot) = execute_tool(
            &st,
            "propose_rotate_password",
            &serde_json::json!({
                "item_id": "login_1",
                "length": 28,
                "symbols": true,
                "reason": "Replace weak password"
            }),
            "test",
        );
        assert!(ok_rot);
        let rot_id = prop_rot.unwrap().id;
        let out_rot = resolve_action(&st, &rot_id, true, "test").unwrap();
        assert_eq!(out_rot.status, "applied");

        st.probe_open(|v| {
            let item = v.items.iter().find(|i| i.id == "login_1").unwrap();
            assert_eq!(item.tags, vec!["security", "verified"]);
            let ItemPayload::Login(l) = &item.payload else {
                panic!("expected login");
            };
            assert_eq!(l.password.len(), 28);
            assert_ne!(l.password, "weak");
        })
        .unwrap();
    }
}
