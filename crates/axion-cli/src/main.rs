//! `axion` — CLI client for `axiond` (`~/.axion/axiond.sock`).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use axion_proto::{
    AiActionOutcome, AiCapabilityCatalog, AiChatMessage, AiChatResponse, AiProposedAction,
    AiResourceContent, AiStatusInfo, AttachmentPayload, AuditLogReport, FluxBridgeStatus,
    FluxSyncResult, ItemSummary, Method, RpcRequest, RpcResponse, SecurityPosture, SshAgentInfo,
    SyncResult, SyncStatus, VaultStatus,
};
use axion_vault::generator::{GeneratedSecret, PassphraseOptions, PasswordOptions};
use axion_vault::health::HealthReport;
use axion_vault::totp::TotpCode;
use axion_vault::{AttachmentMeta, VaultItem};
use base64::Engine;

fn socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("AXION_SOCKET") {
        return PathBuf::from(p);
    }
    let home = std::env::var_os("AXION_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".axion")
        });
    home.join("axiond.sock")
}

fn call<T: serde::de::DeserializeOwned>(method: Method) -> Result<T, String> {
    let sock = socket_path();
    let mut stream = UnixStream::connect(&sock)
        .map_err(|e| format!("cannot connect to {} ({e}) — is axiond running?", sock.display()))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(135)));
    let req = RpcRequest { id: 1, method };
    let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader.read_line(&mut reply).map_err(|e| e.to_string())?;
    let resp: RpcResponse = serde_json::from_str(&reply).map_err(|e| e.to_string())?;
    if !resp.ok {
        return Err(resp.error.unwrap_or_else(|| "unknown daemon error".into()));
    }
    let val = resp.result.unwrap_or(serde_json::Value::Null);
    serde_json::from_value(val).map_err(|e| e.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return;
    }

    let res: Result<(), String> = match args[0].as_str() {
        "status" => {
            let st: VaultStatus = unwrap_or_exit(call(Method::Status));
            let sync: SyncStatus = unwrap_or_exit(call(Method::SyncStatus));
            let flux: FluxBridgeStatus = unwrap_or_exit(call(Method::FluxBridgeStatus));
            println!("Axion Vault ({})", st.device_name);
            println!("  State:      {}", if st.locked { "locked" } else { "unlocked" });
            if st.storage_mode == "remote" {
                println!(
                    "  Storage:    remote -> {} (zero local storage)",
                    st.remote_url.as_deref().unwrap_or("Mac mini")
                );
            } else {
                println!("  Storage:    local");
            }
            println!("  Protection: {} ({})", st.protection, st.key_source);
            println!("  Items:      {} ({} logins, {} in trash)", st.total_items, st.login_count, st.trashed_items);
            println!(
                "  Sync:       {} ({})",
                if sync.peer_online {
                    if sync.in_sync { "in sync" } else { "peer online" }
                } else if sync.peer_url.is_some() {
                    "peer offline"
                } else {
                    "standalone"
                },
                sync.peer_name
                    .as_deref()
                    .or(sync.peer_url.as_deref())
                    .unwrap_or("no peer")
            );
            println!(
                "  Flux:       {} (vault logins: {})",
                if flux.flux_vault_present { "detected" } else { "not found" },
                flux.flux_login_count
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "locked/unknown".into())
            );
            Ok(())
        }
        "list" | "ls" => {
            let query = args.get(1).map(|s| s.to_lowercase());
            let items: Vec<ItemSummary> = unwrap_or_exit(call(Method::ListItems { include_trashed: false }));
            for it in items {
                if let Some(q) = &query {
                    if !it.title.to_lowercase().contains(q)
                        && !it.subtitle.to_lowercase().contains(q)
                        && !it.tags.iter().any(|t| t.to_lowercase().contains(q))
                    {
                        continue;
                    }
                }
                let fav = if it.favorite { "★" } else { " " };
                let totp = if it.has_totp { " [2FA]" } else { "" };
                println!("{fav} {:<14} {:<28} {}{}", format!("{:?}", it.kind), it.title, it.subtitle, totp);
            }
            Ok(())
        }
        "get" => {
            let needle = args.get(1).ok_or("usage: axion get <id-or-title>").map_err(String::from);
            let needle = unwrap_or_exit(needle);
            let items: Vec<ItemSummary> = unwrap_or_exit(call(Method::ListItems { include_trashed: false }));
            let found = items
                .into_iter()
                .find(|i| i.id == *needle || i.title.eq_ignore_ascii_case(needle))
                .ok_or_else(|| format!("no item matching '{needle}'"));
            let found = unwrap_or_exit(found);
            let item: VaultItem = unwrap_or_exit(call(Method::GetItem { id: found.id }));
            println!("{}", serde_json::to_string_pretty(&item).unwrap());
            Ok(())
        }
        "totp" => {
            let needle = unwrap_or_exit(args.get(1).ok_or("usage: axion totp <id-or-title>").map_err(String::from));
            let items: Vec<ItemSummary> = unwrap_or_exit(call(Method::ListItems { include_trashed: false }));
            let found = unwrap_or_exit(
                items
                    .into_iter()
                    .find(|i| i.id == *needle || i.title.eq_ignore_ascii_case(needle))
                    .ok_or_else(|| format!("no item matching '{needle}'")),
            );
            let code: TotpCode = unwrap_or_exit(call(Method::GetTotp { id: found.id }));
            println!("{} ({}s remaining)", code.code, code.remaining);
            Ok(())
        }
        "gen" | "generate" => {
            let is_phrase = args.iter().any(|a| a == "--passphrase" || a == "-p");
            let sec: GeneratedSecret = if is_phrase {
                unwrap_or_exit(call(Method::GeneratePassphrase {
                    options: PassphraseOptions::default(),
                }))
            } else {
                let len = args
                    .iter()
                    .position(|a| a == "--length" || a == "-l")
                    .and_then(|i| args.get(i + 1))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(22);
                unwrap_or_exit(call(Method::GeneratePassword {
                    options: PasswordOptions {
                        length: len,
                        ..Default::default()
                    },
                }))
            };
            println!("{}", sec.value);
            eprintln!("({:.1} bits · {:?})", sec.strength.entropy_bits, sec.strength.tier);
            Ok(())
        }
        "health" => {
            let rep: HealthReport = unwrap_or_exit(call(Method::HealthAudit));
            println!("Vault Health Score: {}/100", rep.score);
            println!(
                "  Weak: {}  Reused: {}  Missing 2FA: {}  Expiring: {}  Old: {}",
                rep.weak_count, rep.reused_count, rep.missing_2fa_count, rep.expiring_count, rep.old_count
            );
            for f in rep.findings.iter().take(15) {
                println!("  [{:?}] {}: {}", f.severity, f.item_title, f.message);
            }
            Ok(())
        }
        "sync" => {
            let r: SyncResult = unwrap_or_exit(call(Method::SyncNow));
            println!(
                "Synced (peer_online={}, pushed={}, +{} ~{} -{}, digest={}…)",
                r.peer_online,
                r.pushed,
                r.pulled.added,
                r.pulled.updated,
                r.pulled.deleted,
                &r.digest.chars().take(12).collect::<String>()
            );
            Ok(())
        }
        "import-flux" => {
            let r: FluxSyncResult = unwrap_or_exit(call(Method::FluxImportVault { flux_password: None }));
            println!("Imported {} logins from Flux (total Axion logins: {})", r.imported, r.total_logins);
            Ok(())
        }
        "push-flux" => {
            let r: FluxSyncResult = unwrap_or_exit(call(Method::FluxPushVault { flux_password: None }));
            println!("Pushed {} logins to Flux (total Flux logins: {})", r.pushed, r.total_logins);
            Ok(())
        }
        "lock" => {
            let _: VaultStatus = unwrap_or_exit(call(Method::Lock));
            println!("Vault locked.");
            Ok(())
        }
        "security" => {
            let p: SecurityPosture = unwrap_or_exit(call(Method::SecurityInfo));
            println!("Axion Security Posture");
            if p.storage_mode == "remote" {
                println!(
                    "  Storage:        remote -> {} (zero local storage)",
                    p.remote_url.as_deref().unwrap_or("Mac mini")
                );
            } else {
                println!("  Storage:        local");
            }
            println!("  Vault format:   {}", p.vault_format);
            println!("  Key storage:    {} (protection: {})", p.key_source, p.protection);
            println!("  Key RAM mlock:  {}", if p.memory_locked { "pinned (mlock)" } else { "unlocked/unpinned" });
            println!("  Core dumps:     {}", if p.core_dumps_disabled { "disabled (RLIMIT_CORE=0)" } else { "default" });
            println!("  Peer auth:      {}", p.peer_auth);
            println!("  Peer listen:    {} (tailscale_only={})", p.listen_addr.as_deref().unwrap_or("disabled"), p.tailscale_only);
            println!("  Audit chain:    {} ({} entries)", if p.audit_chain_valid { "VERIFIED" } else { "TAMPERED" }, p.audit_entries);
            Ok(())
        }
        "audit" => {
            let limit = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
            let rep: AuditLogReport = unwrap_or_exit(call(Method::AuditLog { limit: Some(limit) }));
            println!(
                "Security Audit Chain: {} ({} total entries)",
                if rep.chain_valid { "VERIFIED" } else { "TAMPERED!" },
                rep.total_entries
            );
            for e in rep.entries {
                println!("  #{:<4} {:<19} {:<16} {}", e.seq, e.event, e.actor, e.detail);
            }
            Ok(())
        }
        "migrate-keychain" => {
            let res: serde_json::Value = unwrap_or_exit(call(Method::MigrateKeyToKeychain));
            println!("Key migrated successfully: {}", res);
            Ok(())
        }
        "ssh-agent" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "status" => {
                    let info: SshAgentInfo = unwrap_or_exit(call(Method::SshAgentStatus));
                    println!("Axion Built-in SSH Agent");
                    println!("  Enabled:      {} (listening={})", info.enabled, info.listening);
                    println!("  Socket:       {}", info.socket_path);
                    println!(
                        "  Touch ID:     {} (helper_ready={}, grace={}s)",
                        if info.require_touchid { "required" } else { "off" },
                        info.touchid_helper_ready,
                        info.grace_seconds
                    );
                    println!("  ~/.ssh/config:{}", if info.ssh_config_installed { " configured" } else { " not configured" });
                    println!("  Keys loaded:  {}", info.keys_loaded);
                    for k in info.keys {
                        println!("    • {:<26} {:<14} {}", k.title, k.key_type, k.fingerprint);
                    }
                    Ok(())
                }
                "env" => {
                    let info: SshAgentInfo = unwrap_or_exit(call(Method::SshAgentStatus));
                    println!("export SSH_AUTH_SOCK=\"{}\"", info.socket_path);
                    Ok(())
                }
                "install-config" => {
                    let res: serde_json::Value = unwrap_or_exit(call(Method::InstallSshConfig));
                    println!("Configured SSH IdentityAgent: {}", res);
                    Ok(())
                }
                other => Err(format!("unknown ssh-agent subcommand '{other}' (use status|env|install-config)")),
            }
        }
        "attach" => run_attach(&args),
        "ai" => run_ai(&args),
        other => Err(format!("unknown command '{other}' (run `axion --help`)")),
    };

    if let Err(e) = res {
        eprintln!("axion: {e}");
        std::process::exit(1);
    }
}

fn unwrap_or_exit<T>(res: Result<T, String>) -> T {
    match res {
        Ok(v) => v,
        Err(e) => {
            eprintln!("axion: {e}");
            std::process::exit(1);
        }
    }
}

fn run_attach(args: &[String]) -> Result<(), String> {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match sub {
        "add" => {
            let needle = args.get(2).ok_or("usage: axion attach add <item-id|title> <file-path>")?;
            let path = args.get(3).ok_or("usage: axion attach add <item-id|title> <file-path>")?;
            let item_id = resolve_item_id(needle)?;
            let bytes = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
            let filename = std::path::Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment.bin")
                .to_string();
            let mime_type = guess_mime(&filename).to_string();
            let data_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let meta: AttachmentMeta = call(Method::AddAttachment {
                item_id,
                filename,
                mime_type,
                data_b64,
            })?;
            println!(
                "Attached {} ({} bytes, id={}, sha256={}…)",
                meta.filename,
                meta.size_bytes,
                meta.id,
                meta.sha256.chars().take(12).collect::<String>()
            );
            Ok(())
        }
        "list" | "ls" => {
            let needle = args.get(2).ok_or("usage: axion attach list <item-id|title>")?;
            let item_id = resolve_item_id(needle)?;
            let item: VaultItem = call(Method::GetItem { id: item_id })?;
            if item.attachments.is_empty() {
                println!("No attachments on '{}'.", item.title);
            } else {
                for a in &item.attachments {
                    println!(
                        "{}  {:<28} {:>9} B  {}  sha256:{}…",
                        a.id,
                        a.filename,
                        a.size_bytes,
                        a.mime_type,
                        a.sha256.chars().take(12).collect::<String>()
                    );
                }
            }
            Ok(())
        }
        "get" => {
            let needle = args.get(2).ok_or("usage: axion attach get <item-id|title> <attachment-id|filename> [out-path]")?;
            let att_needle = args.get(3).ok_or("usage: axion attach get <item-id|title> <attachment-id|filename> [out-path]")?;
            let item_id = resolve_item_id(needle)?;
            let item: VaultItem = call(Method::GetItem { id: item_id.clone() })?;
            let att = item
                .attachments
                .iter()
                .find(|a| a.id == *att_needle || a.filename.eq_ignore_ascii_case(att_needle))
                .ok_or_else(|| format!("no attachment matching '{att_needle}'"))?;
            let payload: AttachmentPayload = call(Method::GetAttachment {
                item_id,
                attachment_id: att.id.clone(),
            })?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&payload.data_b64)
                .map_err(|e| format!("base64 decode: {e}"))?;
            let out = args
                .get(4)
                .cloned()
                .unwrap_or_else(|| payload.meta.filename.clone());
            std::fs::write(&out, &bytes).map_err(|e| format!("write {out}: {e}"))?;
            println!("Saved {} ({} bytes)", out, bytes.len());
            Ok(())
        }
        "rm" | "delete" => {
            let needle = args.get(2).ok_or("usage: axion attach rm <item-id|title> <attachment-id|filename>")?;
            let att_needle = args.get(3).ok_or("usage: axion attach rm <item-id|title> <attachment-id|filename>")?;
            let item_id = resolve_item_id(needle)?;
            let item: VaultItem = call(Method::GetItem { id: item_id.clone() })?;
            let att = item
                .attachments
                .iter()
                .find(|a| a.id == *att_needle || a.filename.eq_ignore_ascii_case(att_needle))
                .ok_or_else(|| format!("no attachment matching '{att_needle}'"))?;
            let _: serde_json::Value = call(Method::DeleteAttachment {
                item_id,
                attachment_id: att.id.clone(),
            })?;
            println!("Deleted attachment {} ({})", att.filename, att.id);
            Ok(())
        }
        _ => Err("usage: axion attach <add|list|get|rm> ...".into()),
    }
}

fn resolve_item_id(needle: &str) -> Result<String, String> {
    let items: Vec<ItemSummary> = call(Method::ListItems { include_trashed: false })?;
    items
        .into_iter()
        .find(|i| i.id == needle || i.title.eq_ignore_ascii_case(needle))
        .map(|i| i.id)
        .ok_or_else(|| format!("no item matching '{needle}'"))
}

fn guess_mime(filename: &str) -> &'static str {
    let ext = filename.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "txt" | "md" | "log" | "conf" | "cfg" => "text/plain",
        "json" => "application/json",
        "pem" | "crt" | "cer" | "pub" => "application/x-pem-file",
        "p12" | "pfx" => "application/x-pkcs12",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

fn run_ai(args: &[String]) -> Result<(), String> {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "status" => {
            let st: AiStatusInfo = call(Method::AiStatus)?;
            println!("Axion AI Assistant");
            println!("  Enabled:   {}", st.enabled);
            println!("  Endpoint:  {} (tailscale_only={})", st.endpoint, st.boundary.tailscale_only);
            println!(
                "  Status:    {}",
                if st.online {
                    format!(
                        "online ({}ms)",
                        st.latency_ms.map(|m| m.to_string()).unwrap_or_else(|| "?".into())
                    )
                } else {
                    format!("offline ({})", st.error.as_deref().unwrap_or("unreachable"))
                }
            );
            println!("  Model:     {} (think={})", st.default_model, st.think_enabled);
            println!(
                "  Models:    {}",
                if st.available_models.is_empty() {
                    "(none)".into()
                } else {
                    st.available_models.join(", ")
                }
            );
            println!(
                "  Boundary:  secrets_redacted={}, tailscale_only={}, mutations_require_approval={}, include_notes={}, max_tool_rounds={}",
                st.boundary.secrets_redacted,
                st.boundary.tailscale_only,
                st.boundary.mutations_require_approval,
                st.boundary.include_notes,
                st.boundary.max_tool_rounds
            );
            println!(
                "  Catalog:   {} tools, {} resources, {} prompts",
                st.tool_count, st.resource_count, st.prompt_count
            );
            Ok(())
        }
        "capabilities" | "caps" => {
            let cat: AiCapabilityCatalog = call(Method::AiCapabilities)?;
            println!("Tools ({}):", cat.tools.len());
            for t in &cat.tools {
                let tag = if t.requires_approval { "approval" } else { "read-only" };
                println!("  • {:<26} [{}] {}", t.name, tag, t.description);
            }
            println!("\nResources ({}):", cat.resources.len());
            for r in &cat.resources {
                println!("  • {:<26} {}", r.uri, r.description);
            }
            println!("\nPrompt Playbooks ({}):", cat.prompts.len());
            for p in &cat.prompts {
                println!("  • {:<20} {} — {}", p.id, p.title, p.description);
            }
            Ok(())
        }
        "resource" | "res" => {
            let uri = args
                .get(2)
                .ok_or("usage: axion ai resource <axion://uri>")?
                .to_string();
            let content: AiResourceContent = call(Method::AiReadResource { uri })?;
            println!("{}", content.text);
            Ok(())
        }
        "ask" => {
            let mut model: Option<String> = None;
            let mut prompt_id: Option<String> = None;
            let mut resource_uris: Vec<String> = Vec::new();
            let mut think: Option<bool> = None;
            let mut prompt_parts: Vec<String> = Vec::new();

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--model" | "-m" => {
                        model = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--prompt" | "-p" => {
                        prompt_id = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--resource" | "-r" => {
                        if let Some(u) = args.get(i + 1) {
                            resource_uris.push(u.clone());
                        }
                        i += 2;
                    }
                    "--think" => {
                        think = Some(true);
                        i += 1;
                    }
                    other => {
                        prompt_parts.push(other.to_string());
                        i += 1;
                    }
                }
            }
            let text = prompt_parts.join(" ").trim().to_string();
            if text.is_empty() && prompt_id.is_none() {
                return Err("usage: axion ai ask <question...> [--prompt <id>] [--resource <uri>] [--model <name>] [--think]".into());
            }
            let messages = if text.is_empty() {
                Vec::new()
            } else {
                vec![AiChatMessage {
                    role: "user".into(),
                    content: text,
                }]
            };
            let resp: AiChatResponse = call(Method::AiChat {
                messages,
                model,
                prompt_id,
                prompt_args: None,
                resource_uris,
                think,
            })?;
            println!("[{} · {}ms · {} tool calls]", resp.model, resp.latency_ms, resp.tool_trace.len());
            for t in &resp.tool_trace {
                println!(
                    "  -> {} ({}ms): {}",
                    t.tool,
                    t.elapsed_ms,
                    t.summary
                );
            }
            println!("\n{}", resp.reply);
            if !resp.proposed_actions.is_empty() {
                println!("\nPending Actions Requiring Approval:");
                for a in &resp.proposed_actions {
                    println!("  [{}] {} — {} (approve via `axion ai approve {}`)", a.id, a.title, a.reason, a.id);
                }
            }
            Ok(())
        }
        "actions" => {
            let list: Vec<AiProposedAction> = call(Method::AiListPendingActions)?;
            if list.is_empty() {
                println!("No pending AI action proposals.");
            } else {
                for a in list {
                    println!("{}  [{}] {} — {}", a.id, a.status, a.title, a.reason);
                    for c in &a.changes {
                        println!("    - {c}");
                    }
                }
            }
            Ok(())
        }
        "approve" | "reject" => {
            let approve = sub == "approve";
            let action_id = args
                .get(2)
                .ok_or_else(|| format!("usage: axion ai {sub} <action_id>"))?
                .to_string();
            let out: AiActionOutcome = call(Method::AiResolveAction { action_id, approve })?;
            println!("{}: {}", out.status, out.message);
            Ok(())
        }
        "config" => {
            let mut endpoint: Option<String> = None;
            let mut model: Option<String> = None;
            let mut enabled: Option<bool> = None;
            let mut include_notes: Option<bool> = None;
            let mut think_enabled: Option<bool> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--endpoint" => {
                        endpoint = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--model" => {
                        model = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--enabled" => {
                        enabled = args.get(i + 1).and_then(|s| s.parse().ok());
                        i += 2;
                    }
                    "--include-notes" => {
                        include_notes = args.get(i + 1).and_then(|s| s.parse().ok());
                        i += 2;
                    }
                    "--think" => {
                        think_enabled = args.get(i + 1).and_then(|s| s.parse().ok());
                        i += 2;
                    }
                    other => {
                        return Err(format!("unknown config flag '{other}'"));
                    }
                }
            }
            let st: AiStatusInfo = call(Method::AiConfigure {
                endpoint,
                model,
                enabled,
                include_notes,
                think_enabled,
            })?;
            println!(
                "AI config saved: endpoint={}, model={}, online={}, include_notes={}, think={}",
                st.endpoint, st.default_model, st.online, st.boundary.include_notes, st.think_enabled
            );
            Ok(())
        }
        other => Err(format!(
            "unknown ai subcommand '{other}' (use status|capabilities|resource|ask|actions|approve|reject|config)"
        )),
    }
}

fn print_help() {
    println!(
        "axion — Axion Sensitive Info Vault CLI\n\n\
         Commands:\n  \
           status             Show daemon, vault, peer sync & Flux bridge status\n  \
           list [query]       List items (metadata only)\n  \
           get <id|title>     Print full decrypted item JSON\n  \
           totp <id|title>    Generate live TOTP 2FA code\n  \
           gen [-l N | -p]    Generate password or memorable passphrase\n  \
           health             Run vault security audit\n  \
           sync               Trigger immediate peer + iCloud sync\n  \
           ai <subcommand>    Local Gemma 4 AI assistant (status|capabilities|resource|ask|actions|approve|reject|config)\n  \
           attach <add|list|get|rm>  Manage encrypted document attachments\n  \
           ssh-agent <status|env|install-config>  Built-in SSH agent controls\n  \
           security           Show security posture & audit chain health\n  \
           audit [N]          Show recent tamper-evident audit chain entries\n  \
           import-flux        Import logins from Flux browser vault\n  \
           push-flux          Push Axion logins back to Flux browser vault\n  \
           lock               Lock the vault immediately"
    );
}
