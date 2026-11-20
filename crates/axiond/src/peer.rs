//! Authenticated E2E encrypted peer sync server & client (Mac mini <-> MacBook)
//! plus optional encrypted iCloud Drive mirror.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axion_proto::SyncResult;
use axion_vault::sync::{peek_envelope_header, MergeStats};
use axion_vault::unix_ms;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::state::{icloud_sync_path, write_secret_atomic, DaemonState};

const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Serialize, Deserialize)]
struct PeerHealth {
    device: String,
    vault_id: String,
    digest: String,
    updated_ms: u64,
}

/// Constant-time comparison of bearer secrets by hashing both to 32-byte SHA-256 digests.
fn token_matches(expected: &str, provided: &str) -> bool {
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn spawn_peer_server(state: Arc<DaemonState>) {
    let listen = state.peer.read().listen_addr.clone();
    let Some(addr) = listen.filter(|s| !s.trim().is_empty()) else {
        return;
    };
    thread::spawn(move || {
        let listener = match TcpListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("axiond: peer listener bind {addr} failed: {e}");
                return;
            }
        };
        eprintln!("axiond: peer sync listening on {addr}");
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&state);
            thread::spawn(move || handle_http_conn(st, stream));
        }
    });
}

fn handle_http_conn(state: Arc<DaemonState>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len: usize = 0;
    let mut auth_header = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            } else if key == "authorization" {
                auth_header = val.to_string();
            }
        }
    }

    let expected = state.peer.read().sync_token.clone();
    let provided = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .unwrap_or("");
    if !token_matches(&expected, provided) {
        send_http(&mut stream, 401, "application/json", br#"{"error":"unauthorized"}"#);
        return;
    }

    if content_len > MAX_BODY_BYTES {
        send_http(&mut stream, 413, "application/json", br#"{"error":"payload too large"}"#);
        return;
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        send_http(&mut stream, 400, "application/json", br#"{"error":"truncated body"}"#);
        return;
    }

    match (method, path) {
        ("GET", "/v1/health") => {
            let meta = state.meta.read().clone();
            let h = PeerHealth {
                device: meta.device_name,
                vault_id: meta.vault_id,
                digest: state.cached_digest.read().clone(),
                updated_ms: unix_ms(),
            };
            let json = serde_json::to_vec(&h).unwrap_or_default();
            send_http(&mut stream, 200, "application/json", &json);
        }
        ("GET", "/v1/envelope") => match state.current_envelope() {
            Ok(env) => send_http(&mut stream, 200, "application/octet-stream", &env),
            Err(e) => {
                let msg = serde_json::json!({ "error": e }).to_string();
                send_http(&mut stream, 404, "application/json", msg.as_bytes());
            }
        },
        ("POST", "/v1/envelope") => match state.ingest_envelope(&body) {
            Ok(stats) => {
                let resp = serde_json::json!({
                    "ok": true,
                    "stats": stats,
                    "digest": state.cached_digest.read().clone(),
                })
                .to_string();
                send_http(&mut stream, 200, "application/json", resp.as_bytes());
            }
            Err(e) => {
                let msg = serde_json::json!({ "error": e }).to_string();
                send_http(&mut stream, 400, "application/json", msg.as_bytes());
            }
        },
        _ => send_http(&mut stream, 404, "application/json", br#"{"error":"not found"}"#),
    }
}

fn send_http(stream: &mut TcpStream, code: u16, content_type: &str, body: &[u8]) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// Minimal HTTP/1.1 client over raw TCP (for Tailscale/LAN peer URLs like `http://100.97.247.34:4747`).
fn http_request(
    base_url: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let host_port = base_url
        .trim()
        .strip_prefix("http://")
        .or_else(|| base_url.trim().strip_prefix("https://"))
        .unwrap_or(base_url.trim())
        .trim_end_matches('/');

    let mut addrs = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host_port}: {e}"))?;
    let addr = addrs
        .next()
        .ok_or_else(|| format!("no address for {host_port}"))?;

    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(4)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let payload = body.unwrap_or(&[]);
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if !payload.is_empty() {
        stream.write_all(payload).map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| e.to_string())?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed peer response: {status_line}"))?;

    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().ok();
            }
        }
    }

    let mut resp_body = Vec::new();
    if let Some(len) = content_len {
        if len > MAX_BODY_BYTES {
            return Err("peer response too large".into());
        }
        resp_body.resize(len, 0);
        reader.read_exact(&mut resp_body).map_err(|e| e.to_string())?;
    } else {
        reader
            .take(MAX_BODY_BYTES as u64)
            .read_to_end(&mut resp_body)
            .map_err(|e| e.to_string())?;
    }
    Ok((code, resp_body))
}

/// Run a full pull-merge-push sync cycle against the configured peer AND optional iCloud mirror.
pub fn sync_now(state: &DaemonState) -> Result<SyncResult, String> {
    let mut pulled = MergeStats::default();
    let mut pushed = false;
    let mut icloud_synced = false;
    let mut peer_online = false;

    // 1. Optional encrypted iCloud Drive mirror (pull -> merge -> push if digest differs).
    if state.meta.read().icloud_mirror {
        if let Some(path) = icloud_sync_path() {
            if let Ok(remote_blob) = fs::read(&path) {
                if let Ok(hdr) = peek_envelope_header(&remote_blob) {
                    let local_digest = state.cached_digest.read().clone();
                    if hdr.digest != local_digest {
                        if let Ok(stats) = state.ingest_envelope(&remote_blob) {
                            pulled.added += stats.added;
                            pulled.updated += stats.updated;
                            pulled.deleted += stats.deleted;
                        }
                    }
                }
            }
            if let Ok(env) = state.current_envelope() {
                let local_digest = state.cached_digest.read().clone();
                let need_write = fs::read(&path)
                    .ok()
                    .and_then(|b| peek_envelope_header(&b).ok())
                    .map(|h| h.digest != local_digest)
                    .unwrap_or(true);
                if need_write {
                    if write_secret_atomic(&path, &env).is_ok() {
                        icloud_synced = true;
                    }
                } else {
                    icloud_synced = true;
                }
            }
        }
    }

    // 2. Direct Mac mini <-> MacBook peer sync over Tailscale/LAN.
    let peer = state.peer.read().clone();
    if let Some(peer_url) = peer.peer_url.filter(|s| !s.trim().is_empty()) {
        match http_request(&peer_url, &peer.sync_token, "GET", "/v1/health", None) {
            Ok((200, body)) => {
                peer_online = true;
                let health: PeerHealth = serde_json::from_slice(&body)
                    .map_err(|e| format!("bad peer health JSON: {e}"))?;
                let local_digest = state.cached_digest.read().clone();

                // Pull if remote digest differs and is non-empty.
                if !health.digest.is_empty() && health.digest != local_digest {
                    if let Ok((200, env)) =
                        http_request(&peer_url, &peer.sync_token, "GET", "/v1/envelope", None)
                    {
                        let stats = state.ingest_envelope(&env)?;
                        pulled.added += stats.added;
                        pulled.updated += stats.updated;
                        pulled.deleted += stats.deleted;
                    }
                }

                // Push if our post-merge digest differs from remote's.
                let post_digest = state.cached_digest.read().clone();
                if !post_digest.is_empty() && post_digest != health.digest {
                    if let Ok(env) = state.current_envelope() {
                        let (code, resp) = http_request(
                            &peer_url,
                            &peer.sync_token,
                            "POST",
                            "/v1/envelope",
                            Some(&env),
                        )?;
                        if code != 200 {
                            let err = String::from_utf8_lossy(&resp).to_string();
                            let mut rt = state.sync_rt.write();
                            rt.peer_online = true;
                            rt.last_error = Some(format!("peer push failed ({code}): {err}"));
                            return Err(format!("peer push failed ({code}): {err}"));
                        }
                        pushed = true;
                    }
                }

                let mut rt = state.sync_rt.write();
                rt.peer_online = true;
                rt.remote_digest = Some(state.cached_digest.read().clone());
                rt.last_sync_ms = Some(unix_ms());
                rt.last_error = None;
            }
            Ok((code, body)) => {
                let err = format!(
                    "peer returned HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                );
                let mut rt = state.sync_rt.write();
                rt.peer_online = false;
                rt.last_error = Some(err.clone());
                return Err(err);
            }
            Err(e) => {
                let mut rt = state.sync_rt.write();
                rt.peer_online = false;
                rt.last_error = Some(e.clone());
                if !icloud_synced {
                    return Err(format!("Peer unreachable: {e}"));
                }
            }
        }
    }

    Ok(SyncResult {
        pulled,
        pushed,
        icloud_synced,
        peer_online,
        digest: state.cached_digest.read().clone(),
        timestamp_ms: unix_ms(),
    })
}

/// Background worker: auto-lock watchdog + periodic peer sync + immediate push on local edits.
pub fn spawn_background_workers(state: Arc<DaemonState>) {
    thread::spawn(move || {
        let mut last_dirty = state.dirty_gen.load(Ordering::Relaxed);
        let mut ticks: u64 = 0;

        // Initial sync shortly after boot so both Macs converge immediately.
        thread::sleep(Duration::from_secs(2));
        let _ = sync_now(&state);

        loop {
            thread::sleep(Duration::from_secs(1));
            ticks += 1;

            // Idle auto-lock check every 5s.
            if ticks % 5 == 0 {
                let _ = state.maybe_autolock();
            }

            // Immediate push when local vault changed.
            let cur_dirty = state.dirty_gen.load(Ordering::Relaxed);
            if cur_dirty != last_dirty {
                last_dirty = cur_dirty;
                let _ = sync_now(&state);
                continue;
            }

            // Periodic sync heartbeat every 15 seconds.
            if ticks % 15 == 0 {
                let has_peer = state
                    .peer
                    .read()
                    .peer_url
                    .as_ref()
                    .is_some_and(|u| !u.trim().is_empty());
                let has_icloud = state.meta.read().icloud_mirror;
                if has_peer || has_icloud {
                    let _ = sync_now(&state);
                }
            }
        }
    });
}
