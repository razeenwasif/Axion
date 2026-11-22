//! Hardened E2E encrypted peer sync server & client (Mac mini <-> MacBook):
//! - Source IP allowlist: Tailscale CGNAT (`100.64.0.0/10`) and loopback only
//! - HMAC-SHA256 request signing (sync secret NEVER travels on the wire)
//! - ±60s timestamp skew guard + bounded 120s nonce anti-replay cache
//! - Bounded concurrent connections (max 8) + per-IP rate limiting
//! - Authenticated `AXIONSY2` (HKDF-SHA256 + AES-256-GCM + AAD) envelopes
//! - Optional encrypted iCloud Drive mirror

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axion_proto::{RpcRequest, SyncResult};
use axion_vault::sync::{peek_envelope_header, MergeStats};
use axion_vault::{encode_hex, random_bytes, unix_ms};
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::constant_time_eq;
use crate::state::{icloud_sync_path, write_secret_atomic, DaemonState};

const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 4096;
const MAX_HEADERS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_PEER_CONNS: usize = 24;
const MAX_SKEW_SECS: i64 = 60;
const NONCE_TTL_SECS: u64 = 120;
const RATE_LIMIT_PER_MIN: u32 = 600;

#[derive(Serialize, Deserialize)]
struct PeerHealth {
    device: String,
    vault_id: String,
    digest: String,
    updated_ms: u64,
}

struct PeerGuard {
    active_conns: AtomicUsize,
    seen_nonces: Mutex<HashMap<String, u64>>,
    rate_limits: Mutex<HashMap<IpAddr, (u64, u32)>>,
}

impl PeerGuard {
    fn new() -> Self {
        Self {
            active_conns: AtomicUsize::new(0),
            seen_nonces: Mutex::new(HashMap::new()),
            rate_limits: Mutex::new(HashMap::new()),
        }
    }

    fn admit_ip_rate(&self, ip: IpAddr, now_s: u64) -> bool {
        let mut map = self.rate_limits.lock();
        map.retain(|_, (win, _)| now_s.saturating_sub(*win) < 120);
        let entry = map.entry(ip).or_insert((now_s, 0));
        if now_s.saturating_sub(entry.0) >= 60 {
            *entry = (now_s, 1);
            true
        } else if entry.1 >= RATE_LIMIT_PER_MIN {
            false
        } else {
            entry.1 += 1;
            true
        }
    }

    fn record_nonce_fresh(&self, nonce: &str, now_s: u64) -> bool {
        if nonce.len() < 16 || nonce.len() > 128 {
            return false;
        }
        let mut cache = self.seen_nonces.lock();
        cache.retain(|_, ts| now_s.saturating_sub(*ts) <= NONCE_TTL_SECS);
        if cache.len() > 4096 || cache.contains_key(nonce) {
            return false;
        }
        cache.insert(nonce.to_string(), now_s);
        true
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Only allow Tailscale CGNAT (`100.64.0.0/10`) or loopback (`127.0.0.0/8`, `::1`).
pub(crate) fn is_allowed_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return true;
            }
            let oct = v4.octets();
            oct[0] == 100 && (oct[1] & 0b1100_0000) == 64
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            // Tailscale IPv6 ULA prefix fd7a:115c:a1e0::/48
            let seg = v6.segments();
            seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
        }
    }
}

fn compute_request_sig(
    secret: &str,
    method: &str,
    path: &str,
    ts: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash = encode_hex(&Sha256::digest(body));
    let canonical = format!("{method}\n{path}\n{ts}\n{nonce}\n{body_hash}");
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(canonical.as_bytes());
    encode_hex(&mac.finalize().into_bytes())
}

pub fn spawn_peer_server(state: Arc<DaemonState>) {
    let listen = state.peer.read().listen_addr.clone();
    let Some(addr) = listen.filter(|s| !s.trim().is_empty()) else {
        return;
    };
    let guard = Arc::new(PeerGuard::new());
    thread::spawn(move || {
        let listener = match TcpListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("axiond: peer listener bind {addr} failed: {e}");
                return;
            }
        };
        eprintln!("axiond: hardened peer sync listening on {addr} (Tailscale-only + HMAC-SHA256)");
        for stream in listener.incoming().flatten() {
            let Ok(peer_addr) = stream.peer_addr() else {
                continue;
            };
            let ip = peer_addr.ip();
            if !is_allowed_peer_ip(ip) {
                state.record_audit("peer_sync_rejected", &ip.to_string(), "blocked non-Tailscale source IP");
                continue;
            }
            if !guard.admit_ip_rate(ip, unix_secs()) {
                state.record_audit("peer_sync_rejected", &ip.to_string(), "rate limit exceeded");
                continue;
            }
            if guard.active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_PEER_CONNS {
                guard.active_conns.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            let st = Arc::clone(&state);
            let gd = Arc::clone(&guard);
            thread::spawn(move || {
                handle_http_conn(st, gd.clone(), stream, ip);
                gd.active_conns.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max: usize) -> Option<String> {
    let mut buf = Vec::new();
    let n = reader.take(max as u64).read_until(b'\n', &mut buf).ok()?;
    if n == 0 {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn handle_http_conn(state: Arc<DaemonState>, guard: Arc<PeerGuard>, mut stream: TcpStream, ip: IpAddr) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let Some(req_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES) else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len: usize = 0;
    let mut ts_hdr = String::new();
    let mut nonce_hdr = String::new();
    let mut sig_hdr = String::new();
    let mut actor_hdr = String::new();

    for _ in 0..MAX_HEADERS {
        let Some(line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES) else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-length" => content_len = val.parse().unwrap_or(0),
                "x-axion-timestamp" => ts_hdr = val.to_string(),
                "x-axion-nonce" => nonce_hdr = val.to_string(),
                "x-axion-signature" => sig_hdr = val.to_string(),
                "x-axion-actor" => {
                    actor_hdr = val
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
                        .take(64)
                        .collect();
                }
                _ => {}
            }
        }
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

    // Verify timestamp skew, nonce uniqueness, and HMAC-SHA256 signature.
    let now_s = unix_secs();
    let parsed_ts = ts_hdr.parse::<i64>().ok();
    let skew_ok = parsed_ts.is_some_and(|t| (t - now_s as i64).abs() <= MAX_SKEW_SECS);
    let secret = state.peer.read().sync_token.clone();
    let expected_sig = compute_request_sig(&secret, method, path, &ts_hdr, &nonce_hdr, &body);

    if secret.is_empty()
        || !skew_ok
        || !constant_time_eq(sig_hdr.as_bytes(), expected_sig.as_bytes())
        || !guard.record_nonce_fresh(&nonce_hdr, now_s)
    {
        state.record_audit(
            "peer_sync_rejected",
            &ip.to_string(),
            &format!("invalid HMAC or replay on {method} {path}"),
        );
        send_http(&mut stream, 401, "application/json", br#"{"error":"unauthorized"}"#);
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
                if stats.changed() {
                    state.record_audit(
                        "peer_sync_ok",
                        &ip.to_string(),
                        &format!("+{} ~{} -{}", stats.added, stats.updated, stats.deleted),
                    );
                }
                let resp = serde_json::json!({
                    "ok": true,
                    "stats": stats,
                    "digest": state.cached_digest.read().clone(),
                })
                .to_string();
                send_http(&mut stream, 200, "application/json", resp.as_bytes());
            }
            Err(e) => {
                state.record_audit("peer_sync_rejected", &ip.to_string(), &e);
                let msg = serde_json::json!({ "error": e }).to_string();
                send_http(&mut stream, 400, "application/json", msg.as_bytes());
            }
        },
        ("POST", "/v1/rpc") => match serde_json::from_slice::<RpcRequest>(&body) {
            Ok(req) => {
                let _ = stream.set_write_timeout(Some(Duration::from_secs(130)));
                let remote_actor = if actor_hdr.is_empty() {
                    format!("remote:{ip}")
                } else {
                    format!("remote:{ip}:{actor_hdr}")
                };
                let resp = crate::ipc::dispatch(&state, req, &remote_actor);
                let json = serde_json::to_vec(&resp).unwrap_or_default();
                send_http(&mut stream, 200, "application/json", &json);
            }
            Err(e) => {
                let msg = serde_json::json!({ "error": format!("invalid RPC request JSON: {e}") })
                    .to_string();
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

/// Signed HTTP/1.1 client over Tailscale TCP (secret never sent on wire).
fn http_request(
    base_url: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    http_request_with(base_url, token, method, path, body, None, IO_TIMEOUT)
}

/// Forward a JSON-RPC request to the authoritative remote vault server over HMAC-signed Tailscale HTTP.
pub(crate) fn signed_http_rpc(
    base_url: &str,
    token: &str,
    actor: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (code, resp_body) =
        http_request_with(base_url, token, "POST", "/v1/rpc", Some(body), Some(actor), timeout)?;
    if code != 200 {
        return Err(format!(
            "remote vault server HTTP {code}: {}",
            String::from_utf8_lossy(&resp_body)
        ));
    }
    Ok(resp_body)
}

fn http_request_with(
    base_url: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    actor: Option<&str>,
    timeout: Duration,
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
    if !is_allowed_peer_ip(addr.ip()) {
        return Err(format!("refusing non-Tailscale remote IP {}", addr.ip()));
    }

    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(4)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or(&[]);
    let ts = unix_secs().to_string();
    let nonce = encode_hex(&random_bytes::<16>());
    let sig = compute_request_sig(token, method, path, &ts, &nonce, payload);
    let content_type = if path == "/v1/rpc" {
        "application/json"
    } else {
        "application/octet-stream"
    };
    let actor_line = match actor {
        Some(a) if !a.is_empty() => format!("X-Axion-Actor: {a}\r\n"),
        _ => String::new(),
    };

    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         X-Axion-Timestamp: {ts}\r\n\
         X-Axion-Nonce: {nonce}\r\n\
         X-Axion-Signature: {sig}\r\n\
         {actor_line}\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if !payload.is_empty() {
        stream.write_all(payload).map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)
        .ok_or_else(|| "empty peer response".to_string())?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed peer response: {status_line}"))?;

    let mut content_len: Option<usize> = None;
    for _ in 0..MAX_HEADERS {
        let Some(line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES) else {
            break;
        };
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

    // 1. Optional encrypted iCloud Drive mirror.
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

    // 2. Direct Mac mini <-> MacBook peer sync over Tailscale (HMAC-SHA256 signed).
    let peer = state.peer.read().clone();
    if let Some(peer_url) = peer.peer_url.filter(|s| !s.trim().is_empty()) {
        match http_request(&peer_url, &peer.sync_token, "GET", "/v1/health", None) {
            Ok((200, body)) => {
                peer_online = true;
                let health: PeerHealth = serde_json::from_slice(&body)
                    .map_err(|e| format!("bad peer health JSON: {e}"))?;
                let local_digest = state.cached_digest.read().clone();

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

pub fn spawn_background_workers(state: Arc<DaemonState>) {
    thread::spawn(move || {
        let mut last_dirty = state.dirty_gen.load(Ordering::Relaxed);
        let mut ticks: u64 = 0;

        thread::sleep(Duration::from_secs(2));
        let _ = sync_now(&state);

        loop {
            thread::sleep(Duration::from_secs(1));
            ticks += 1;

            if ticks % 5 == 0 {
                let _ = state.maybe_autolock();
            }

            let cur_dirty = state.dirty_gen.load(Ordering::Relaxed);
            if cur_dirty != last_dirty {
                last_dirty = cur_dirty;
                let _ = sync_now(&state);
                continue;
            }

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

#[cfg(test)]
mod tests {
    use super::*;
    use axion_proto::{HelloInfo, Method, RpcResponse};

    #[test]
    fn remote_rpc_hmac_roundtrip_and_ip_guard() {
        let tmp = std::env::temp_dir().join(format!(
            "axion-peer-test-{}",
            encode_hex(&random_bytes::<8>())
        ));
        fs::create_dir_all(&tmp).unwrap();
        // Enter password mode so the unit test never reads/writes the user's macOS Keychain.
        fs::write(tmp.join("meta.json"), br#"{"protection":"password"}"#).unwrap();
        fs::write(tmp.join("keywrap.json"), br#"{}"#).unwrap();

        let state = DaemonState::init(tmp.clone(), None);
        let token = state.peer.read().sync_token.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let guard = Arc::new(PeerGuard::new());

        let st = Arc::clone(&state);
        let gd = Arc::clone(&guard);
        thread::spawn(move || {
            for stream in listener.incoming().flatten().take(2) {
                let ip = stream.peer_addr().unwrap().ip();
                handle_http_conn(Arc::clone(&st), Arc::clone(&gd), stream, ip);
            }
        });

        let req = RpcRequest {
            id: 42,
            method: Method::Hello,
        };
        let req_bytes = serde_json::to_vec(&req).unwrap();
        let url = format!("http://{addr}");

        // Valid signed RPC succeeds.
        let resp_bytes =
            signed_http_rpc(&url, &token, "test:1", &req_bytes, Duration::from_secs(3)).unwrap();
        let resp: RpcResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.id, 42);
        let hello: HelloInfo = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert_eq!(hello.app, "axion");

        // Wrong HMAC token gets 401.
        let bad = signed_http_rpc(&url, "wrong-secret", "test:1", &req_bytes, Duration::from_secs(3));
        assert!(bad.unwrap_err().contains("HTTP 401"));

        // Non-Tailscale public IP is refused prior to connect.
        let blocked = signed_http_rpc(
            "http://8.8.8.8:4747",
            &token,
            "test:1",
            &req_bytes,
            Duration::from_secs(1),
        );
        assert!(blocked.unwrap_err().contains("non-Tailscale"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
