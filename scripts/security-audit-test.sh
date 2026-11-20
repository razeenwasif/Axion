#!/usr/bin/env bash
# Axion Pass 2 Security Red-Team & Performance Benchmark Suite
set -euo pipefail

AXION_HOME="${AXION_HOME:-$HOME/.axion}"
LOCAL_IP="$(ifconfig | awk '/inet 100\./ {print $2; exit}')"
MINI_IP="$(ssh -G mini | awk '/^hostname / {print $2; exit}')"

echo "=== 1. File Permissions & AXIONDB2 Format Check ==="
python3 - <<PY
import os, stat, pathlib

home = pathlib.Path("$AXION_HOME")
mode_dir = stat.S_IMODE(os.stat(home).st_mode)
assert mode_dir == 0o700, f"~/.axion mode should be 0700, got {oct(mode_dir)}"

vault = home / "vault.bin"
assert vault.read_bytes().startswith(b"AXIONDB2"), "vault.bin is not AXIONDB2!"
for name in ["vault.bin", "meta.json", "sync.json", "axiond.sock", "audit.jsonl"]:
    p = home / name
    if p.exists():
        m = stat.S_IMODE(os.lstat(p).st_mode)
        assert (m & 0o077) == 0, f"{name} has insecure mode {oct(m)}"

assert not (home / "key.bin").exists(), "MacBook still has plaintext key.bin on disk!"
print("PASS: ~/.axion (0700), all sensitive files (0600), vault.bin=AXIONDB2, key.bin shredded")
PY

echo "=== 2. Tailscale-Only Socket Binding Check ==="
lsof -nP -iTCP:4747 -sTCP:LISTEN || true
ssh -o BatchMode=yes mini 'lsof -nP -iTCP:4747 -sTCP:LISTEN' || true

echo "=== 3. Peer Sync Red-Team Tests (No-Auth, Legacy Bearer, Stale TS, Replay Attack) ==="
python3 - <<PY
import hashlib, hmac, json, os, pathlib, secrets, socket, time

home = pathlib.Path("$AXION_HOME")
token = json.loads((home / "sync.json").read_text())["sync_token"]
host = "$MINI_IP"
port = 4747

def send_raw(req_bytes):
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(req_bytes)
    resp = b""
    while True:
        chunk = s.recv(4096)
        if not chunk: break
        resp += chunk
    s.close()
    return int(resp.split(b" ")[1])

# 3a. Unauthenticated request must fail with 401
code = send_raw(f"GET /v1/health HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
assert code == 401, f"Expected 401 unauth, got {code}"

# 3b. Legacy cleartext Bearer token must fail with 401
code = send_raw(f"GET /v1/health HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n".encode())
assert code == 401, f"Expected 401 legacy bearer, got {code}"

def build_signed(ts, nonce):
    body_hash = hashlib.sha256(b"").hexdigest()
    canonical = f"GET\n/v1/health\n{ts}\n{nonce}\n{body_hash}".encode()
    sig = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
    return (
        f"GET /v1/health HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"X-Axion-Timestamp: {ts}\r\n"
        f"X-Axion-Nonce: {nonce}\r\n"
        f"X-Axion-Signature: {sig}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()

# 3c. Stale timestamp (> 60s skew) must fail with 401
code = send_raw(build_signed(str(int(time.time()) - 180), secrets.token_hex(16)))
assert code == 401, f"Expected 401 stale timestamp, got {code}"

# 3d. Valid HMAC request succeeds (200), exact replay fails (401)!
valid_req = build_signed(str(int(time.time())), secrets.token_hex(16))
assert send_raw(valid_req) == 200, "Expected 200 for valid signed request"
assert send_raw(valid_req) == 401, "Expected 401 for replayed request!"
print("PASS: Red-team peer auth checks (401 unauth, 401 legacy bearer, 401 stale TS, 200 signed, 401 replay)")
PY

echo "=== 4. Persistent Socket & Cached Performance Benchmark (404 items) ==="
ps -o pid,rss,comm -p "$(pgrep -f 'axiond --listen' | head -1)" || true
python3 - <<PY
import os, socket, time

sock = os.path.expanduser("~/.axion/axiond.sock")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sock)

def rpc_keepalive(payload):
    s.sendall(payload)
    buf = b""
    while not buf.endswith(b"\n"):
        buf += s.recv(65536)
    return buf

# Warm cache
rpc_keepalive(b'{"id":1,"method":"list_items","params":{"include_trashed":true}}\n')
rpc_keepalive(b'{"id":2,"method":"health_audit"}\n')

t0 = time.perf_counter()
for i in range(20):
    d = rpc_keepalive(b'{"id":1,"method":"list_items","params":{"include_trashed":true}}\n')
t1 = time.perf_counter()

t2 = time.perf_counter()
for i in range(20):
    h = rpc_keepalive(b'{"id":2,"method":"health_audit"}\n')
t3 = time.perf_counter()
s.close()

print(f"20x list_items (404 items, keep-alive + cached): {(t1-t0)*1000:.2f} ms total ({(t1-t0)*50:.3f} ms/call)")
print(f"20x health_audit (404 items, keep-alive + cached): {(t3-t2)*1000:.2f} ms total ({(t3-t2)*50:.3f} ms/call)")
PY

echo "=== 5. Security Posture & Tamper-Evident Audit Chain ==="
"$AXION_HOME/bin/axion" security
"$AXION_HOME/bin/axion" audit 10
