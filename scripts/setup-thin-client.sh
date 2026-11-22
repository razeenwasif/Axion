#!/usr/bin/env bash
# Configure Mac mini as the authoritative Axion vault server and convert this
# MacBook into a zero-local-storage thin client (for both Axion.app and Flux.app).
#
#   scripts/setup-thin-client.sh [ssh-host]     default: mini
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"

HOST="${1:-mini}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

# ── 1. Build & sign locally (DO NOT call install-local.sh / --listen) ────────
IDENTITY="${AXION_SIGN_IDENTITY:-$(security find-identity -v -p codesigning | sed -n 's/.*"\(Apple Development[^"]*\)".*/\1/p' | head -1)}"
if [ -z "$IDENTITY" ]; then
  IDENTITY="$(security find-identity -v -p codesigning | sed -n 's/.*"\(Developer ID Application[^"]*\)".*/\1/p' | head -1)"
fi
if [ -z "$IDENTITY" ]; then
  echo "No signing certificate found; falling back to ad-hoc signature." >&2
  IDENTITY="-"
fi
say "Signing identity: $IDENTITY"

say "Rendering icons"
"$ROOT/design/make-icons.sh"

say "Building LTO-optimized Rust binaries (axiond, axion)"
cargo build --release -p axiond -p axion-cli
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"

AXION_HOME="${AXION_HOME:-$HOME/.axion}"
mkdir -p "$AXION_HOME/bin" "$HOME/.cargo/bin" "$HOME/Library/LaunchAgents"
chmod 700 "$AXION_HOME"

cp "$TARGET_DIR/release/axiond" "$AXION_HOME/bin/.axiond.new"
cp "$TARGET_DIR/release/axion" "$AXION_HOME/bin/.axion.new"
say "Compiling native Touch ID SSH approval helper (axion-touchid)"
swiftc -O "$ROOT/scripts/axion-touchid.swift" -framework AppKit -framework LocalAuthentication -o "$AXION_HOME/bin/.axion-touchid.new"
codesign --force --identifier dev.axion.axiond --sign "$IDENTITY" --timestamp=none "$AXION_HOME/bin/.axiond.new"
codesign --force --identifier dev.axion.cli --sign "$IDENTITY" --timestamp=none "$AXION_HOME/bin/.axion.new"
codesign --force --identifier dev.axion.touchid --sign "$IDENTITY" --timestamp=none "$AXION_HOME/bin/.axion-touchid.new"
mv -f "$AXION_HOME/bin/.axiond.new" "$AXION_HOME/bin/axiond"
mv -f "$AXION_HOME/bin/.axion.new" "$AXION_HOME/bin/axion"
mv -f "$AXION_HOME/bin/.axion-touchid.new" "$AXION_HOME/bin/axion-touchid"
ln -sf "$AXION_HOME/bin/axion" "$HOME/.cargo/bin/axion"

say "Building native macOS Axion.app (with embedded WidgetKit extension)"
(
  cd "$ROOT/apps"
  xcodegen generate >/dev/null
  xcodebuild -project Axion.xcodeproj -scheme AxionMac -configuration Release \
    -derivedDataPath DerivedData ARCHS=arm64 ONLY_ACTIVE_ARCH=YES \
    -allowProvisioningUpdates build >/dev/null
)

APP_BUILT="$ROOT/apps/DerivedData/Build/Products/Release/Axion.app"
codesign -v --deep --strict "$APP_BUILT"
rm -rf /Applications/Axion.app.new
cp -R "$APP_BUILT" /Applications/Axion.app.new
rm -rf /Applications/Axion.app
mv /Applications/Axion.app.new /Applications/Axion.app
xattr -dr com.apple.quarantine /Applications/Axion.app 2>/dev/null || true
say "Installed signed /Applications/Axion.app"

# ── 2. Resolve Tailscale server IP & pre-shred safety checks on Mac mini ─────
MINI_IP="$(ssh -G "$HOST" | awk '/^hostname / {print $2; exit}')"
case "$MINI_IP" in
  100.*)
    ;;
  *)
    die "Resolved host IP '$MINI_IP' for '$HOST' is not a Tailscale CGNAT IP (100.x.x.x)."
    ;;
esac
if ! printf '%s' "$MINI_IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
  die "Invalid Tailscale IPv4 address '$MINI_IP'."
fi
say "Authoritative server: $HOST ($MINI_IP:4747)"

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

say "Verifying authoritative vault & keywrap integrity on $HOST"
MINI_KEYWRAP_SHA="$(ssh "${SSH_OPTS[@]}" "$HOST" "python3 - <<'PY'
import hashlib, json, pathlib, sys

home = pathlib.Path.home() / '.axion'
vault = home / 'vault.bin'
keywrap = home / 'keywrap.json'

if not vault.is_file() or vault.stat().st_size < 16:
    sys.stderr.write('ERROR: Mac mini ~/.axion/vault.bin is missing or empty\n')
    sys.exit(1)

with vault.open('rb') as f:
    magic = f.read(8)
if magic != b'AXIONDB2':
    sys.stderr.write(f'ERROR: Mac mini vault.bin invalid header: {magic!r}\n')
    sys.exit(1)

if not keywrap.is_file():
    sys.stderr.write('ERROR: Mac mini ~/.axion/keywrap.json is missing\n')
    sys.exit(1)

try:
    json.loads(keywrap.read_text())
except Exception as exc:
    sys.stderr.write(f'ERROR: Mac mini keywrap.json invalid JSON: {exc}\n')
    sys.exit(1)

print(hashlib.sha256(keywrap.read_bytes()).hexdigest())
PY
")"

[ -n "$MINI_KEYWRAP_SHA" ] || die "Failed to verify keywrap.json on $HOST"

if [ -f "$AXION_HOME/keywrap.json" ]; then
  LOCAL_KEYWRAP_SHA="$(shasum -a 256 "$AXION_HOME/keywrap.json" | awk '{print $1}')"
  if [ "$LOCAL_KEYWRAP_SHA" != "$MINI_KEYWRAP_SHA" ]; then
    die "keywrap.json SHA-256 mismatch between MacBook ($LOCAL_KEYWRAP_SHA) and $HOST ($MINI_KEYWRAP_SHA). Aborting before touching any files."
  fi
  say "Verified identical Argon2id keywrap.json SHA-256 on both Macs (${MINI_KEYWRAP_SHA:0:12}...)"
else
  say "Local keywrap.json already removed (idempotent re-run); verified $HOST keywrap.json (${MINI_KEYWRAP_SHA:0:12}...)"
fi

say "Creating 0600 pre-migration backup on $HOST (~/.axion/backups/)"
ssh "${SSH_OPTS[@]}" "$HOST" '
  set -eu
  mkdir -p ~/.axion/backups
  chmod 700 ~/.axion/backups
  umask 077
  cp -f ~/.axion/vault.bin ~/.axion/backups/vault-pre-thin-client.bin
  cp -f ~/.axion/keywrap.json ~/.axion/backups/keywrap-pre-thin-client.json
  chmod 600 ~/.axion/backups/vault-pre-thin-client.bin ~/.axion/backups/keywrap-pre-thin-client.json
'

# ── 3. Deploy signed binaries, Axion.app, & source mirror to Mac mini ─────────
say "Preparing directories and copying signed binaries to $HOST"
ssh "${SSH_OPTS[@]}" "$HOST" 'mkdir -p ~/.axion/bin ~/.cargo/bin ~/Library/LaunchAgents ~/Github/Applications/Axion && chmod 700 ~/.axion'

scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axiond" "$HOST:.axion/bin/.axiond.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axion" "$HOST:.axion/bin/.axion.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axion-touchid" "$HOST:.axion/bin/.axion-touchid.new"

say "Installing /Applications/Axion.app on $HOST"
tar -C /Applications -cf - Axion.app | ssh "${SSH_OPTS[@]}" "$HOST" '
  set -eu
  rm -rf /Applications/Axion.app.new
  mkdir -p /Applications/Axion.app.new
  tar -C /Applications/Axion.app.new -xf -
  rm -rf /Applications/Axion.app
  mv /Applications/Axion.app.new/Axion.app /Applications/Axion.app
  rm -rf /Applications/Axion.app.new
  xattr -dr com.apple.quarantine /Applications/Axion.app 2>/dev/null || true
'

say "Mirroring source tree to $HOST:~/Github/Applications/Axion"
rsync -az --delete \
  --exclude 'target/' \
  --exclude 'apps/DerivedData/' \
  --exclude 'apps/Axion.xcodeproj/' \
  --exclude 'apps/AxionKit/.build/' \
  -e "ssh -o BatchMode=yes -o ConnectTimeout=10" \
  "$ROOT/" "$HOST:~/Github/Applications/Axion/"

# ── 4. Configure Mac mini as authoritative Tailscale RPC server ───────────────
STAGE="$AXION_HOME/.mini-stage"
rm -rf "$STAGE"
mkdir -p "$STAGE"
chmod 700 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

scp -q "${SSH_OPTS[@]}" "$HOST:.axion/sync.json" "$STAGE/mini-sync.json" 2>/dev/null || true
scp -q "${SSH_OPTS[@]}" "$HOST:.axion/meta.json" "$STAGE/mini-meta.json" 2>/dev/null || true
chmod 600 "$STAGE"/mini-*.json 2>/dev/null || true

STAGE="$STAGE" AXION_HOME="$AXION_HOME" MINI_IP="$MINI_IP" python3 - <<'PY'
import json
import os
import pathlib
import secrets
import uuid

stage = pathlib.Path(os.environ["STAGE"])
home = pathlib.Path(os.environ["AXION_HOME"])
mini_ip = os.environ["MINI_IP"]

def load_json(path):
    if path.is_file():
        try:
            data = json.loads(path.read_text())
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}

def write_0600(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")

mini_sync_in = load_json(stage / "mini-sync.json")
local_sync_in = load_json(home / "sync.json")
token = (mini_sync_in.get("sync_token") or local_sync_in.get("sync_token") or "").strip()
if len(token) != 64:
    token = secrets.token_hex(32)

mini_sync_out = {
    "listen_addr": f"{mini_ip}:4747",
    "peer_name": None,
    "peer_url": None,
    "remote_url": None,
    "sync_token": token,
}
write_0600(stage / "mini-sync.out.json", mini_sync_out)

mini_meta = load_json(stage / "mini-meta.json")
if not mini_meta:
    mini_meta = load_json(home / "meta.json")

if not mini_meta.get("vault_id"):
    mini_meta["vault_id"] = str(uuid.uuid4())
mini_meta.setdefault("autolock_minutes", 15)
mini_meta.setdefault("clipboard_clear_seconds", 30)
mini_meta.setdefault("icloud_mirror", False)
mini_meta["device_name"] = "Mac mini"
mini_meta["protection"] = "password"
mini_meta["flux_auto_sync"] = False
mini_meta["ssh_agent_enabled"] = True
mini_meta["ssh_agent_touchid"] = False
write_0600(stage / "mini-meta.out.json", mini_meta)

book_sync_out = {
    "remote_url": f"http://{mini_ip}:4747",
    "sync_token": token,
}
write_0600(stage / "book-sync.out.json", book_sync_out)
PY

scp -q "${SSH_OPTS[@]}" "$STAGE/mini-sync.out.json" "$HOST:.axion/.sync.json.new"
scp -q "${SSH_OPTS[@]}" "$STAGE/mini-meta.out.json" "$HOST:.axion/.meta.json.new"

say "Activating authoritative axiond LaunchAgent on $HOST ($MINI_IP:4747)"
ssh "${SSH_OPTS[@]}" "$HOST" "MINI_IP='$MINI_IP' bash -s" <<'EOS'
set -eu
chmod 600 ~/.axion/.meta.json.new ~/.axion/.sync.json.new
mv -f ~/.axion/bin/.axiond.new ~/.axion/bin/axiond
mv -f ~/.axion/bin/.axion.new ~/.axion/bin/axion
mv -f ~/.axion/bin/.axion-touchid.new ~/.axion/bin/axion-touchid
mv -f ~/.axion/.meta.json.new ~/.axion/meta.json
mv -f ~/.axion/.sync.json.new ~/.axion/sync.json
ln -sf "$HOME/.axion/bin/axion" "$HOME/.cargo/bin/axion"

PLIST="$HOME/Library/LaunchAgents/dev.axion.axiond.plist"
cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.axion.axiond</string>
  <key>ProgramArguments</key>
  <array>
    <string>$HOME/.axion/bin/axiond</string>
    <string>--listen</string>
    <string>${MINI_IP}:4747</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$HOME/.axion/axiond.log</string>
  <key>StandardErrorPath</key><string>$HOME/.axion/axiond.log</string>
</dict>
</plist>
PLIST
launchctl bootout "gui/$(id -u)/dev.axion.axiond" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 1.5
~/.axion/bin/axion status
EOS

# ── 5. Convert MacBook into zero-local-storage thin client ────────────────────
say "Stopping local MacBook axiond before shredding local vault state"
launchctl bootout "gui/$(id -u)/dev.axion.axiond" 2>/dev/null || true
pkill -x Axion 2>/dev/null || true

cp "$STAGE/book-sync.out.json" "$AXION_HOME/.sync.json.new"
chmod 600 "$AXION_HOME/.sync.json.new"
mv -f "$AXION_HOME/.sync.json.new" "$AXION_HOME/sync.json"

say "Shredding local Axion & Flux vault/key files and Keychain entries on MacBook"
AXION_HOME="$AXION_HOME" FLUX_VAULT_DIR="$HOME/Library/Application Support/dev.flux.browser/vault" python3 - <<'PY'
import os
import pathlib

def shred(path: pathlib.Path) -> None:
    if not path.exists() or not path.is_file():
        return
    size = max(path.stat().st_size, 4096)
    with path.open("r+b") as f:
        f.seek(0)
        f.write(os.urandom(size))
        f.flush()
        os.fsync(f.fileno())
        f.seek(0)
        f.write(b"\x00" * size)
        f.flush()
        os.fsync(f.fileno())
    path.unlink()

axion_home = pathlib.Path(os.environ["AXION_HOME"])
axion_targets = [
    "vault.bin",
    "keywrap.json",
    "key.bin",
    "sync-envelope.bin",
    "sync-pending.bin",
    "meta.json",
    "audit.jsonl",
    "vault.bin.tmp",
    "vault.bin.bak",
]
for name in axion_targets:
    shred(axion_home / name)
if axion_home.is_dir():
    for entry in axion_home.iterdir():
        if entry.is_file() and (entry.name.endswith(".bin") or entry.name.endswith(".jsonl") or entry.name.endswith(".bin.tmp") or entry.name.endswith(".bin.bak")):
            shred(entry)

flux_dir = pathlib.Path(os.environ["FLUX_VAULT_DIR"])
for name in ("vault.bin", "key.bin", "vault.bin.tmp", "vault.bin.bak", "key.bin.tmp", "key.bin.bak"):
    shred(flux_dir / name)
if flux_dir.is_dir():
    for entry in flux_dir.iterdir():
        if entry.is_file() and (entry.name.endswith(".bin") or entry.name.endswith(".tmp") or entry.name.endswith(".bak")):
            shred(entry)
PY

security delete-generic-password -s dev.axion.vault -a vault-data-key-v1 2>/dev/null || true
security delete-generic-password -s Flux -a vault-key-v1 2>/dev/null || true

say "Installing MacBook zero-local-storage LaunchAgent (--remote http://$MINI_IP:4747)"
PLIST="$HOME/Library/LaunchAgents/dev.axion.axiond.plist"
cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.axion.axiond</string>
  <key>ProgramArguments</key>
  <array>
    <string>$AXION_HOME/bin/axiond</string>
    <string>--remote</string>
    <string>http://$MINI_IP:4747</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$AXION_HOME/axiond.log</string>
  <key>StandardErrorPath</key><string>$AXION_HOME/axiond.log</string>
</dict>
</plist>
PLIST

launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 1.5

say "Verifying MacBook thin-client RPC connection"
"$AXION_HOME/bin/axion" status

say "Relaunching /Applications/Axion.app"
sleep 0.5
open -a /Applications/Axion.app
