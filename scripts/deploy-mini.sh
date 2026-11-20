#!/usr/bin/env bash
# Deploy Axion (Axion.app, axiond, axion CLI, and source mirror) to Mac mini
# and pair encrypted bidirectional sync between MacBook and Mac mini.
#
#   scripts/deploy-mini.sh [ssh-host]     default: mini
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"

HOST="${1:-mini}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }

# 1. Build & install locally first so signed artifacts are fresh.
"$ROOT/scripts/install-local.sh"

AXION_HOME="${AXION_HOME:-$HOME/.axion}"
LOCAL_IP="$(ifconfig | awk '/inet 100\./ {print $2; exit}')"
MINI_IP="$(ssh -G "$HOST" | awk '/^hostname / {print $2; exit}')"
if [ -z "$LOCAL_IP" ] || [ -z "$MINI_IP" ]; then
  echo "Could not resolve Tailscale IPs (local='$LOCAL_IP', mini='$MINI_IP')." >&2
  exit 1
fi
say "Pairing Tailscale peers: MacBook ($LOCAL_IP) <-> Mac mini ($MINI_IP)"

# 2. Ensure a single shared 32-byte key.bin + vault_id + sync_token exist locally
#    so both Macs share the identical cryptographic vault identity cleanly.
python3 - <<PY
import json, os, secrets, pathlib

home = pathlib.Path("$AXION_HOME")
home.mkdir(mode=0o700, exist_ok=True)

key_path = home / "key.bin"
if not key_path.exists():
    # Export key from Keychain if present, else generate fresh 32 bytes.
    import subprocess
    res = subprocess.run(
        ["security", "find-generic-password", "-s", "dev.axion.vault", "-a", "vault-data-key-v1", "-w"],
        capture_output=True, text=True
    )
    if res.returncode == 0 and len(res.stdout.strip()) == 64:
        raw = bytes.fromhex(res.stdout.strip())
    else:
        raw = secrets.token_bytes(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)

meta_path = home / "meta.json"
meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
if not meta.get("vault_id"):
    import uuid
    meta["vault_id"] = str(uuid.uuid4())
meta.setdefault("protection", "keychain")
meta.setdefault("autolock_minutes", 15)
meta.setdefault("clipboard_clear_seconds", 30)
meta.setdefault("flux_auto_sync", True)
meta.setdefault("icloud_mirror", True)
meta["device_name"] = meta.get("device_name") or "MacBook"
fd = os.open(meta_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(meta, f, indent=2)

sync_path = home / "sync.json"
sync = json.loads(sync_path.read_text()) if sync_path.exists() else {}
if not sync.get("sync_token"):
    sync["sync_token"] = secrets.token_hex(32)
sync["listen_addr"] = "0.0.0.0:4747"
sync["peer_name"] = "Mac mini"
sync["peer_url"] = f"http://$MINI_IP:4747"
fd = os.open(sync_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(sync, f, indent=2)

# Prepare Mac mini's paired meta.json & sync.json in a temp dir (0600)
mini_dir = home / ".mini-stage"
mini_dir.mkdir(mode=0o700, exist_ok=True)

mini_meta = dict(meta)
mini_meta["device_name"] = "Mac mini"
fd = os.open(mini_dir / "meta.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(mini_meta, f, indent=2)

mini_sync = {
    "listen_addr": "0.0.0.0:4747",
    "peer_name": "MacBook",
    "peer_url": f"http://$LOCAL_IP:4747",
    "sync_token": sync["sync_token"],
}
fd = os.open(mini_dir / "sync.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(mini_sync, f, indent=2)
PY

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

say "Preparing ~/.axion and copying signed binaries to $HOST"
ssh "${SSH_OPTS[@]}" "$HOST" 'mkdir -p ~/.axion/bin ~/.cargo/bin ~/Library/LaunchAgents ~/Github/Applications/Axion && chmod 700 ~/.axion'

scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axiond" "$HOST:.axion/bin/.axiond.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axion" "$HOST:.axion/bin/.axion.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/key.bin" "$HOST:.axion/.key.bin.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/.mini-stage/meta.json" "$HOST:.axion/.meta.json.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/.mini-stage/sync.json" "$HOST:.axion/.sync.json.new"
rm -rf "$AXION_HOME/.mini-stage"

say "Installing /Applications/Axion.app on $HOST"
tar -C /Applications -cf - Axion.app | ssh "${SSH_OPTS[@]}" "$HOST" '
  rm -rf /Applications/Axion.app.new
  mkdir -p /Applications/Axion.app.new
  tar -C /Applications/Axion.app.new -xf -
  rm -rf /Applications/Axion.app
  mv /Applications/Axion.app.new/Axion.app /Applications/Axion.app
  rm -rf /Applications/Axion.app.new
  xattr -dr com.apple.quarantine /Applications/Axion.app 2>/dev/null || true
'

say "Mirroring source folder to $HOST:~/Github/Applications/Axion"
rsync -az --delete \
  --exclude 'target/' \
  --exclude 'apps/DerivedData/' \
  --exclude 'apps/Axion.xcodeproj/' \
  --exclude 'apps/AxionKit/.build/' \
  -e "ssh -o BatchMode=yes -o ConnectTimeout=10" \
  "$ROOT/" "$HOST:~/Github/Applications/Axion/"

say "Activating paired axiond LaunchAgent on $HOST"
ssh "${SSH_OPTS[@]}" "$HOST" '
  set -eu
  chmod 600 ~/.axion/.key.bin.new ~/.axion/.meta.json.new ~/.axion/.sync.json.new
  mv -f ~/.axion/bin/.axiond.new ~/.axion/bin/axiond
  mv -f ~/.axion/bin/.axion.new ~/.axion/bin/axion
  mv -f ~/.axion/.key.bin.new ~/.axion/key.bin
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
    <string>0.0.0.0:4747</string>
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
'

say "Restarting local axiond to pick up paired peer configuration"
launchctl bootout "gui/$(id -u)/dev.axion.axiond" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.axion.axiond.plist"
sleep 2

say "Verifying live encrypted sync (MacBook <-> Mac mini)"
"$AXION_HOME/bin/axion" sync
echo "--- Local (MacBook) ---"
"$AXION_HOME/bin/axion" status
echo "--- Remote ($HOST / Mac mini) ---"
ssh "${SSH_OPTS[@]}" "$HOST" '~/.axion/bin/axion status'
