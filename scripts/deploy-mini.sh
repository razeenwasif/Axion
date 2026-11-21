#!/usr/bin/env bash
# Deploy hardened Axion (Axion.app, axiond, axion CLI, and source mirror) to Mac mini,
# bind both daemons strictly to their Tailscale IPs with HMAC-SHA256 peer auth,
# migrate MacBook's vault key into macOS Keychain (shredding key.bin), and verify live sync.
#
#   scripts/deploy-mini.sh [ssh-host]     default: mini
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"

HOST="${1:-mini}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }

# 1. Build & install locally first so signed LTO artifacts are fresh.
"$ROOT/scripts/install-local.sh"

AXION_HOME="${AXION_HOME:-$HOME/.axion}"
LOCAL_IP="$(ifconfig | awk '/inet 100\./ {print $2; exit}')"
MINI_IP="$(ssh -G "$HOST" | awk '/^hostname / {print $2; exit}')"
if [ -z "$LOCAL_IP" ] || [ -z "$MINI_IP" ]; then
  echo "Could not resolve Tailscale IPs (local='$LOCAL_IP', mini='$MINI_IP')." >&2
  exit 1
fi
say "Pairing Tailscale-only peers: MacBook ($LOCAL_IP:4747) <-> Mac mini ($MINI_IP:4747)"

# 2. Prepare paired configs safely (reads key from Keychain OR key.bin; never leaves
#    an extra plaintext key file on MacBook after staging).
STAGE="$AXION_HOME/.mini-stage"
rm -rf "$STAGE"
mkdir -p "$STAGE"
chmod 700 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

python3 - <<PY
import json, os, secrets, pathlib, shutil, subprocess, uuid

home = pathlib.Path("$AXION_HOME")
stage = pathlib.Path("$STAGE")

# Obtain key material safely:
# - In master-password mode (`keywrap.json` present), NEVER mint or touch `key.bin`;
#   deploy the Argon2id-wrapped `keywrap.json` directly so zero plaintext keys exist on disk.
# - Otherwise, prefer macOS Keychain first, then `key.bin`, minting a fresh key only if `vault.bin` doesn't exist.
password_mode = (home / "keywrap.json").exists()
if password_mode:
    shutil.copy2(home / "keywrap.json", stage / "keywrap.json")
    os.chmod(stage / "keywrap.json", 0o600)
else:
    raw_key = None
    res = subprocess.run(
        ["security", "find-generic-password", "-s", "dev.axion.vault", "-a", "vault-data-key-v1", "-w"],
        capture_output=True, text=True
    )
    if res.returncode == 0 and len(res.stdout.strip()) == 64:
        raw_key = bytes.fromhex(res.stdout.strip())
    elif (home / "key.bin").exists():
        b = (home / "key.bin").read_bytes()
        raw_key = b if len(b) == 32 else bytes.fromhex(b.decode().strip())
    elif not (home / "vault.bin").exists():
        raw_key = secrets.token_bytes(32)
        fd = os.open(home / "key.bin", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw_key)
    else:
        raise SystemExit("ERROR: vault.bin exists but neither keywrap.json, Keychain key, nor key.bin was found!")

    # Write transient 0600 staged key solely for scp to Mac mini (removed by EXIT trap).
    fd = os.open(stage / "key.bin", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw_key)

meta_path = home / "meta.json"
meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
if not meta.get("vault_id"):
    meta["vault_id"] = str(uuid.uuid4())
meta.setdefault("protection", "keychain")
meta.setdefault("autolock_minutes", 15)
meta.setdefault("clipboard_clear_seconds", 30)
meta.setdefault("flux_auto_sync", True)
meta.setdefault("icloud_mirror", False)
meta["device_name"] = meta.get("device_name") or "MacBook"
fd = os.open(meta_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(meta, f, indent=2)

sync_path = home / "sync.json"
sync = json.loads(sync_path.read_text()) if sync_path.exists() else {}
if not sync.get("sync_token"):
    sync["sync_token"] = secrets.token_hex(32)
sync["listen_addr"] = "$LOCAL_IP:4747"
sync["peer_name"] = "Mac mini"
sync["peer_url"] = "http://$MINI_IP:4747"
fd = os.open(sync_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(sync, f, indent=2)

mini_meta = dict(meta)
mini_meta["device_name"] = "Mac mini"
fd = os.open(stage / "meta.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(mini_meta, f, indent=2)

mini_sync = {
    "listen_addr": "$MINI_IP:4747",
    "peer_name": "MacBook",
    "peer_url": "http://$LOCAL_IP:4747",
    "sync_token": sync["sync_token"],
}
fd = os.open(stage / "sync.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(mini_sync, f, indent=2)
PY

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

say "Preparing ~/.axion and copying signed binaries to $HOST"
ssh "${SSH_OPTS[@]}" "$HOST" 'mkdir -p ~/.axion/bin ~/.cargo/bin ~/Library/LaunchAgents ~/Github/Applications/Axion && chmod 700 ~/.axion'

scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axiond" "$HOST:.axion/bin/.axiond.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axion" "$HOST:.axion/bin/.axion.new"
scp -q "${SSH_OPTS[@]}" "$AXION_HOME/bin/axion-touchid" "$HOST:.axion/bin/.axion-touchid.new"
if [ -f "$STAGE/keywrap.json" ]; then
  scp -q "${SSH_OPTS[@]}" "$STAGE/keywrap.json" "$HOST:.axion/.keywrap.json.new"
elif [ -f "$STAGE/key.bin" ]; then
  scp -q "${SSH_OPTS[@]}" "$STAGE/key.bin" "$HOST:.axion/.key.bin.new"
fi
scp -q "${SSH_OPTS[@]}" "$STAGE/meta.json" "$HOST:.axion/.meta.json.new"
scp -q "${SSH_OPTS[@]}" "$STAGE/sync.json" "$HOST:.axion/.sync.json.new"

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

say "Activating Tailscale-bound hardened axiond LaunchAgent on $HOST ($MINI_IP:4747)"
ssh "${SSH_OPTS[@]}" "$HOST" "
  set -eu
  chmod 600 ~/.axion/.meta.json.new ~/.axion/.sync.json.new
  mv -f ~/.axion/bin/.axiond.new ~/.axion/bin/axiond
  mv -f ~/.axion/bin/.axion.new ~/.axion/bin/axion
  mv -f ~/.axion/bin/.axion-touchid.new ~/.axion/bin/axion-touchid
  if [ -f ~/.axion/.keywrap.json.new ]; then
    chmod 600 ~/.axion/.keywrap.json.new
    mv -f ~/.axion/.keywrap.json.new ~/.axion/keywrap.json
    rm -f ~/.axion/key.bin
  elif [ -f ~/.axion/.key.bin.new ]; then
    chmod 600 ~/.axion/.key.bin.new
    mv -f ~/.axion/.key.bin.new ~/.axion/key.bin
  fi
  mv -f ~/.axion/.meta.json.new ~/.axion/meta.json
  mv -f ~/.axion/.sync.json.new ~/.axion/sync.json
  ln -sf \"\$HOME/.axion/bin/axion\" \"\$HOME/.cargo/bin/axion\"

  PLIST=\"\$HOME/Library/LaunchAgents/dev.axion.axiond.plist\"
  cat > \"\$PLIST\" <<PLIST
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
  <key>Label</key><string>dev.axion.axiond</string>
  <key>ProgramArguments</key>
  <array>
    <string>\$HOME/.axion/bin/axiond</string>
    <string>--listen</string>
    <string>$MINI_IP:4747</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>\$HOME/.axion/axiond.log</string>
  <key>StandardErrorPath</key><string>\$HOME/.axion/axiond.log</string>
</dict>
</plist>
PLIST
  launchctl bootout \"gui/\$(id -u)/dev.axion.axiond\" 2>/dev/null || true
  launchctl bootstrap \"gui/\$(id -u)\" \"\$PLIST\"
"

say "Restarting local axiond ($LOCAL_IP:4747)"
launchctl bootout "gui/$(id -u)/dev.axion.axiond" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.axion.axiond.plist"
sleep 2

say "Migrating MacBook vault key to macOS Keychain & shredding plaintext key.bin"
"$AXION_HOME/bin/axion" migrate-keychain || true

say "Verifying HMAC-signed encrypted sync (MacBook <-> Mac mini)"
"$AXION_HOME/bin/axion" sync
echo "--- Local (MacBook) ---"
"$AXION_HOME/bin/axion" status
"$AXION_HOME/bin/axion" security
echo "--- Remote ($HOST / Mac mini) ---"
ssh "${SSH_OPTS[@]}" "$HOST" '~/.axion/bin/axion status && ~/.axion/bin/axion security'
