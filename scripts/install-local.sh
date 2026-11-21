#!/usr/bin/env bash
# Build Axion (axiond daemon, axion CLI, and native macOS Axion.app),
# sign with a stable Apple certificate, install to /Applications/Axion.app,
# bind peer sync strictly to Tailscale IP, and start the LaunchAgent.
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }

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

# Atomic replace so macOS code-signature cache never kills a swapped binary.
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

say "Building native macOS Axion.app"
(
  cd "$ROOT/apps"
  xcodegen generate >/dev/null
  xcodebuild -project Axion.xcodeproj -scheme AxionMac -configuration Release \
    -derivedDataPath DerivedData ARCHS=arm64 ONLY_ACTIVE_ARCH=YES \
    CODE_SIGN_IDENTITY="$IDENTITY" build >/dev/null
)

APP_BUILT="$ROOT/apps/DerivedData/Build/Products/Release/Axion.app"
codesign --force --deep --sign "$IDENTITY" --timestamp=none "$APP_BUILT"
rm -rf /Applications/Axion.app.new
cp -R "$APP_BUILT" /Applications/Axion.app.new
rm -rf /Applications/Axion.app
mv /Applications/Axion.app.new /Applications/Axion.app
xattr -dr com.apple.quarantine /Applications/Axion.app 2>/dev/null || true

# Bind strictly to Tailscale IP (never 0.0.0.0 on public Wi-Fi); fallback to loopback.
LOCAL_TS_IP="$(ifconfig | awk '/inet 100\./ {print $2; exit}')"
LISTEN_ADDR="${LOCAL_TS_IP:-127.0.0.1}:4747"
say "Installing hardened LaunchAgent (dev.axion.axiond listening on $LISTEN_ADDR)"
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
    <string>--listen</string>
    <string>$LISTEN_ADDR</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$AXION_HOME/axiond.log</string>
  <key>StandardErrorPath</key><string>$AXION_HOME/axiond.log</string>
</dict>
</plist>
PLIST

launchctl bootout "gui/$(id -u)/dev.axion.axiond" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 1

say "Installed /Applications/Axion.app and started hardened axiond"
"$AXION_HOME/bin/axion" status || true
