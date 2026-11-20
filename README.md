# Axion

A dark-themed, native macOS sensitive information vault manager and encrypted
peer-sync daemon designed to sit beside **Flux**, **Neutrino**, and **Graviton**.

## Highlights

- **8 Sensitive Item Categories**: Logins (with live RFC 6238 TOTP 2FA countdown),
  Payment Cards (brushed dark titanium card preview), Identities & Documents,
  API Keys (with one-click `.env` copy), SSH Keys, Crypto & Recovery Seed Phrases
  (blurred numbered word grid), Bank Accounts, and Secure Notes — plus unlimited
  custom fields and tags.
- **Zero-Knowledge Encryption & Hardening (Pass 2)**:
  - **`AXIONDB2` Storage**: AES-256-GCM with fresh 96-bit CSPRNG nonces, HKDF-SHA256 domain-separated subkeys (storage, sync, audit chain), and AAD-bound vault headers.
  - **Memory & Process Protection**: `ZeroizeOnDrop` on every secret struct, `mlock` RAM pinning of the 256-bit vault key, `RLIMIT_CORE=0` core-dump disabling, and macOS Keychain storage (with secure file shredding of `key.bin`).
  - **Brute-Force & UI Guards**: Argon2id (64 MiB) master-password wrapping with exponential unlock backoff, Touch ID lock screen & sensitive-action re-auth, `NSWindow.sharingType = .none` screen-capture shield, auto-lock on sleep/screen-lock, and concealed auto-clearing clipboard.
  - **IPC & Audit Chain**: Owner-only `0600` Unix socket verified via `getpeereid` + `LOCAL_PEERPID`/`proc_pidpath`, bounded framing, and tamper-evident HMAC-SHA256 hash-chained audit log (`~/.axion/audit.jsonl`, `axion audit`, `axion security`).
- **Flux Browser Password Manager Integration**:
  - Live Unix-socket bridge (`~/.axion/axiond.sock`) wired into Flux (`flux-core/src/axion.rs`) with socket safety checks, 2s read-only metadata caching, and `Zeroizing` secret buffers.
  - Logins saved in Axion appear & autofill directly inside Flux; passwords saved
    in Flux write through to Axion and sync across Macs automatically.
  - Direct import/push with Flux's encrypted `vault.bin` and live 2FA TOTP codes in Flux.
- **Mac mini ↔ MacBook Encrypted Sync**:
  - Bound strictly to Tailscale interface IPs (`100.64.0.0/10` + loopback allowlist — never `0.0.0.0`).
  - Replay-protected **HMAC-SHA256 request signing** (sync secret never sent on wire, ±60s skew check, 120s nonce replay cache) carrying `AXIONSY2` E2E-encrypted LWW + tombstone envelopes.
  - Optional encrypted iCloud Drive mirror (`iCloud Drive/AxionVault/vault.axionsync`).
- **Built-in Tools**: Vault Health Audit (entropy, reuse, missing 2FA, expiry),
  CSPRNG Password & Diceware Passphrase Studio, Command Palette (`⌘K`), Menu Bar
  quick-access companion, and `axion` CLI.

## Layout

```
crates/
  axion-vault   Crypto (AES-256-GCM, Argon2id), 8 item types, TOTP, generator, health, LWW sync, Flux/Proton/Bitwarden import
  axion-proto   JSON-lines IPC protocol shared by axiond, Axion.app, axion CLI, and Flux
  axiond        Local vault daemon (~/.axion/axiond.sock) + authenticated peer sync server + Flux bridge
  axion-cli     `axion` terminal client
apps/
  project.yml   XcodeGen specification
  AxionKit/     Swift 6 package (models, Unix-socket client, obsidian/glacial-cyan theme, Touch ID)
  Mac/          Native SwiftUI macOS app + Menu Bar companion
design/         Dark minimal app icon SVGs, make-icons.sh, AppIcon.appiconset, Axion.icns
scripts/
  install-local.sh  Build, sign, and install Axion.app + axiond LaunchAgent locally
  deploy-mini.sh    Deploy signed Axion.app + axiond to Mac mini and pair bidirectional sync
```

## Keyboard Shortcuts

- `⌘K` — Command Palette quick jump & copy
- `⌘N` — New item
- `⌘E` — Edit selected item
- `⌘⇧C` — Copy primary secret (auto-clears clipboard)
- `⌘S` — Sync now with peer Mac
- `⌘L` — Lock vault
- `⌘⇧H` — Security Health Audit
- `⌘⇧G` — Secret Generator
- `⌘,` — Sync, Flux Bridge & Security Settings
