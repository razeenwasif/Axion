# Axion

A dark-themed, native macOS sensitive information vault manager and encrypted
peer-sync daemon designed to sit beside **Flux**, **Neutrino**, and **Graviton**.

## Highlights

- **8 Sensitive Item Categories**: Logins (with live RFC 6238 TOTP 2FA countdown),
  Payment Cards (brushed dark titanium card preview), Identities & Documents,
  API Keys (with one-click `.env` copy), SSH Keys, Crypto & Recovery Seed Phrases
  (blurred numbered word grid), Bank Accounts, and Secure Notes — plus unlimited
  custom fields and tags.
- **Zero-Knowledge Encryption**: AES-256-GCM at rest with fresh CSPRNG 96-bit
  nonces, zeroized memory buffers, optional Argon2id (64 MiB) Master Password key
  wrapping, Touch ID lock screen, and auto-clearing concealed clipboard (`org.nspasteboard.ConcealedType`).
- **Flux Browser Password Manager Integration**:
  - Live Unix-socket bridge (`~/.axion/axiond.sock`) wired into Flux (`flux-core/src/axion.rs`).
  - Logins saved in Axion appear & autofill directly inside Flux; passwords saved
    in Flux write through to Axion and sync across Macs automatically.
  - Direct import/push with Flux's encrypted `vault.bin` and live 2FA TOTP codes in Flux.
- **Mac mini ↔ MacBook Encrypted Sync**:
  - Direct authenticated peer-to-peer sync over Tailscale (`AXIONSY1` envelopes with
    header metadata bound as AES-GCM AAD + deterministic LWW & tombstone merge).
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
