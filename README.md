<div align="center">

<img src="design/icon-macos-1024.png" width="96" alt="Axion icon" />

# Axion

**A zero-knowledge native macOS secrets vault, browser credential bridge, and encrypted peer-sync daemon — built in Rust and SwiftUI.**

[![macOS](https://img.shields.io/badge/macOS-SwiftUI_%2B_Swift_6-000000?style=flat-square&logo=apple&logoColor=white)](#quick-start)
[![Rust Core](https://img.shields.io/badge/Crypto-Rust_%C2%B7_AES--256--GCM_%2B_Argon2id-DEA584?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![IPC](https://img.shields.io/badge/IPC-0600_Unix_Socket_%2B_Touch_ID-7A89FF?style=flat-square)](#security-architecture--footprint)
[![Peer Sync](https://img.shields.io/badge/Sync-Tailscale_HMAC--SHA256_%2B_iCloud-4BC3F7?style=flat-square)](#key-features)
[![License: MIT](https://img.shields.io/badge/License-MIT-34D399?style=flat-square)](Cargo.toml)

[Why Axion](#why-axion) · [Security Architecture](#security-architecture--footprint) · [Comparison](#how-axion-compares) · [Features](#key-features) · [Quick Start](#quick-start) · [Shortcuts](#keyboard-shortcuts) · [Layout](#project-layout)

</div>

---

**Axion** is a dark, zero-knowledge secrets manager and encrypted peer-sync daemon built in **Rust** and **Swift 6 / SwiftUI** to sit natively alongside **Hadron (Flux)**, **Neutrino**, and **Graviton**. A single hardened Rust daemon (`axiond`) guards an `AXIONDB2` vault in pinned memory, bridges live credentials and RFC 6238 TOTP codes straight into Hadron over an owner-only Unix socket, and syncs end-to-end encrypted `AXIONSY2` envelopes across your Macs over Tailscale without touching third-party clouds.

---

## Why Axion

- **Zero-Knowledge `AXIONDB2` Cryptography:** AES-256-GCM authenticated encryption with fresh 96-bit CSPRNG nonces, HKDF-SHA256 domain-separated subkeys (storage, sync, audit chain), AAD-bound vault headers, and `64 MiB` Argon2id master-password wrapping.
- **Process & Memory Hardening:** `ZeroizeOnDrop` on every secret struct, `mlock` RAM pinning of the 256-bit vault key, `RLIMIT_CORE=0` core-dump disabling, macOS Keychain storage (with secure shredding of `key.bin`), `NSWindow.sharingType = .none` screen-capture shield, Touch ID re-auth, and concealed auto-clearing clipboard.
- **Native Browser Password Bridge (Hadron / Flux):** Live Unix-socket bridge (`~/.axion/axiond.sock`) wired into `flux-core/src/axion.rs` with peer-PID verification, 2-second read-only metadata caching, `Zeroizing` secret buffers, bidirectional autofill/save, and live 2FA TOTP codes.
- **Tailscale-Pinned Peer Sync + iCloud Mirror:** Syncs strictly over Tailscale interfaces (`100.64.0.0/10` + loopback allowlist — never `0.0.0.0`) using HMAC-SHA256 request signing (sync secret never sent on the wire, ±60s skew check, 120s nonce replay cache) and `AXIONSY2` LWW + tombstone envelopes, plus an optional encrypted iCloud Drive mirror.
- **Built-in Security & Productivity Suite:** Vault Health Audit (entropy, password reuse, missing 2FA, expiry), CSPRNG Password & Diceware Passphrase Studio, `⌘K` Command Palette, Menu Bar quick-access companion, and full `axion` CLI.

---

## Security Architecture & Footprint

| Layer | Specification | Hardening Details |
| --- | --- | --- |
| **Vault Format (`AXIONDB2`)** | `AES-256-GCM` + `Argon2id` (`64 MiB`) | Fresh 96-bit CSPRNG nonces, HKDF-SHA256 domain-separated subkeys (`storage`, `sync`, `audit`), AAD-bound headers |
| **Memory & OS Shielding** | `ZeroizeOnDrop` + `mlock` + `RLIMIT_CORE=0` | Pins 256-bit vault key in RAM, disables core dumps, `NSWindow.sharingType = .none` blocks screen capture, Touch ID + auto-lock |
| **IPC Authentication** | Owner-only `0600` Unix socket | Verified via `getpeereid` + `LOCAL_PEERPID` / `proc_pidpath` with bounded JSON-lines framing (`~/.axion/axiond.sock`) |
| **Peer Sync (`AXIONSY2`)** | Tailscale-bound `HMAC-SHA256` + E2E LWW | Binds `100.64.0.0/10` + loopback only; ±60s clock skew check, 120s nonce replay cache, LWW + tombstone envelopes |
| **Tamper-Evident Audit** | Hash-chained `~/.axion/audit.jsonl` | Every unlock, read, mutation, and sync appends an HMAC-SHA256 chained record (`axion audit`, `axion security`) |
| **Codebase & Tests** | `4` Rust crates + Swift 6 (`AxionKit`) | `14` Rust unit tests across crypto, sync, and protocol (`v0.3.0`, MIT) |

---

## How Axion Compares

| Capability | **Axion** | 1Password | Bitwarden | Apple Passwords | KeePassXC |
| --- | --- | --- | --- | --- | --- |
| **Native Rust Core + SwiftUI Mac App** | `axiond` (Rust) + `Axion.app` (Swift 6) | Electron / native hybrid | Electron / desktop | Native Apple app | Qt (C++) |
| **Zero-Knowledge Local + Direct Mac↔Mac Sync** | Tailscale `AXIONSY2` + encrypted iCloud mirror | Vendor cloud required | Cloud or self-hosted server | iCloud Keychain only | Manual file sync |
| **Browser Bridge without Browser Extensions** | Native `0600` `getpeereid` Unix socket (`Hadron`) | Browser extension | Browser extension | Safari / OS integration | Browser extension |
| **Screen-Capture Shield & `mlock` + `RLIMIT_CORE=0`** | Built-in (`NSWindow.sharingType = .none`) | Partial | Partial | OS-managed | Memory protection |
| **HMAC-Chained Tamper-Evident Local Audit Log** | Built-in (`~/.axion/audit.jsonl`, `axion audit`) | Enterprise plan only | Enterprise org logs | — | — |
| **Developer-First Items (API `.env` Copy, Seed Grids)** | 1-click `.env` API keys, SSH keys, blurred seed grids | Basic custom fields | Basic custom fields | Passwords / passkeys | Generic fields |

---

## Key Features

### 8 Sensitive Item Categories
- **Logins** with live RFC 6238 TOTP 2FA countdowns
- **Payment Cards** with brushed dark titanium card previews
- **API Keys** with one-click `.env` export copy
- **SSH Keys** and **Crypto & Recovery Seed Phrases** (blurred numbered word grids)
- **Identities & Documents**, **Bank Accounts**, **Secure Notes**, plus unlimited custom fields and tags

### Hadron (Flux) Bridge & Multi-Mac Sync
- **Seamless Browser Autofill:** Logins saved in Axion appear and autofill inside Hadron (`flux-core/src/axion.rs`); passwords saved in Hadron write straight back to Axion and sync across your Macs automatically, including live TOTP codes and direct `vault.bin` import/push.
- **Bidirectional Encrypted Sync:** Pair your desktop and Mac mini over Tailscale (`scripts/deploy-mini.sh`), and optionally mirror `iCloud Drive/AxionVault/vault.axionsync`.

### Built-in Security Tools & CLI
- **Vault Health Audit (`⌘⇧H`):** Flags weak entropy, reused passwords, missing 2FA, and expiring items.
- **Secret Studio (`⌘⇧G`):** CSPRNG password and Diceware passphrase generator.
- **`axion` CLI & Menu Bar Companion:** Fast terminal workflows (`axion audit`, `axion security`, quick copy) plus `⌘K` Command Palette.

---

## Quick Start

### Local Build & Install (macOS)

```bash
# Build Rust crates, sign, and install Axion.app + axiond LaunchAgent locally
./scripts/install-local.sh

# Run Rust test suite and security audit verification
cargo test --workspace
./scripts/security-audit-test.sh
```

### Deploy & Pair Peer Mac Sync (Over Tailscale)

```bash
# Deploy signed Axion.app + axiond to your peer Mac and pair bidirectional sync
./scripts/deploy-mini.sh
```

---

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `⌘K` | Command Palette quick jump & copy |
| `⌘N` / `⌘E` | New item / Edit selected item |
| `⌘⇧C` | Copy primary secret (concealed, auto-clears clipboard) |
| `⌘S` | Sync now with peer Mac |
| `⌘L` | Lock vault |
| `⌘⇧H` | Security Health Audit |
| `⌘⇧G` | Secret Generator |
| `⌘,` | Sync, Hadron/Flux Bridge & Security Settings |

---

## Project Layout

```text
crates/
  axion-vault   Crypto (AES-256-GCM, Argon2id), 8 item types, TOTP, generator, health, LWW sync, Flux/Proton/Bitwarden import
  axion-proto   JSON-lines IPC protocol shared by axiond, Axion.app, axion CLI, and Hadron/Flux
  axiond        Local vault daemon (~/.axion/axiond.sock) + authenticated peer sync server + browser bridge
  axion-cli     `axion` terminal client
apps/
  project.yml   XcodeGen specification
  AxionKit/     Swift 6 package (models, Unix-socket client, obsidian/glacial-cyan theme, Touch ID)
  Mac/          Native SwiftUI macOS app + Menu Bar companion
design/         Dark minimal app icon SVGs, make-icons.sh, AppIcon.appiconset, Axion.icns
scripts/        install-local.sh, deploy-mini.sh, security-audit-test.sh, setup-thin-client.sh
```

---

## License

Released under the **MIT License** (see [`Cargo.toml`](Cargo.toml)).
