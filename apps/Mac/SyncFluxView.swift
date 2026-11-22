import AxionKit
import CoreImage.CIFilterBuiltins
import SwiftUI
import UniformTypeIdentifiers

struct SyncFluxView: View {
    @Environment(AppModel.self) private var model

    @State private var peerName = ""
    @State private var peerUrl = ""
    @State private var fluxPassword = ""

    // Master password state
    @State private var mpw = ""
    @State private var mpwConfirm = ""
    @State private var autolockMinutes: UInt64 = 15
    @State private var clipboardClear: UInt64 = 30
    @State private var sshGraceSeconds: UInt64 = 0

    // iOS Pairing QR state (ephemeral, cleared on disappear)
    @State private var pairingURI: String?

    // Import / Export
    @State private var importPath = ""
    @State private var importPass = ""
    @State private var exportPath = ""
    @State private var exportFormat = "axionvault"
    @State private var exportPass = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Sync, Flux Bridge & Security")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(A.text)
                    Text("End-to-end AES-256-GCM sync between your MacBook and Mac mini, live Flux password manager integration, and vault security controls.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.muted)
                }

                // ── 1. Mac mini <-> MacBook Peer Sync ──
                syncCard

                // ── 2. Flux Browser Password Manager Bridge ──
                fluxBridgeCard

                // ── 3. Built-in SSH Agent (SSH_AUTH_SOCK + Touch ID) ──
                sshAgentCard

                // ── 4. Pair iPhone / iPad (iOS Companion + AutoFill) ──
                iosPairingCard

                // ── 5. Master Password, Screen Shield & Keychain ──
                securityCard

                // ── 6. Security Posture & Tamper-Evident Audit Chain ──
                auditCard

                // ── 7. Import / Encrypted Export ──
                importExportCard
            }
            .padding(24)
        }
        .island()
        .onAppear {
            loadFields()
            Task { await model.loadSecurity() }
        }
        .onDisappear {
            pairingURI = nil
        }
        .onChange(of: model.syncStatus?.peerUrl) { _, _ in loadFields() }
    }

    private var syncCard: some View {
        let sync = model.syncStatus
        let isRemote = model.status?.storageMode == "remote"
        return VStack(alignment: .leading, spacing: 14) {
            if isRemote {
                HStack(spacing: 12) {
                    Image(systemName: "externaldrive.badge.icloud")
                        .font(.system(size: 18))
                        .foregroundStyle(A.info)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Zero-Local-Storage Thin Client Mode")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Serving directly from Mac mini (\(model.status?.remoteUrl ?? "100.97.247.34:4747")) over HMAC-SHA256 Tailscale RPC. Zero credentials or vault files are stored on this MacBook.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                    Spacer()
                }
                .padding(12)
                .background(A.info.opacity(0.11), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(A.info.opacity(0.28), lineWidth: 1)
                )
            }

            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                        .font(.system(size: 17))
                        .foregroundStyle(A.accent)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(isRemote ? "Authoritative Mac mini Server" : "Multi-Mac Encrypted Sync")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text(isRemote ? "Hosted on \(sync?.deviceName ?? "Mac mini") · AES-256-GCM + Argon2id" : "This Mac: \(sync?.deviceName ?? "Mac") · AES-256-GCM + AAD LWW merge")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                }
                Spacer()
                HStack(spacing: 7) {
                    Dot(color: (isRemote || sync?.peerOnline == true) ? A.ok : A.warn, glow: isRemote || sync?.peerOnline == true)
                    Text(isRemote ? "Connected · Zero Local" : (sync?.peerOnline == true ? (sync?.inSync == true ? "In Sync" : "Peer Online") : "Peer Offline"))
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(A.text)
                }
                .padding(.horizontal, 10)
                .frame(height: 26)
                .background(A.raised, in: Capsule())

                Button(model.isSyncing ? "Syncing…" : "Sync Now") {
                    Task { await model.triggerSync() }
                }
                .buttonStyle(PillButtonStyle(kind: .primary, height: 28))
                .disabled(model.isSyncing)
            }

            if !isRemote {
                HStack(spacing: 10) {
                    inputField("Peer Name", placeholder: "Mac mini", text: $peerName)
                    inputField("Peer Address (Tailscale / LAN)", placeholder: "http://100.97.247.34:4747", text: $peerUrl, mono: true)
                }
            }

            HStack {
                Toggle("Mirror encrypted bundle to iCloud Drive", isOn: Binding(
                    get: { model.status?.icloudMirror ?? false },
                    set: { val in
                        Task {
                            _ = try? await model.client.setSettings(icloudMirror: val)
                            await model.refreshAll()
                            model.toast(val ? "iCloud encrypted mirror enabled" : "iCloud mirror disabled")
                        }
                    }
                ))
                .toggleStyle(.switch)
                .font(.system(size: 12.5))
                Spacer()
                if !isRemote {
                    Button("Save Peer") {
                        Task {
                            do {
                                _ = try await model.client.configurePeer(peerUrl: peerUrl, peerName: peerName)
                                await model.triggerSync()
                            } catch {
                                model.toast(error.localizedDescription, isError: true)
                            }
                        }
                    }
                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 28))
                }
            }

            if let last = sync?.lastSyncMs {
                HStack(spacing: 14) {
                    Text("Last sync: \(AFormat.ago(ms: last))")
                    if let d = sync?.localDigest, !d.isEmpty {
                        Text("Digest: \(d.prefix(12))…").font(A.mono(11))
                    }
                    if let err = sync?.lastError {
                        Text(err).foregroundStyle(A.danger).lineLimit(1)
                    }
                }
                .font(.system(size: 11.5))
                .foregroundStyle(A.faint)
            }
        }
        .padding(18)
        .well(radius: 14)
    }

    private var fluxBridgeCard: some View {
        let flux = model.fluxStatus
        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "bolt.shield.fill")
                        .font(.system(size: 17))
                        .foregroundStyle(A.violet)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Flux Browser Password Manager Bridge")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Live Unix socket RPC (`~/.axion/axiond.sock`) + direct encrypted `vault.bin` sync with Flux.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                }
                Spacer()
                Text(flux?.fluxVaultPresent == true ? "Flux Vault Detected" : "Waiting for Flux")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(flux?.fluxVaultPresent == true ? A.ok : A.muted)
                    .padding(.horizontal, 10)
                    .frame(height: 24)
                    .background((flux?.fluxVaultPresent == true ? A.ok : A.faint).opacity(0.14), in: Capsule())
            }

            HStack(spacing: 12) {
                statPill("Flux Logins on Disk", value: flux?.fluxLoginCount.map(String.init) ?? (flux?.fluxProtection == "password" ? "Locked" : "—"))
                statPill("Axion Logins", value: "\(flux?.axionLoginCount ?? 0)")
                statPill("Flux Protection", value: flux?.fluxProtection ?? "none")
            }

            if flux?.fluxProtection == "password" {
                SecureField("Flux vault master password (needed to unlock Flux vault.bin)", text: $fluxPassword)
                    .textFieldStyle(.plain)
                    .font(A.mono(12.5))
                    .padding(.horizontal, 11)
                    .frame(height: 34)
                    .background(A.raised, in: RoundedRectangle(cornerRadius: 9))
            }

            HStack(spacing: 10) {
                Button {
                    Task { await model.importFromFlux(password: fluxPassword.isEmpty ? nil : fluxPassword) }
                } label: {
                    Label("Import from Flux Vault", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(PillButtonStyle(kind: .primary, height: 30))
                .disabled(flux?.fluxVaultPresent != true)

                Button {
                    Task { await model.pushToFlux(password: fluxPassword.isEmpty ? nil : fluxPassword) }
                } label: {
                    Label("Push Logins to Flux", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))

                Spacer()

                Toggle("Auto-sync logins to Flux", isOn: Binding(
                    get: { model.status?.fluxAutoSync ?? true },
                    set: { val in
                        Task {
                            _ = try? await model.client.setSettings(fluxAutoSync: val)
                            await model.refreshAll()
                            model.toast(val ? "Flux auto-sync enabled" : "Flux auto-sync paused")
                        }
                    }
                ))
                .toggleStyle(.switch)
                .font(.system(size: 12.5))
            }
        }
        .padding(18)
        .well(radius: 14)
    }

    private var sshAgentCard: some View {
        let info = model.sshAgentInfo
        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "terminal.fill")
                        .font(.system(size: 16))
                        .foregroundStyle(A.ok)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Built-in SSH Agent (Touch ID Approval)")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Serves your vault SSH keys via `~/.axion/agent.sock` with per-sign Touch ID confirmation.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                }
                Spacer()
                HStack(spacing: 6) {
                    Dot(color: info?.listening == true && (info?.enabled ?? true) ? A.ok : A.warn, glow: info?.listening == true)
                    Text(info?.listening == true ? "\(info?.keysLoaded ?? 0) keys live" : "Offline")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(A.text)
                }
                .padding(.horizontal, 10)
                .frame(height: 24)
                .background(A.raised, in: Capsule())
            }

            HStack(spacing: 16) {
                Toggle("Serve SSH keys", isOn: Binding(
                    get: { model.status?.sshAgentEnabled ?? true },
                    set: { val in
                        Task {
                            _ = try? await model.client.setSettings(sshAgentEnabled: val)
                            await model.refreshAll()
                            await model.loadSecurity()
                            model.toast(val ? "SSH Agent enabled" : "SSH Agent paused")
                        }
                    }
                ))
                .toggleStyle(.switch)
                .font(.system(size: 12.5))

                Toggle("Require Touch ID on sign", isOn: Binding(
                    get: { model.status?.sshAgentTouchId ?? true },
                    set: { val in
                        Task {
                            _ = try? await model.client.setSettings(sshAgentTouchId: val)
                            await model.refreshAll()
                            await model.loadSecurity()
                            model.toast(val ? "Touch ID required for SSH signing" : "Touch ID SSH prompt disabled")
                        }
                    }
                ))
                .toggleStyle(.switch)
                .font(.system(size: 12.5))

                Spacer()

                HStack(spacing: 6) {
                    Text("Grace")
                        .font(.system(size: 12))
                        .foregroundStyle(A.muted)
                    Picker("", selection: $sshGraceSeconds) {
                        Text("Always ask").tag(UInt64(0))
                        Text("1 min").tag(UInt64(60))
                        Text("5 min").tag(UInt64(300))
                    }
                    .labelsHidden()
                    .frame(width: 100)
                    .onChange(of: sshGraceSeconds) { _, v in
                        Task {
                            _ = try? await model.client.setSettings(sshAgentGraceSeconds: v)
                            await model.loadSecurity()
                        }
                    }
                }
            }

            HStack(spacing: 10) {
                Button {
                    let sock = info?.socketPath ?? "~/.axion/agent.sock"
                    model.copySecret("export SSH_AUTH_SOCK=\"\(sock)\"", label: "SSH_AUTH_SOCK export", sensitive: false)
                } label: {
                    Label("Copy SSH_AUTH_SOCK", systemImage: "doc.on.doc")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 28))

                Button {
                    Task { await model.installSshAgentConfig() }
                } label: {
                    Label(info?.sshConfigInstalled == true ? "~/.ssh/config Ready" : "Configure ~/.ssh/config", systemImage: "checkmark.shield")
                }
                .buttonStyle(PillButtonStyle(kind: info?.sshConfigInstalled == true ? .secondary : .primary, height: 28))

                Spacer()

                if let keys = info?.keys, !keys.isEmpty {
                    Text(keys.map(\.title).joined(separator: " · "))
                        .font(A.mono(11))
                        .foregroundStyle(A.faint)
                        .lineLimit(1)
                }
            }
        }
        .padding(18)
        .well(radius: 14)
    }

    private var iosPairingCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "iphone.gen3.radiowaves.left.and.right")
                        .font(.system(size: 17))
                        .foregroundStyle(A.info)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("iOS Companion & AutoFill Pairing")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Scan in Axion for iOS to sync over Tailscale & iCloud Drive and unlock iOS QuickType AutoFill.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                }
                Spacer()
                if pairingURI != nil {
                    Button("Hide QR") { pairingURI = nil }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 28))
                } else {
                    Button {
                        Task { pairingURI = await model.generatePairingURI() }
                    } label: {
                        Label("Show Pairing QR", systemImage: "qrcode")
                    }
                    .buttonStyle(PillButtonStyle(kind: .primary, height: 28))
                }
            }

            if let uri = pairingURI, let qrImage = renderQRCode(uri) {
                HStack(spacing: 18) {
                    Image(nsImage: qrImage)
                        .interpolation(.none)
                        .resizable()
                        .frame(width: 156, height: 156)
                        .padding(10)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Keep this QR code private")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(A.warn)
                        Text("Contains your 256-bit vault key, Tailscale peer address, and HMAC sync secret. Protected by Screen Capture Shield while visible.")
                            .font(.system(size: 12))
                            .foregroundStyle(A.muted)
                            .fixedSize(horizontal: false, vertical: true)
                        Button {
                            model.copySecret(uri, label: "iOS pairing URI", sensitive: true)
                        } label: {
                            Label("Copy Pairing URI", systemImage: "doc.on.doc")
                        }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 28))
                    }
                    Spacer()
                }
            }
        }
        .padding(18)
        .well(radius: 14)
    }

    private func renderQRCode(_ string: String) -> NSImage? {
        let ctx = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 6, y: 6))
        guard let cg = ctx.createCGImage(scaled, from: scaled.extent) else { return nil }
        return NSImage(cgImage: cg, size: NSSize(width: 156, height: 156))
    }

    private var securityCard: some View {
        let isPasswordMode = model.status?.protection == "password"
        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 17))
                        .foregroundStyle(A.ok)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Vault Encryption & Lock Policy")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Protection: \(isPasswordMode ? "Master Password (Argon2id 64 MiB)" : "macOS Keychain / Paired Device Key") · AES-256-GCM")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                }
                Spacer()
                if !isPasswordMode && model.status?.keySource == "file" {
                    Button {
                        Task { await model.migrateToKeychain() }
                    } label: {
                        Label("Migrate to Keychain", systemImage: "key.icloud.fill")
                    }
                    .buttonStyle(PillButtonStyle(kind: .primary, height: 28))
                }
            }

            HStack(spacing: 16) {
                Toggle("Screen Capture Shield", isOn: Bindable(model).screenCaptureShield)
                    .toggleStyle(.switch)
                    .font(.system(size: 12.5))
                    .help("Sets NSWindow.sharingType = .none to block screen sharing and screenshot capture of secrets")
                Spacer()
            }

            HStack(spacing: 16) {
                HStack(spacing: 8) {
                    Text("Auto-lock idle")
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.muted)
                    Picker("", selection: $autolockMinutes) {
                        Text("Never").tag(UInt64(0))
                        Text("1 min").tag(UInt64(1))
                        Text("5 min").tag(UInt64(5))
                        Text("15 min").tag(UInt64(15))
                        Text("30 min").tag(UInt64(30))
                    }
                    .labelsHidden()
                    .frame(width: 95)
                    .onChange(of: autolockMinutes) { _, v in
                        Task { _ = try? await model.client.setSettings(autolockMinutes: v) }
                    }
                }

                HStack(spacing: 8) {
                    Text("Clear clipboard after")
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.muted)
                    Picker("", selection: $clipboardClear) {
                        Text("Off").tag(UInt64(0))
                        Text("15s").tag(UInt64(15))
                        Text("30s").tag(UInt64(30))
                        Text("60s").tag(UInt64(60))
                    }
                    .labelsHidden()
                    .frame(width: 80)
                    .onChange(of: clipboardClear) { _, v in
                        Task { _ = try? await model.client.setSettings(clipboardClearSeconds: v) }
                    }
                }
                Spacer()
            }

            HStack(spacing: 10) {
                SecureField(isPasswordMode ? "New or current master password" : "Set master password (min 8 chars)", text: $mpw)
                    .textFieldStyle(.plain)
                    .font(A.mono(12.5))
                    .padding(.horizontal, 11)
                    .frame(height: 34)
                    .background(A.raised, in: RoundedRectangle(cornerRadius: 9))
                SecureField("Confirm password", text: $mpwConfirm)
                    .textFieldStyle(.plain)
                    .font(A.mono(12.5))
                    .padding(.horizontal, 11)
                    .frame(height: 34)
                    .background(A.raised, in: RoundedRectangle(cornerRadius: 9))
                Button(isPasswordMode ? "Change" : "Enable") {
                    Task {
                        guard mpw == mpwConfirm, mpw.count >= 8 else {
                            model.toast("Passwords must match (8+ chars)", isError: true)
                            return
                        }
                        do {
                            _ = try await model.client.setMasterPassword(mpw)
                            mpw = ""; mpwConfirm = ""
                            await model.refreshAll()
                            await model.loadSecurity()
                            model.toast("Master password enabled (Argon2id)")
                        } catch {
                            model.toast(error.localizedDescription, isError: true)
                        }
                    }
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 32))

                if isPasswordMode {
                    Button("Disable") {
                        Task {
                            if BiometricGate.canUseTouchID() {
                                let ok = await BiometricGate.authenticate(reason: "Authenticate to disable Axion master password")
                                guard ok else { return }
                            }
                            do {
                                _ = try await model.client.disableMasterPassword(mpw)
                                mpw = ""; mpwConfirm = ""
                                await model.refreshAll()
                                await model.loadSecurity()
                                model.toast("Master password removed")
                            } catch {
                                model.toast(error.localizedDescription, isError: true)
                            }
                        }
                    }
                    .buttonStyle(PillButtonStyle(kind: .danger, height: 32))
                }
            }
        }
        .padding(18)
        .well(radius: 14)
    }

    private var importExportCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            SectionLabel("Import & Encrypted Export")

            HStack(spacing: 10) {
                inputField("Import File (.axionvault, .fluxvault, Proton Pass, Bitwarden, CSV)", placeholder: "/path/to/export", text: $importPath, mono: true)
                inputField("Passphrase (if encrypted)", placeholder: "Optional", text: $importPass, mono: true)
                Button("Import") {
                    Task {
                        do {
                            let res = try await model.client.importFile(path: importPath, passphrase: importPass.isEmpty ? nil : importPass)
                            importPath = ""; importPass = ""
                            await model.refreshAll()
                            model.toast("Imported \(res.imported) item\(res.imported == 1 ? "" : "s")")
                        } catch {
                            model.toast(error.localizedDescription, isError: true)
                        }
                    }
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 32))
                .disabled(importPath.trimmingCharacters(in: .whitespaces).isEmpty)
                .padding(.top, 18)
            }

            HStack(spacing: 10) {
                inputField("Export Path", placeholder: "~/Desktop/axion-backup.axionvault", text: $exportPath, mono: true)
                VStack(alignment: .leading, spacing: 5) {
                    Text("Format").font(.system(size: 11, weight: .medium)).foregroundStyle(A.muted)
                    Picker("", selection: $exportFormat) {
                        Text(".axionvault (Full)").tag("axionvault")
                        Text(".fluxvault (Logins)").tag("fluxvault")
                    }
                    .labelsHidden()
                    .frame(width: 145)
                }
                inputField("Export Passphrase", placeholder: "Required", text: $exportPass, mono: true)
                Button("Export") {
                    Task {
                        if BiometricGate.canUseTouchID() {
                            let ok = await BiometricGate.authenticate(reason: "Authenticate to export encrypted Axion vault")
                            guard ok else {
                                model.toast("Export cancelled", isError: true)
                                return
                            }
                        }
                        do {
                            let res = try await model.client.exportFile(path: exportPath, format: exportFormat, passphrase: exportPass)
                            exportPass = ""
                            await model.loadSecurity()
                            model.toast("Exported \(res.exported) items to \(res.path)")
                        } catch {
                            model.toast(error.localizedDescription, isError: true)
                        }
                    }
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 32))
                .disabled(exportPath.trimmingCharacters(in: .whitespaces).isEmpty || exportPass.count < 6)
                .padding(.top, 18)
            }
        }
        .padding(18)
        .well(radius: 14)
    }

    private var auditCard: some View {
        let posture = model.securityPosture
        let audit = model.auditReport
        return VStack(alignment: .leading, spacing: 14) {
            HStack {
                HStack(spacing: 8) {
                    Image(systemName: "shield.checkered")
                        .font(.system(size: 17))
                        .foregroundStyle(A.accent)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Hardened Posture & Tamper-Evident Audit Chain")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text(posture?.vaultFormat ?? "AXIONDB2 · HKDF-SHA256 + AES-256-GCM + AAD")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                }
                Spacer()
                let valid = audit?.chainValid ?? true
                HStack(spacing: 6) {
                    Dot(color: valid ? A.ok : A.danger, glow: true, size: 6)
                    Text(valid ? "Chain Verified" : "Chain Mismatch")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(valid ? A.ok : A.danger)
                }
                .padding(.horizontal, 10)
                .frame(height: 24)
                .background((valid ? A.ok : A.danger).opacity(0.14), in: Capsule())

                Button {
                    Task { await model.loadSecurity() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11.5, weight: .semibold))
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 26))
            }

            if let posture {
                HStack(spacing: 10) {
                    statPill("Key Storage", value: posture.keySource)
                    statPill("RAM Pinning", value: posture.memoryLocked ? "mlock active" : "unpinned")
                    statPill("Core Dumps", value: posture.coreDumpsDisabled ? "disabled" : "enabled")
                    statPill("Peer Binding", value: posture.tailscaleOnly ? "Tailscale-only" : (posture.listenAddr ?? "local"))
                }
            }

            if let entries = audit?.entries, !entries.isEmpty {
                VStack(spacing: 4) {
                    ForEach(entries.prefix(8)) { e in
                        HStack(spacing: 10) {
                            Text("#\(e.seq)")
                                .font(A.mono(10.5))
                                .foregroundStyle(A.faint)
                                .frame(width: 34, alignment: .trailing)
                            Text(e.event)
                                .font(A.mono(11.5, weight: .semibold))
                                .foregroundStyle(e.event.contains("fail") || e.event.contains("reject") ? A.danger : A.accent)
                                .frame(width: 140, alignment: .leading)
                            Text(e.actor)
                                .font(A.mono(11))
                                .foregroundStyle(A.muted)
                                .frame(width: 105, alignment: .leading)
                                .lineLimit(1)
                            Text(e.detail)
                                .font(.system(size: 11.5))
                                .foregroundStyle(A.body)
                                .lineLimit(1)
                            Spacer()
                            Text(AFormat.ago(ms: e.timestampMs))
                                .font(.system(size: 10.5))
                                .foregroundStyle(A.faint)
                        }
                        .padding(.horizontal, 10)
                        .frame(height: 28)
                        .background(A.raised.opacity(0.55), in: RoundedRectangle(cornerRadius: 7))
                    }
                }
            }
        }
        .padding(18)
        .well(radius: 14)
    }

    private func statPill(_ label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label.uppercased())
                .font(.system(size: 9.5, weight: .semibold))
                .tracking(0.8)
                .foregroundStyle(A.faint)
            Text(value)
                .font(A.mono(15, weight: .semibold))
                .foregroundStyle(A.text)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(A.raised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func inputField(_ label: String, placeholder: String, text: Binding<String>, mono: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(A.muted)
            TextField(placeholder, text: text)
                .textFieldStyle(.plain)
                .font(mono ? A.mono(12.5) : .system(size: 12.5))
                .padding(.horizontal, 11)
                .frame(height: 34)
                .background(A.raised, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
    }

    private func loadFields() {
        peerName = model.syncStatus?.peerName ?? ""
        peerUrl = model.syncStatus?.peerUrl ?? ""
        autolockMinutes = model.status?.autolockMinutes ?? 15
        clipboardClear = model.status?.clipboardClearSeconds ?? 30
        sshGraceSeconds = model.status?.sshAgentGraceSeconds ?? 0
    }
}
