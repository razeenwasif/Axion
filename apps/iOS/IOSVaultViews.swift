import AxionKit
import Security
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Vault List & Detail

struct IOSVaultListView: View {
    @Environment(IOSVaultModel.self) private var model

    var body: some View {
        NavigationStack {
            ZStack {
                A.ground.ignoresSafeArea()

                if model.pairing == nil {
                    VStack(spacing: 16) {
                        Image(systemName: "qrcode.viewfinder")
                            .font(.system(size: 46))
                            .foregroundStyle(A.accent)
                        Text("Pair with Your Mac")
                            .font(.system(size: 20, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Open Axion on your Mac → Sync & Flux → Show Pairing QR, then scan it in the Sync & AutoFill tab.")
                            .font(.system(size: 13.5))
                            .foregroundStyle(A.muted)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 28)
                    }
                } else {
                    VStack(spacing: 0) {
                        categoryStrip
                        List {
                            ForEach(model.filteredItems) { item in
                                NavigationLink(value: item) {
                                    IOSItemRow(item: item)
                                }
                                .listRowBackground(A.island)
                                .listRowSeparatorTint(A.hairline)
                            }
                        }
                        .listStyle(.plain)
                        .scrollContentBackground(.hidden)
                        .refreshable {
                            await model.syncNow(silent: false)
                        }
                    }
                }
            }
            .navigationTitle("Axion")
            .searchable(text: Bindable(model).searchQuery, prompt: "Search logins, keys, cards…")
            .toolbar {
                if model.pairing != nil {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            Task { await model.syncNow(silent: false) }
                        } label: {
                            Image(systemName: "arrow.triangle.2.circlepath")
                                .foregroundStyle(A.accent)
                        }
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            model.lockNow()
                        } label: {
                            Image(systemName: "lock.fill")
                                .foregroundStyle(A.muted)
                        }
                    }
                }
            }
            .navigationDestination(for: VaultItem.self) { item in
                IOSDetailView(item: item)
            }
            .sheet(item: Bindable(model).deepLinkedItem) { item in
                NavigationStack {
                    IOSDetailView(item: item)
                        .toolbar {
                            ToolbarItem(placement: .confirmationAction) {
                                Button("Done") { model.deepLinkedItem = nil }
                                    .foregroundStyle(A.accent)
                            }
                        }
                }
                .preferredColorScheme(.dark)
            }
        }
    }

    private var categoryStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                chip("All", active: model.selectedCategory == nil && !model.favoritesOnly) {
                    model.selectedCategory = nil
                    model.favoritesOnly = false
                }
                chip("Favorites", active: model.favoritesOnly) {
                    model.selectedCategory = nil
                    model.favoritesOnly.toggle()
                }
                ForEach(ItemKind.allCases) { kind in
                    chip(A.label(for: kind), active: model.selectedCategory == kind) {
                        model.favoritesOnly = false
                        model.selectedCategory = (model.selectedCategory == kind) ? nil : kind
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
        .background(A.ground)
    }

    private func chip(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(active ? A.onAccent : A.body)
                .padding(.horizontal, 12)
                .frame(height: 30)
                .background(active ? A.accent : A.raised, in: Capsule())
        }
    }
}

private struct IOSItemRow: View {
    let item: VaultItem

    var body: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(A.tint(for: item.payload.kind).opacity(0.15))
                    .frame(width: 38, height: 38)
                Image(systemName: A.icon(for: item.payload.kind))
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(A.tint(for: item.payload.kind))
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(item.title.isEmpty ? "Untitled" : item.title)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(A.text)
                        .lineLimit(1)
                    if item.favorite {
                        Image(systemName: "star.fill")
                            .font(.system(size: 10))
                            .foregroundStyle(A.warn)
                    }
                }
                Text(item.computedSubtitle)
                    .font(.system(size: 12.5))
                    .foregroundStyle(A.muted)
                    .lineLimit(1)
            }
            Spacer()
            HStack(spacing: 6) {
                if item.primaryTotpUri != nil {
                    Text("2FA")
                        .font(A.mono(10, weight: .semibold))
                        .foregroundStyle(A.accent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(A.accent.opacity(0.14), in: Capsule())
                }
                if !item.attachments.isEmpty {
                    Image(systemName: "paperclip")
                        .font(.system(size: 11))
                        .foregroundStyle(A.muted)
                }
            }
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Item Detail

struct IOSDetailView: View {
    @Environment(IOSVaultModel.self) private var model
    let item: VaultItem

    @State private var revealed: Set<String> = []
    @State private var now = Date()
    @State private var exportedURL: URL?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let uri = item.primaryTotpUri, let totp = AxionTotp.compute(uri: uri, now: now) {
                    Button {
                        model.copySecret(totp.code, label: "2FA code", sensitive: true)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text("ONE-TIME PASSCODE")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(A.faint)
                                Text(AFormat.formatTotp(totp.code))
                                    .font(A.mono(26, weight: .bold))
                                    .foregroundStyle(A.accent)
                            }
                            Spacer()
                            Text("\(totp.remaining)s")
                                .font(A.mono(14, weight: .semibold))
                                .foregroundStyle(totp.remaining <= 5 ? A.danger : A.muted)
                                .padding(.horizontal, 12)
                                .frame(height: 32)
                                .background(A.raised, in: Capsule())
                        }
                        .padding(16)
                        .background(A.island, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }

                payloadFields

                if !item.attachments.isEmpty {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("ENCRYPTED ATTACHMENTS")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(A.faint)
                        ForEach(item.attachments) { att in
                            HStack {
                                Image(systemName: "lock.doc.fill")
                                    .foregroundStyle(A.accent)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(att.filename)
                                        .font(.system(size: 14, weight: .medium))
                                        .foregroundStyle(A.text)
                                    Text(ByteCountFormatter.string(fromByteCount: Int64(att.sizeBytes), countStyle: .file))
                                        .font(A.mono(11))
                                        .foregroundStyle(A.muted)
                                }
                                Spacer()
                                Button("Decrypt & Share") {
                                    do {
                                        exportedURL = try model.decryptAttachmentToTempFile(itemId: item.id, attachment: att)
                                    } catch {
                                        model.toast(error.localizedDescription, isError: true)
                                    }
                                }
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(A.accent)
                            }
                            .padding(14)
                            .background(A.island, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                        if let url = exportedURL {
                            ShareLink(item: url) {
                                Label("Share \(url.lastPathComponent)", systemImage: "square.and.arrow.up")
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(A.onAccent)
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 40)
                                    .background(A.accent, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }
                        }
                    }
                }

                if !item.notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    fieldCard(key: "notes", label: "Notes", value: item.notes, sensitive: false, mono: false)
                }
            }
            .padding(16)
        }
        .background(A.ground.ignoresSafeArea())
        .navigationTitle(item.title)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                now = Date()
            }
        }
    }

    @ViewBuilder
    private var payloadFields: some View {
        switch item.payload {
        case .login(let l):
            fieldCard(key: "user", label: "Username", value: l.username, sensitive: false, mono: true)
            fieldCard(key: "pw", label: "Password", value: l.password, sensitive: true, mono: true)
            if !l.urls.isEmpty {
                fieldCard(key: "url", label: "Website", value: l.urls.joined(separator: "\n"), sensitive: false, mono: true)
            }
        case .card(let c):
            fieldCard(key: "ch", label: "Cardholder", value: c.cardholder, sensitive: false, mono: false)
            fieldCard(key: "cn", label: "Card Number", value: c.number, sensitive: true, mono: true)
            fieldCard(key: "exp", label: "Expiry", value: "\(c.expMonth)/\(c.expYear)", sensitive: false, mono: true)
            fieldCard(key: "cvv", label: "CVV", value: c.cvv, sensitive: true, mono: true)
        case .identity(let i):
            fieldCard(key: "name", label: "Full Name", value: i.fullName, sensitive: false, mono: false)
            fieldCard(key: "doc", label: i.documentType.isEmpty ? "Document Number" : i.documentType, value: i.documentNumber, sensitive: true, mono: true)
            fieldCard(key: "email", label: "Email", value: i.email, sensitive: false, mono: true)
            fieldCard(key: "phone", label: "Phone", value: i.phone, sensitive: false, mono: true)
        case .apiKey(let a):
            fieldCard(key: "prov", label: "Provider", value: "\(a.provider) (\(a.environment))", sensitive: false, mono: false)
            fieldCard(key: "sec", label: "Secret", value: a.secret, sensitive: true, mono: true)
            fieldCard(key: "ep", label: "Endpoint", value: a.endpoint, sensitive: false, mono: true)
        case .sshKey(let s):
            fieldCard(key: "fp", label: "Fingerprint", value: s.fingerprint, sensitive: false, mono: true)
            fieldCard(key: "pub", label: "Public Key", value: s.publicKey, sensitive: false, mono: true)
            fieldCard(key: "priv", label: "Private Key", value: s.privateKey, sensitive: true, mono: true)
        case .cryptoRecovery(let c):
            fieldCard(key: "net", label: "Network", value: c.network, sensitive: false, mono: false)
            fieldCard(key: "seed", label: "Recovery Phrase", value: c.seedPhrase, sensitive: true, mono: true)
        case .bankAccount(let b):
            fieldCard(key: "bank", label: "Bank", value: b.bankName, sensitive: false, mono: false)
            fieldCard(key: "bsb", label: "BSB / Routing", value: b.routingOrBsb, sensitive: false, mono: true)
            fieldCard(key: "acct", label: "Account Number", value: b.accountNumber, sensitive: true, mono: true)
        case .secureNote(let n):
            fieldCard(key: "body", label: "Note", value: n.body, sensitive: false, mono: false)
        }
    }

    @ViewBuilder
    private func fieldCard(key: String, label: String, value: String, sensitive: Bool, mono: Bool) -> some View {
        if !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let shown = !sensitive || revealed.contains(key)
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(label.uppercased())
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(A.faint)
                    Text(shown ? value : String(repeating: "•", count: min(max(value.count, 10), 20)))
                        .font(mono ? A.mono(14) : .system(size: 14))
                        .foregroundStyle(A.text)
                        .lineLimit(6)
                }
                Spacer()
                if sensitive {
                    Button {
                        if revealed.contains(key) { revealed.remove(key) } else { revealed.insert(key) }
                    } label: {
                        Image(systemName: shown ? "eye.slash" : "eye")
                            .foregroundStyle(A.muted)
                            .frame(width: 34, height: 34)
                            .background(A.raised, in: Circle())
                    }
                }
                Button {
                    model.copySecret(value, label: label.lowercased(), sensitive: sensitive)
                } label: {
                    Image(systemName: "doc.on.doc")
                        .foregroundStyle(A.accent)
                        .frame(width: 34, height: 34)
                        .background(A.accent.opacity(0.14), in: Circle())
                }
            }
            .padding(14)
            .background(A.island, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
        }
    }
}

// MARK: - Pure-Swift CSPRNG Generator

struct IOSGeneratorView: View {
    @Environment(IOSVaultModel.self) private var model
    @State private var length = 22
    @State private var symbols = true
    @State private var generated = ""

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("GENERATED PASSWORD")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(A.faint)
                    Text(generated)
                        .font(A.mono(20, weight: .semibold))
                        .foregroundStyle(A.accent)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                        .background(A.well, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    HStack(spacing: 12) {
                        Button {
                            model.copySecret(generated, label: "password", sensitive: true)
                        } label: {
                            Label("Copy", systemImage: "doc.on.doc")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(A.onAccent)
                                .frame(maxWidth: .infinity)
                                .frame(height: 42)
                                .background(A.accent, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        }
                        Button {
                            regenerate()
                        } label: {
                            Label("Regenerate", systemImage: "arrow.clockwise")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(A.text)
                                .frame(maxWidth: .infinity)
                                .frame(height: 42)
                                .background(A.raised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        }
                    }
                }
                .padding(18)
                .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                VStack(spacing: 14) {
                    Stepper("Length: \(length) characters", value: $length, in: 12...48)
                        .onChange(of: length) { _, _ in regenerate() }
                    Toggle("Include symbols", isOn: $symbols)
                        .onChange(of: symbols) { _, _ in regenerate() }
                }
                .padding(18)
                .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                Spacer()
            }
            .padding(16)
            .background(A.ground.ignoresSafeArea())
            .navigationTitle("Generator")
            .onAppear { if generated.isEmpty { regenerate() } }
        }
    }

    private func regenerate() {
        let base = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        let pool = Array(symbols ? base + "!@#$%^&*-_=+" : base)
        var bytes = [UInt8](repeating: 0, count: length)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        generated = String(bytes.map { pool[Int($0) % pool.count] })
    }
}

// MARK: - Sync, QR Pairing & AutoFill Setup

struct IOSSyncPairView: View {
    @Environment(IOSVaultModel.self) private var model
    @State private var showScanner = false
    @State private var manualURI = ""
    @State private var showFileImporter = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if let p = model.pairing {
                        VStack(alignment: .leading, spacing: 12) {
                            Label("Paired with \(p.deviceName)", systemImage: "checkmark.shield.fill")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(A.ok)
                            if let url = p.peerUrl {
                                Text("Tailscale peer: \(url)")
                                    .font(A.mono(12))
                                    .foregroundStyle(A.muted)
                            }
                            if let msg = model.lastSyncMessage {
                                Text(msg)
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(A.body)
                            }
                            HStack(spacing: 10) {
                                Button {
                                    Task { await model.syncNow(silent: false) }
                                } label: {
                                    Label(model.isSyncing ? "Syncing…" : "Sync via Tailscale", systemImage: "arrow.triangle.2.circlepath")
                                        .font(.system(size: 13.5, weight: .semibold))
                                        .foregroundStyle(A.onAccent)
                                        .frame(maxWidth: .infinity)
                                        .frame(height: 40)
                                        .background(A.accent, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                }
                                .disabled(model.isSyncing)

                                Button {
                                    showFileImporter = true
                                } label: {
                                    Label("iCloud File", systemImage: "icloud.and.arrow.down")
                                        .font(.system(size: 13.5, weight: .semibold))
                                        .foregroundStyle(A.text)
                                        .frame(maxWidth: .infinity)
                                        .frame(height: 40)
                                        .background(A.raised, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                }
                            }
                            Button("Unpair & Wipe Local Cache", role: .destructive) {
                                model.unpair()
                            }
                            .font(.system(size: 13))
                            .foregroundStyle(A.danger)
                            .padding(.top, 4)
                        }
                        .padding(18)
                        .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        Text("PAIR WITH MAC")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(A.faint)
                        Button {
                            showScanner = true
                        } label: {
                            Label("Scan Pairing QR Code", systemImage: "qrcode.viewfinder")
                                .font(.system(size: 14.5, weight: .semibold))
                                .foregroundStyle(A.onAccent)
                                .frame(maxWidth: .infinity)
                                .frame(height: 44)
                                .background(A.accent, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }

                        TextField("Or paste axion-pair://v1?p=…", text: $manualURI)
                            .font(A.mono(12))
                            .padding(12)
                            .background(A.well, in: RoundedRectangle(cornerRadius: 10, style: .continuous))

                        if !manualURI.trimmingCharacters(in: .whitespaces).isEmpty {
                            Button("Pair with URI") {
                                let uri = manualURI
                                manualURI = ""
                                Task { await model.pair(uri: uri) }
                            }
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(A.accent)
                        }
                    }
                    .padding(18)
                    .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                    VStack(alignment: .leading, spacing: 8) {
                        Label("iOS AutoFill Passwords", systemImage: "key.fill")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Enable Axion in Settings → General → AutoFill & Passwords to fill logins with Face ID across Safari and all apps. Live 2FA TOTP codes copy automatically on fill.")
                            .font(.system(size: 13))
                            .foregroundStyle(A.muted)
                        Text("Indexed logins for QuickType: \(model.autoFillIndexedCount)")
                            .font(A.mono(12))
                            .foregroundStyle(A.accent)
                    }
                    .padding(18)
                    .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                }
                .padding(16)
            }
            .background(A.ground.ignoresSafeArea())
            .navigationTitle("Sync & AutoFill")
            .sheet(isPresented: $showScanner) {
                QRScannerView { code in
                    Task { await model.pair(uri: code) }
                }
            }
            .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.data, .item]) { result in
                if case .success(let url) = result {
                    Task { await model.importSyncEnvelope(from: url) }
                }
            }
        }
    }
}
