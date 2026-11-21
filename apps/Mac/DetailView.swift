import AppKit
import AxionKit
import SwiftUI
import UniformTypeIdentifiers

struct DetailPane: View {
    @Environment(AppModel.self) private var model
    @State private var revealedFields: Set<String> = []
    @State private var dropTargeted = false

    var body: some View {
        Group {
            if let item = model.selectedItem {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        headerSection(item)

                        if item.isTrashed {
                            trashBanner(item)
                        }

                        payloadSection(item)

                        if !item.customFields.isEmpty {
                            customFieldsSection(item)
                        }

                        attachmentsSection(item)

                        if !item.notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            notesSection(item)
                        }

                        if !item.tags.isEmpty {
                            tagsSection(item)
                        }

                        metadataFooter(item)
                    }
                    .padding(22)
                }
                .scrollIndicators(.never)
                .id(item.id)
                .onChange(of: item.id) { _, _ in
                    revealedFields.removeAll()
                }
            } else {
                EmptyStateView(
                    icon: "hexagon",
                    title: "Select an item",
                    message: "Inspect logins, payment cards, identities, API keys, SSH keys, crypto recovery phrases, or secure notes."
                )
            }
        }
        .island()
    }

    // MARK: - Hero Header

    private func headerSection(_ item: VaultItem) -> some View {
        HStack(alignment: .center, spacing: 14) {
            ItemBadgeIcon(kind: item.payload.kind, title: item.title, size: 50)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(item.title.isEmpty ? "Untitled" : item.title)
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(A.text)
                        .lineLimit(1)

                    Text(A.singularLabel(for: item.payload.kind))
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(A.tint(for: item.payload.kind))
                        .padding(.horizontal, 8)
                        .frame(height: 20)
                        .background(A.tint(for: item.payload.kind).opacity(0.14), in: Capsule())
                }

                if case .login(let l) = item.payload, l.fluxId != nil || item.tags.contains("flux") {
                    HStack(spacing: 5) {
                        Image(systemName: "bolt.shield.fill")
                            .font(.system(size: 10))
                            .foregroundStyle(A.violet)
                        Text("Integrated with Flux Password Manager")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                } else {
                    Text("Updated \(AFormat.ago(ms: item.updatedMs))")
                        .font(.system(size: 11.5))
                        .foregroundStyle(A.faint)
                }
            }

            Spacer()

            HStack(spacing: 6) {
                Button {
                    Task { await model.toggleFavorite(item.id) }
                } label: {
                    Image(systemName: item.favorite ? "star.fill" : "star")
                        .foregroundStyle(item.favorite ? A.warn : A.muted)
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))
                .help("Toggle favorite")

                if !item.isTrashed {
                    Button("Edit") {
                        model.editorMode = .edit(item)
                    }
                    .buttonStyle(PillButtonStyle(kind: .primary, height: 30))

                    Menu {
                        Button(item.pinned ? "Unpin" : "Pin to Top") {
                            Task { await model.togglePinned(item.id) }
                        }
                        Button("Duplicate") {
                            Task { await model.duplicateItem(item) }
                        }
                        Divider()
                        Button("Move to Trash", role: .destructive) {
                            Task { await model.trashItem(item.id) }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(A.body)
                            .frame(width: 30, height: 30)
                            .background(A.control, in: Circle())
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }
            }
        }
    }

    private func trashBanner(_ item: VaultItem) -> some View {
        HStack {
            Image(systemName: "trash.fill").foregroundStyle(A.danger)
            Text("This item is in Trash.")
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(A.text)
            Spacer()
            Button("Restore") { Task { await model.restoreItem(item.id) } }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 26))
            Button("Delete Forever") { Task { await model.purgeItem(item.id) } }
                .buttonStyle(PillButtonStyle(kind: .danger, height: 26))
        }
        .padding(12)
        .background(A.danger.opacity(0.1), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    // MARK: - Type-Specific Views

    @ViewBuilder
    private func payloadSection(_ item: VaultItem) -> some View {
        switch item.payload {
        case .login(let l):
            loginView(item: item, data: l)
        case .card(let c):
            cardView(item: item, data: c)
        case .identity(let i):
            identityView(item: item, data: i)
        case .apiKey(let a):
            apiKeyView(item: item, data: a)
        case .sshKey(let s):
            sshKeyView(item: item, data: s)
        case .cryptoRecovery(let c):
            cryptoView(item: item, data: c)
        case .bankAccount(let b):
            bankView(item: item, data: b)
        case .secureNote(let n):
            noteView(item: item, data: n)
        }
    }

    private func loginView(item: VaultItem, data: LoginData) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if let totp = model.selectedTotp {
                TotpRingCard(totp: totp) {
                    model.copySecret(totp.code, label: "2FA code", sensitive: true, itemID: item.id)
                }
            }

            VStack(spacing: 1) {
                fieldRow(
                    key: "username",
                    label: "Username / Email",
                    value: data.username,
                    sensitive: false,
                    mono: true,
                    itemID: item.id
                )
                Divider().overlay(A.hairline)
                passwordRow(password: data.password, itemID: item.id)
            }
            .well(radius: 13)

            if !data.urls.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    SectionLabel("Websites")
                    FlowChips(items: data.urls) { urlStr in
                        Button {
                            let target = urlStr.contains("://") ? urlStr : "https://\(urlStr)"
                            if let url = URL(string: target) {
                                NSWorkspace.shared.open(url)
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "globe")
                                    .font(.system(size: 11))
                                    .foregroundStyle(A.accent)
                                Text(urlStr)
                                    .font(A.mono(12))
                                    .foregroundStyle(A.text)
                                    .lineLimit(1)
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundStyle(A.faint)
                            }
                            .padding(.horizontal, 11)
                            .frame(height: 30)
                            .background(A.raised, in: Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.top, 4)
            }
        }
    }

    private func cardView(item: VaultItem, data: CardData) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            TitaniumCardView(
                title: item.title,
                card: data,
                revealed: revealedFields.contains("card_number"),
                onToggleReveal: { toggleReveal("card_number") },
                onCopyNumber: {
                    model.copySecret(data.number, label: "card number", sensitive: true, itemID: item.id)
                }
            )

            VStack(spacing: 1) {
                fieldRow(key: "holder", label: "Cardholder", value: data.cardholder, sensitive: false, mono: false, itemID: item.id)
                Divider().overlay(A.hairline)
                fieldRow(key: "card_number", label: "Card Number", value: AFormat.formatCardNumber(data.number, masked: false), rawCopy: data.number, sensitive: true, mono: true, itemID: item.id)
                Divider().overlay(A.hairline)
                HStack(spacing: 1) {
                    fieldRow(key: "exp", label: "Expiration", value: "\(data.expMonth)/\(data.expYear)", sensitive: false, mono: true, itemID: item.id)
                    Divider().overlay(A.hairline)
                    fieldRow(key: "cvv", label: "Security Code (CVV)", value: data.cvv, sensitive: true, mono: true, itemID: item.id)
                }
                if !data.pin.isEmpty || !data.billingZip.isEmpty {
                    Divider().overlay(A.hairline)
                    HStack(spacing: 1) {
                        fieldRow(key: "pin", label: "PIN", value: data.pin, sensitive: true, mono: true, itemID: item.id)
                        Divider().overlay(A.hairline)
                        fieldRow(key: "zip", label: "Billing Postcode", value: data.billingZip, sensitive: false, mono: true, itemID: item.id)
                    }
                }
            }
            .well(radius: 13)
        }
    }

    private func identityView(item: VaultItem, data: IdentityData) -> some View {
        VStack(spacing: 1) {
            fieldRow(key: "id_name", label: "Full Name", value: data.fullName, sensitive: false, mono: false, itemID: item.id)
            Divider().overlay(A.hairline)
            fieldRow(key: "id_doctype", label: "Document Type", value: data.documentType, sensitive: false, mono: false, itemID: item.id)
            Divider().overlay(A.hairline)
            fieldRow(key: "id_docnum", label: "Document Number", value: data.documentNumber, sensitive: true, mono: true, itemID: item.id)
            Divider().overlay(A.hairline)
            HStack(spacing: 1) {
                fieldRow(key: "id_dob", label: "Date of Birth", value: data.dateOfBirth, sensitive: false, mono: true, itemID: item.id)
                Divider().overlay(A.hairline)
                fieldRow(key: "id_country", label: "Issuing Country", value: data.issuingCountry, sensitive: false, mono: false, itemID: item.id)
            }
            Divider().overlay(A.hairline)
            HStack(spacing: 1) {
                fieldRow(key: "id_issue", label: "Issued", value: data.issueDate, sensitive: false, mono: true, itemID: item.id)
                Divider().overlay(A.hairline)
                fieldRow(key: "id_exp", label: "Expires", value: data.expiryDate, sensitive: false, mono: true, itemID: item.id)
            }
            Divider().overlay(A.hairline)
            fieldRow(key: "id_email", label: "Email", value: data.email, sensitive: false, mono: true, itemID: item.id)
            Divider().overlay(A.hairline)
            fieldRow(key: "id_phone", label: "Phone", value: data.phone, sensitive: false, mono: true, itemID: item.id)
            if !data.address.isEmpty {
                Divider().overlay(A.hairline)
                fieldRow(key: "id_addr", label: "Address", value: data.address, sensitive: false, mono: false, itemID: item.id)
            }
        }
        .well(radius: 13)
    }

    private func apiKeyView(item: VaultItem, data: ApiKeyData) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                let envColor: Color = switch data.environment.lowercased() {
                case "production", "prod": A.danger
                case "staging": A.warn
                default: A.ok
                }
                if !data.environment.isEmpty {
                    HStack(spacing: 5) {
                        Dot(color: envColor, glow: true, size: 6)
                        Text(data.environment.uppercased())
                            .font(A.mono(10.5, weight: .semibold))
                            .foregroundStyle(envColor)
                    }
                    .padding(.horizontal, 10)
                    .frame(height: 24)
                    .background(envColor.opacity(0.13), in: Capsule())
                }
                Spacer()
                Button {
                    let varName = data.envVarName.isEmpty
                        ? "\(item.title.uppercased().replacingOccurrences(of: " ", with: "_"))_API_KEY"
                        : data.envVarName
                    let line = "\(varName)=\(data.secret)"
                    model.copySecret(line, label: ".env line", sensitive: true, itemID: item.id)
                } label: {
                    Label("Copy as .env", systemImage: "terminal")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 28))
            }

            VStack(spacing: 1) {
                fieldRow(key: "api_provider", label: "Provider / Service", value: data.provider, sensitive: false, mono: false, itemID: item.id)
                Divider().overlay(A.hairline)
                fieldRow(key: "api_keyid", label: "Key ID / Public Prefix", value: data.keyId, sensitive: false, mono: true, itemID: item.id)
                Divider().overlay(A.hairline)
                fieldRow(key: "api_secret", label: "Secret Token", value: data.secret, sensitive: true, mono: true, itemID: item.id)
                if !data.envVarName.isEmpty {
                    Divider().overlay(A.hairline)
                    fieldRow(key: "api_env", label: "Environment Variable", value: data.envVarName, sensitive: false, mono: true, itemID: item.id)
                }
                if !data.endpoint.isEmpty {
                    Divider().overlay(A.hairline)
                    fieldRow(key: "api_end", label: "Endpoint URL", value: data.endpoint, sensitive: false, mono: true, itemID: item.id)
                }
                if !data.expiresAt.isEmpty {
                    Divider().overlay(A.hairline)
                    fieldRow(key: "api_exp", label: "Expires", value: data.expiresAt, sensitive: false, mono: true, itemID: item.id)
                }
            }
            .well(radius: 13)
        }
    }

    private func sshKeyView(item: VaultItem, data: SshKeyData) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(spacing: 1) {
                HStack(spacing: 1) {
                    fieldRow(key: "ssh_type", label: "Algorithm", value: data.keyType, sensitive: false, mono: true, itemID: item.id)
                    Divider().overlay(A.hairline)
                    fieldRow(key: "ssh_host", label: "Host Alias", value: data.hostAlias, sensitive: false, mono: true, itemID: item.id)
                }
                if !data.fingerprint.isEmpty {
                    Divider().overlay(A.hairline)
                    fieldRow(key: "ssh_fp", label: "Fingerprint", value: data.fingerprint, sensitive: false, mono: true, itemID: item.id)
                }
                if !data.passphrase.isEmpty {
                    Divider().overlay(A.hairline)
                    fieldRow(key: "ssh_pass", label: "Key Passphrase", value: data.passphrase, sensitive: true, mono: true, itemID: item.id)
                }
            }
            .well(radius: 13)

            if !data.publicKey.isEmpty {
                multilineBlock(key: "ssh_pub", label: "Public Key", content: data.publicKey, sensitive: false, itemID: item.id)
            }
            if !data.privateKey.isEmpty {
                multilineBlock(key: "ssh_priv", label: "Private Key", content: data.privateKey, sensitive: true, itemID: item.id)
            }
        }
    }

    private func cryptoView(item: VaultItem, data: CryptoRecoveryData) -> some View {
        let words = data.seedPhrase.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        let seedShown = revealedFields.contains("seed_grid")

        return VStack(alignment: .leading, spacing: 14) {
            VStack(spacing: 1) {
                if !data.network.isEmpty {
                    fieldRow(key: "cr_net", label: "Network / Account", value: data.network, sensitive: false, mono: false, itemID: item.id)
                    Divider().overlay(A.hairline)
                }
                if !data.walletAddress.isEmpty {
                    fieldRow(key: "cr_addr", label: "Wallet Address", value: data.walletAddress, sensitive: false, mono: true, itemID: item.id)
                }
                if !data.privateKey.isEmpty {
                    Divider().overlay(A.hairline)
                    fieldRow(key: "cr_pk", label: "Private Key", value: data.privateKey, sensitive: true, mono: true, itemID: item.id)
                }
            }
            .well(radius: 13)

            if !words.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        SectionLabel("Recovery Seed Phrase (\(words.count) words)")
                        Spacer()
                        Button(seedShown ? "Hide" : "Reveal") {
                            toggleReveal("seed_grid")
                        }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))

                        Button("Copy Phrase") {
                            model.copySecret(data.seedPhrase, label: "recovery phrase", sensitive: true, itemID: item.id)
                        }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                    }

                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 8) {
                        ForEach(Array(words.enumerated()), id: \.offset) { idx, word in
                            HStack(spacing: 6) {
                                Text("\(idx + 1)")
                                    .font(A.mono(10.5))
                                    .foregroundStyle(A.faint)
                                    .frame(width: 18, alignment: .trailing)
                                Text(seedShown ? word : "••••••")
                                    .font(A.mono(12.5, weight: .medium))
                                    .foregroundStyle(A.text)
                                    .blur(radius: seedShown ? 0 : 4)
                                Spacer()
                            }
                            .padding(.horizontal, 10)
                            .frame(height: 32)
                            .background(A.raised, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        }
                    }
                }
                .padding(14)
                .well(radius: 13)
            }

            if !data.backupCodes.isEmpty {
                multilineBlock(key: "cr_codes", label: "Backup Recovery Codes", content: data.backupCodes.joined(separator: "\n"), sensitive: true, itemID: item.id)
            }
        }
    }

    private func bankView(item: VaultItem, data: BankAccountData) -> some View {
        VStack(spacing: 1) {
            fieldRow(key: "bk_name", label: "Bank Name", value: data.bankName, sensitive: false, mono: false, itemID: item.id)
            Divider().overlay(A.hairline)
            HStack(spacing: 1) {
                fieldRow(key: "bk_holder", label: "Account Holder", value: data.accountHolder, sensitive: false, mono: false, itemID: item.id)
                Divider().overlay(A.hairline)
                fieldRow(key: "bk_type", label: "Account Type", value: data.accountType, sensitive: false, mono: false, itemID: item.id)
            }
            Divider().overlay(A.hairline)
            HStack(spacing: 1) {
                fieldRow(key: "bk_bsb", label: "BSB / Routing", value: data.routingOrBsb, sensitive: false, mono: true, itemID: item.id)
                Divider().overlay(A.hairline)
                fieldRow(key: "bk_num", label: "Account Number", value: data.accountNumber, sensitive: true, mono: true, itemID: item.id)
            }
            if !data.swiftBic.isEmpty || !data.iban.isEmpty {
                Divider().overlay(A.hairline)
                HStack(spacing: 1) {
                    fieldRow(key: "bk_swift", label: "SWIFT / BIC", value: data.swiftBic, sensitive: false, mono: true, itemID: item.id)
                    Divider().overlay(A.hairline)
                    fieldRow(key: "bk_iban", label: "IBAN", value: data.iban, sensitive: true, mono: true, itemID: item.id)
                }
            }
        }
        .well(radius: 13)
    }

    private func noteView(item: VaultItem, data: SecureNoteData) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if !data.subtitle.isEmpty {
                Text(data.subtitle)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(A.muted)
            }
            multilineBlock(key: "note_body", label: "Encrypted Note", content: data.body, sensitive: false, itemID: item.id)
        }
    }

    // MARK: - Shared Field Building Blocks

    private func passwordRow(password: String, itemID: String) -> some View {
        let shown = revealedFields.contains("password")
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text("PASSWORD")
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(0.8)
                    .foregroundStyle(A.faint)
                if password.isEmpty {
                    Text("—").font(A.mono(13.5)).foregroundStyle(A.faint)
                } else if shown {
                    PasswordColorText(password: password, size: 14)
                } else {
                    Text(String(repeating: "•", count: min(max(password.count, 10), 22)))
                        .font(A.mono(14, weight: .medium))
                        .foregroundStyle(A.body)
                }
            }
            Spacer()
            if !password.isEmpty {
                Button {
                    toggleReveal("password")
                } label: {
                    Image(systemName: shown ? "eye.slash" : "eye")
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.muted)
                        .frame(width: 28, height: 28)
                        .background(A.raised, in: Circle())
                }
                .buttonStyle(.plain)
                .help(shown ? "Hide password" : "Reveal password")

                Button {
                    model.copySecret(password, label: "password", sensitive: true, itemID: itemID)
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 12))
                        .foregroundStyle(A.accent)
                        .frame(width: 28, height: 28)
                        .background(A.accent.opacity(0.14), in: Circle())
                }
                .buttonStyle(.plain)
                .help("Copy password")
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    private func fieldRow(key: String, label: String, value: String, rawCopy: String? = nil, sensitive: Bool, mono: Bool, itemID: String) -> some View {
        let shown = !sensitive || revealedFields.contains(key)
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(label.uppercased())
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(0.8)
                    .foregroundStyle(A.faint)
                if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text("—")
                        .font(mono ? A.mono(13.5) : .system(size: 13.5))
                        .foregroundStyle(A.faint)
                } else {
                    Text(shown ? value : String(repeating: "•", count: min(max(value.count, 8), 18)))
                        .font(mono ? A.mono(13.5, weight: .medium) : .system(size: 13.5, weight: .medium))
                        .foregroundStyle(A.text)
                        .textSelection(.enabled)
                        .lineLimit(3)
                }
            }
            Spacer(minLength: 8)
            if !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                if sensitive {
                    Button {
                        toggleReveal(key)
                    } label: {
                        Image(systemName: shown ? "eye.slash" : "eye")
                            .font(.system(size: 12))
                            .foregroundStyle(A.muted)
                            .frame(width: 26, height: 26)
                            .background(A.raised, in: Circle())
                    }
                    .buttonStyle(.plain)
                }
                Button {
                    model.copySecret(rawCopy ?? value, label: label.lowercased(), sensitive: sensitive, itemID: itemID)
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 11.5))
                        .foregroundStyle(A.body)
                        .frame(width: 26, height: 26)
                        .background(A.raised, in: Circle())
                }
                .buttonStyle(.plain)
                .help("Copy \(label)")
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func multilineBlock(key: String, label: String, content: String, sensitive: Bool, itemID: String) -> some View {
        let shown = !sensitive || revealedFields.contains(key)
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                SectionLabel(label)
                Spacer()
                if sensitive {
                    Button(shown ? "Hide" : "Reveal") { toggleReveal(key) }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                }
                Button("Copy") {
                    model.copySecret(content, label: label.lowercased(), sensitive: sensitive, itemID: itemID)
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
            }
            Text(shown ? content : "••••••••••••••••••••••••••••••••\n••••••••••••••••••••••••••••••••")
                .font(A.mono(12.5))
                .foregroundStyle(A.body)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .background(A.raised.opacity(0.45), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .padding(14)
        .well(radius: 13)
    }

    private func customFieldsSection(_ item: VaultItem) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Custom Fields")
            VStack(spacing: 1) {
                ForEach(Array(item.customFields.enumerated()), id: \.element.id) { idx, field in
                    if idx > 0 { Divider().overlay(A.hairline) }
                    fieldRow(
                        key: "cf-\(field.id)",
                        label: field.label.isEmpty ? "Field" : field.label,
                        value: field.value,
                        sensitive: field.kind == .concealed || field.kind == .totp,
                        mono: field.kind != .text,
                        itemID: item.id
                    )
                }
            }
            .well(radius: 13)
        }
    }

    private func attachmentsSection(_ item: VaultItem) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionLabel("Encrypted Attachments (\(item.attachments.count))")
                Spacer()
                if !item.isTrashed {
                    Button {
                        let panel = NSOpenPanel()
                        panel.allowsMultipleSelection = true
                        panel.canChooseDirectories = false
                        panel.canChooseFiles = true
                        if panel.runModal() == .OK {
                            let urls = panel.urls
                            Task {
                                for u in urls {
                                    await model.attachFile(to: item.id, url: u)
                                }
                            }
                        }
                    } label: {
                        Label("Attach File", systemImage: "paperclip")
                    }
                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                }
            }

            if item.attachments.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "lock.doc")
                        .font(.system(size: 13))
                        .foregroundStyle(dropTargeted ? A.accent : A.faint)
                    Text(dropTargeted ? "Drop file to encrypt inside AXIONDB2" : "Drop files here (PDFs, recovery kits, certificates) — AES-256-GCM encrypted & synced")
                        .font(.system(size: 11.5))
                        .foregroundStyle(dropTargeted ? A.accent : A.faint)
                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(
                            dropTargeted ? A.accent : A.hairline,
                            style: StrokeStyle(lineWidth: 1, dash: [4, 4])
                        )
                )
            } else {
                VStack(spacing: 1) {
                    ForEach(Array(item.attachments.enumerated()), id: \.element.id) { idx, att in
                        if idx > 0 { Divider().overlay(A.hairline) }
                        HStack(spacing: 10) {
                            Image(systemName: attachmentIcon(att.mimeType))
                                .font(.system(size: 14))
                                .foregroundStyle(A.accent)
                                .frame(width: 28, height: 28)
                                .background(A.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 7, style: .continuous))

                            VStack(alignment: .leading, spacing: 2) {
                                Text(att.filename)
                                    .font(.system(size: 12.5, weight: .medium))
                                    .foregroundStyle(A.text)
                                    .lineLimit(1)
                                Text("\(ByteCountFormatter.string(fromByteCount: Int64(att.sizeBytes), countStyle: .file)) · sha256:\(att.sha256.prefix(10))…")
                                    .font(A.mono(10.5))
                                    .foregroundStyle(A.faint)
                            }
                            Spacer()
                            Button {
                                Task { await model.exportAttachment(itemId: item.id, attachment: att) }
                            } label: {
                                Label("Save", systemImage: "arrow.down.circle")
                            }
                            .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))

                            if !item.isTrashed {
                                Button {
                                    Task { await model.deleteAttachment(itemId: item.id, attachment: att) }
                                } label: {
                                    Image(systemName: "trash")
                                        .font(.system(size: 11))
                                        .foregroundStyle(A.danger)
                                        .frame(width: 24, height: 24)
                                        .background(A.danger.opacity(0.12), in: Circle())
                                }
                                .buttonStyle(.plain)
                                .help("Delete attachment")
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                    }
                }
                .well(radius: 13)
            }
        }
        .onDrop(of: [.fileURL], isTargeted: $dropTargeted) { providers in
            guard !item.isTrashed else { return false }
            for provider in providers {
                _ = provider.loadObject(ofClass: URL.self) { url, _ in
                    guard let url else { return }
                    Task { @MainActor in
                        await model.attachFile(to: item.id, url: url)
                    }
                }
            }
            return true
        }
    }

    private func attachmentIcon(_ mime: String) -> String {
        if mime.contains("pdf") { return "doc.richtext.fill" }
        if mime.hasPrefix("image/") { return "photo.fill" }
        if mime.contains("pem") || mime.contains("pkcs12") { return "key.viewfinder" }
        if mime.contains("zip") { return "doc.zipper" }
        return "lock.doc.fill"
    }

    private func notesSection(_ item: VaultItem) -> some View {
        multilineBlock(key: "item_notes", label: "Notes", content: item.notes, sensitive: false, itemID: item.id)
    }

    private func tagsSection(_ item: VaultItem) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Tags")
            FlowChips(items: item.tags) { tag in
                Text("#\(tag)")
                    .font(A.mono(11.5, weight: .medium))
                    .foregroundStyle(A.accent)
                    .padding(.horizontal, 10)
                    .frame(height: 24)
                    .background(A.accent.opacity(0.12), in: Capsule())
            }
        }
    }

    private func metadataFooter(_ item: VaultItem) -> some View {
        HStack(spacing: 18) {
            Label("Created \(AFormat.full(ms: item.createdMs))", systemImage: "calendar")
            Label("Modified \(AFormat.full(ms: item.updatedMs))", systemImage: "pencil")
            if item.lastUsedMs > 0 {
                Label("Used \(AFormat.ago(ms: item.lastUsedMs))", systemImage: "clock")
            }
            Spacer()
        }
        .font(.system(size: 11))
        .foregroundStyle(A.faint)
        .padding(.top, 6)
    }

    private func toggleReveal(_ key: String) {
        if revealedFields.contains(key) {
            revealedFields.remove(key)
        } else {
            revealedFields.insert(key)
        }
    }
}

/// Simple horizontal wrapping row for URL & Tag chips.
struct FlowChips<Content: View>: View {
    var items: [String]
    @ViewBuilder var content: (String) -> Content

    var body: some View {
        HStack(spacing: 8) {
            ForEach(items, id: \.self) { item in
                content(item)
            }
        }
    }
}
