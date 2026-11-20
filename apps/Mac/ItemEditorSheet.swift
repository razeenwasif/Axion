import AxionKit
import SwiftUI

struct ItemEditorSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let mode: AppModel.EditorMode

    @State private var id: String = UUID().uuidString
    @State private var kind: ItemKind = .login
    @State private var title: String = ""
    @State private var notes: String = ""
    @State private var tagsText: String = ""
    @State private var favorite: Bool = false
    @State private var customFields: [CustomField] = []

    // Type-specific state
    @State private var login = LoginData()
    @State private var urlsText: String = ""
    @State private var card = CardData()
    @State private var identity = IdentityData()
    @State private var apiKey = ApiKeyData()
    @State private var sshKey = SshKeyData()
    @State private var crypto = CryptoRecoveryData()
    @State private var backupCodesText: String = ""
    @State private var bank = BankAccountData()
    @State private var note = SecureNoteData()

    @State private var createdMs: UInt64 = 0
    @State private var saving = false

    private var isEditing: Bool {
        if case .edit = mode { return true }
        return false
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                ItemBadgeIcon(kind: kind, title: title.isEmpty ? A.singularLabel(for: kind) : title, size: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text(isEditing ? "Edit \(A.singularLabel(for: kind))" : "New \(A.singularLabel(for: kind))")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(A.text)
                    Text("Encrypted locally with AES-256-GCM and synced automatically.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(A.faint)
                }
                Spacer()
                if !isEditing {
                    Picker("Type", selection: $kind) {
                        ForEach(ItemKind.allCases) { k in
                            Text(A.singularLabel(for: k)).tag(k)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 155)
                }
            }
            .padding(18)

            Divider().overlay(A.hairline)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    editorField("Title", placeholder: titlePlaceholder, text: $title)

                    kindFields

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            SectionLabel("Custom Fields")
                            Spacer()
                            Button {
                                customFields.append(CustomField(label: "", value: "", kind: .concealed))
                            } label: {
                                Label("Add Field", systemImage: "plus")
                            }
                            .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                        }

                        ForEach($customFields) { $cf in
                            HStack(spacing: 8) {
                                TextField("Label", text: $cf.label)
                                    .textFieldStyle(.plain)
                                    .font(.system(size: 12.5))
                                    .padding(.horizontal, 10)
                                    .frame(width: 140, height: 32)
                                    .background(A.well, in: RoundedRectangle(cornerRadius: 8))
                                TextField("Value", text: $cf.value)
                                    .textFieldStyle(.plain)
                                    .font(A.mono(12.5))
                                    .padding(.horizontal, 10)
                                    .frame(height: 32)
                                    .background(A.well, in: RoundedRectangle(cornerRadius: 8))
                                Picker("", selection: $cf.kind) {
                                    Text("Text").tag(FieldKind.text)
                                    Text("Secret").tag(FieldKind.concealed)
                                    Text("TOTP").tag(FieldKind.totp)
                                    Text("URL").tag(FieldKind.url)
                                    Text("Date").tag(FieldKind.date)
                                }
                                .labelsHidden()
                                .frame(width: 84)
                                Button {
                                    customFields.removeAll { $0.id == cf.id }
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                        .foregroundStyle(A.danger.opacity(0.8))
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }

                    editorField("Tags (comma separated)", placeholder: "work, finance, production", text: $tagsText)

                    VStack(alignment: .leading, spacing: 5) {
                        Text("Notes")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(A.muted)
                        TextEditor(text: $notes)
                            .font(A.mono(12.5))
                            .scrollContentBackground(.hidden)
                            .padding(8)
                            .frame(minHeight: 74)
                            .background(A.well, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                }
                .padding(18)
            }

            Divider().overlay(A.hairline)

            HStack {
                Toggle("Favorite", isOn: $favorite)
                    .toggleStyle(.checkbox)
                    .font(.system(size: 12.5))
                    .foregroundStyle(A.body)
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))
                    .keyboardShortcut(.cancelAction)
                Button(saving ? "Saving…" : "Save Item") {
                    Task { await save() }
                }
                .buttonStyle(PillButtonStyle(kind: .primary, height: 30))
                .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty || saving)
                .keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(width: 580, height: 640)
        .background(A.island)
        .foregroundStyle(A.body)
        .onAppear(perform: populate)
    }

    @ViewBuilder
    private var kindFields: some View {
        switch kind {
        case .login:
            editorField("Username / Email", placeholder: "you@example.com", text: $login.username, mono: true)
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text("Password").font(.system(size: 11, weight: .medium)).foregroundStyle(A.muted)
                    Spacer()
                    Button {
                        Task {
                            if let sec = try? await model.client.generatePassword() {
                                login.password = sec.value
                            }
                        }
                    } label: {
                        Label("Generate Strong", systemImage: "sparkles")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(A.accent)
                    }
                    .buttonStyle(.plain)
                }
                TextField("Password", text: $login.password)
                    .textFieldStyle(.plain)
                    .font(A.mono(13))
                    .padding(.horizontal, 11)
                    .frame(height: 34)
                    .background(A.well, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            }
            editorField("Websites (comma or newline separated)", placeholder: "https://github.com", text: $urlsText, mono: true)
            editorField("TOTP 2FA Secret or otpauth:// URI", placeholder: "JBSWY3DPEHPK3PXP or otpauth://totp/...", text: $login.totp, mono: true)

        case .card:
            editorField("Cardholder Name", placeholder: "RAZEEN WASIF", text: $card.cardholder)
            editorField("Card Number", placeholder: "4532 •••• •••• 1234", text: $card.number, mono: true)
            HStack(spacing: 10) {
                editorField("Brand", placeholder: "Visa / Amex / Mastercard", text: $card.brand)
                editorField("Exp Month", placeholder: "08", text: $card.expMonth, mono: true)
                editorField("Exp Year", placeholder: "2029", text: $card.expYear, mono: true)
            }
            HStack(spacing: 10) {
                editorField("CVV", placeholder: "123", text: $card.cvv, mono: true)
                editorField("PIN", placeholder: "Optional", text: $card.pin, mono: true)
                editorField("Billing Postcode", placeholder: "2601", text: $card.billingZip, mono: true)
            }

        case .identity:
            editorField("Full Name", placeholder: "Full legal name", text: $identity.fullName)
            HStack(spacing: 10) {
                editorField("Document Type", placeholder: "Passport / Driver License / TFN", text: $identity.documentType)
                editorField("Document Number", placeholder: "Number", text: $identity.documentNumber, mono: true)
            }
            HStack(spacing: 10) {
                editorField("Date of Birth", placeholder: "YYYY-MM-DD", text: $identity.dateOfBirth, mono: true)
                editorField("Issuing Country", placeholder: "Australia", text: $identity.issuingCountry)
            }
            HStack(spacing: 10) {
                editorField("Issue Date", placeholder: "YYYY-MM-DD", text: $identity.issueDate, mono: true)
                editorField("Expiry Date", placeholder: "YYYY-MM-DD", text: $identity.expiryDate, mono: true)
            }
            HStack(spacing: 10) {
                editorField("Email", placeholder: "Email", text: $identity.email, mono: true)
                editorField("Phone", placeholder: "+61 ...", text: $identity.phone, mono: true)
            }
            editorField("Address", placeholder: "Street, City, Postcode", text: $identity.address)

        case .apiKey:
            HStack(spacing: 10) {
                editorField("Provider", placeholder: "OpenAI / AWS / Stripe / Cloudflare", text: $apiKey.provider)
                editorField("Environment", placeholder: "production / staging / dev", text: $apiKey.environment)
            }
            editorField("Key ID / Prefix", placeholder: "AKIA... or pk_live_...", text: $apiKey.keyId, mono: true)
            editorField("Secret Token", placeholder: "sk-...", text: $apiKey.secret, mono: true)
            HStack(spacing: 10) {
                editorField("Env Variable Name", placeholder: "OPENAI_API_KEY", text: $apiKey.envVarName, mono: true)
                editorField("Expires (YYYY-MM-DD)", placeholder: "Optional", text: $apiKey.expiresAt, mono: true)
            }
            editorField("Endpoint URL", placeholder: "https://api.example.com", text: $apiKey.endpoint, mono: true)

        case .sshKey:
            HStack(spacing: 10) {
                editorField("Key Type", placeholder: "ed25519", text: $sshKey.keyType, mono: true)
                editorField("Host Alias", placeholder: "mini / prod-box", text: $sshKey.hostAlias, mono: true)
            }
            editorField("Fingerprint", placeholder: "SHA256:...", text: $sshKey.fingerprint, mono: true)
            editorField("Passphrase", placeholder: "Optional key passphrase", text: $sshKey.passphrase, mono: true)
            editorMultiline("Public Key", text: $sshKey.publicKey)
            editorMultiline("Private Key", text: $sshKey.privateKey)

        case .cryptoRecovery:
            HStack(spacing: 10) {
                editorField("Network / Service", placeholder: "Ethereum / Bitcoin / Proton / GitHub", text: $crypto.network)
                editorField("Wallet Address", placeholder: "0x... or bc1...", text: $crypto.walletAddress, mono: true)
            }
            editorMultiline("Recovery Seed Phrase (space separated words)", text: $crypto.seedPhrase)
            editorField("Private Key (optional)", placeholder: "Hex or WIF key", text: $crypto.privateKey, mono: true)
            editorMultiline("Backup Recovery Codes (one per line)", text: $backupCodesText)

        case .bankAccount:
            HStack(spacing: 10) {
                editorField("Bank Name", placeholder: "CommBank / Wise / Chase", text: $bank.bankName)
                editorField("Account Type", placeholder: "Checking / Savings", text: $bank.accountType)
            }
            editorField("Account Holder", placeholder: "Account owner", text: $bank.accountHolder)
            HStack(spacing: 10) {
                editorField("BSB / Routing Number", placeholder: "062-000", text: $bank.routingOrBsb, mono: true)
                editorField("Account Number", placeholder: "Account number", text: $bank.accountNumber, mono: true)
            }
            HStack(spacing: 10) {
                editorField("SWIFT / BIC", placeholder: "CTBAAU2S", text: $bank.swiftBic, mono: true)
                editorField("IBAN", placeholder: "Optional", text: $bank.iban, mono: true)
            }

        case .secureNote:
            editorField("Subtitle / Category", placeholder: "Wi-Fi / Tax / License / Medical", text: $note.subtitle)
            editorMultiline("Encrypted Content", text: $note.body, height: 150)
        }
    }

    private func editorField(_ label: String, placeholder: String, text: Binding<String>, mono: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(A.muted)
            TextField(placeholder, text: text)
                .textFieldStyle(.plain)
                .font(mono ? A.mono(13) : .system(size: 13))
                .padding(.horizontal, 11)
                .frame(height: 34)
                .background(A.well, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
    }

    private func editorMultiline(_ label: String, text: Binding<String>, height: CGFloat = 90) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(A.muted)
            TextEditor(text: text)
                .font(A.mono(12.5))
                .scrollContentBackground(.hidden)
                .padding(8)
                .frame(minHeight: height)
                .background(A.well, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
    }

    private var titlePlaceholder: String {
        switch kind {
        case .login: "GitHub, Proton, AWS Console…"
        case .card: "Personal Platinum Visa"
        case .identity: "Australian Passport"
        case .apiKey: "OpenAI Production Key"
        case .sshKey: "Mac mini ed25519"
        case .cryptoRecovery: "Hardware Wallet Seed"
        case .bankAccount: "Primary Everyday Account"
        case .secureNote: "Home Server Recovery Notes"
        }
    }

    private func populate() {
        switch mode {
        case .create(let k):
            kind = k
        case .edit(let item):
            id = item.id
            kind = item.payload.kind
            title = item.title
            notes = item.notes
            tagsText = item.tags.joined(separator: ", ")
            favorite = item.favorite
            customFields = item.customFields
            createdMs = item.createdMs
            switch item.payload {
            case .login(let l):
                login = l
                urlsText = l.urls.joined(separator: ", ")
            case .card(let c): card = c
            case .identity(let i): identity = i
            case .apiKey(let a): apiKey = a
            case .sshKey(let s): sshKey = s
            case .cryptoRecovery(let c):
                crypto = c
                backupCodesText = c.backupCodes.joined(separator: "\n")
            case .bankAccount(let b): bank = b
            case .secureNote(let n): note = n
            }
        }
    }

    private func save() async {
        saving = true
        defer { saving = false }

        let tags = tagsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        let payload: ItemPayload
        switch kind {
        case .login:
            var l = login
            l.urls = urlsText
                .split { $0 == "," || $0 == "\n" }
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            payload = .login(l)
        case .card:
            payload = .card(card)
        case .identity:
            payload = .identity(identity)
        case .apiKey:
            payload = .apiKey(apiKey)
        case .sshKey:
            payload = .sshKey(sshKey)
        case .cryptoRecovery:
            var c = crypto
            c.backupCodes = backupCodesText
                .split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            payload = .cryptoRecovery(c)
        case .bankAccount:
            payload = .bankAccount(bank)
        case .secureNote:
            payload = .secureNote(note)
        }

        let item = VaultItem(
            id: id,
            title: title.trimmingCharacters(in: .whitespacesAndNewlines),
            payload: payload,
            notes: notes,
            tags: tags,
            favorite: favorite,
            pinned: false,
            customFields: customFields.filter { !$0.label.trimmingCharacters(in: .whitespaces).isEmpty || !$0.value.isEmpty },
            createdMs: createdMs,
            updatedMs: 0,
            lastUsedMs: 0,
            trashedMs: nil
        )
        await model.saveItem(item)
        dismiss()
    }
}
