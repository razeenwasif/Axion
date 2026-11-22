import Foundation

public enum ItemKind: String, Codable, CaseIterable, Sendable, Identifiable, Hashable {
    case login
    case card
    case identity
    case apiKey = "api_key"
    case sshKey = "ssh_key"
    case cryptoRecovery = "crypto_recovery"
    case bankAccount = "bank_account"
    case secureNote = "secure_note"

    public var id: String { rawValue }
}

public enum FieldKind: String, Codable, CaseIterable, Sendable, Hashable {
    case text
    case concealed
    case totp
    case url
    case date
}

public struct CustomField: Codable, Sendable, Identifiable, Hashable {
    public var id: String
    public var label: String
    public var value: String
    public var kind: FieldKind

    public init(id: String = UUID().uuidString, label: String = "", value: String = "", kind: FieldKind = .text) {
        self.id = id
        self.label = label
        self.value = value
        self.kind = kind
    }
}

public struct LoginData: Codable, Sendable, Hashable {
    public var username: String
    public var password: String
    public var urls: [String]
    public var totp: String
    public var fluxId: String?

    enum CodingKeys: String, CodingKey {
        case username, password, urls, totp
        case fluxId = "flux_id"
    }

    public init(username: String = "", password: String = "", urls: [String] = [], totp: String = "", fluxId: String? = nil) {
        self.username = username
        self.password = password
        self.urls = urls
        self.totp = totp
        self.fluxId = fluxId
    }
}

public struct CardData: Codable, Sendable, Hashable {
    public var cardholder: String
    public var number: String
    public var brand: String
    public var expMonth: String
    public var expYear: String
    public var cvv: String
    public var pin: String
    public var billingZip: String

    enum CodingKeys: String, CodingKey {
        case cardholder, number, brand, cvv, pin
        case expMonth = "exp_month"
        case expYear = "exp_year"
        case billingZip = "billing_zip"
    }

    public init(cardholder: String = "", number: String = "", brand: String = "", expMonth: String = "", expYear: String = "", cvv: String = "", pin: String = "", billingZip: String = "") {
        self.cardholder = cardholder
        self.number = number
        self.brand = brand
        self.expMonth = expMonth
        self.expYear = expYear
        self.cvv = cvv
        self.pin = pin
        self.billingZip = billingZip
    }
}

public struct IdentityData: Codable, Sendable, Hashable {
    public var fullName: String
    public var email: String
    public var phone: String
    public var dateOfBirth: String
    public var address: String
    public var documentType: String
    public var documentNumber: String
    public var issuingCountry: String
    public var issueDate: String
    public var expiryDate: String

    enum CodingKeys: String, CodingKey {
        case email, phone, address
        case fullName = "full_name"
        case dateOfBirth = "date_of_birth"
        case documentType = "document_type"
        case documentNumber = "document_number"
        case issuingCountry = "issuing_country"
        case issueDate = "issue_date"
        case expiryDate = "expiry_date"
    }

    public init(fullName: String = "", email: String = "", phone: String = "", dateOfBirth: String = "", address: String = "", documentType: String = "", documentNumber: String = "", issuingCountry: String = "", issueDate: String = "", expiryDate: String = "") {
        self.fullName = fullName
        self.email = email
        self.phone = phone
        self.dateOfBirth = dateOfBirth
        self.address = address
        self.documentType = documentType
        self.documentNumber = documentNumber
        self.issuingCountry = issuingCountry
        self.issueDate = issueDate
        self.expiryDate = expiryDate
    }
}

public struct ApiKeyData: Codable, Sendable, Hashable {
    public var provider: String
    public var environment: String
    public var keyId: String
    public var secret: String
    public var endpoint: String
    public var envVarName: String
    public var expiresAt: String

    enum CodingKeys: String, CodingKey {
        case provider, environment, secret, endpoint
        case keyId = "key_id"
        case envVarName = "env_var_name"
        case expiresAt = "expires_at"
    }

    public init(provider: String = "", environment: String = "production", keyId: String = "", secret: String = "", endpoint: String = "", envVarName: String = "", expiresAt: String = "") {
        self.provider = provider
        self.environment = environment
        self.keyId = keyId
        self.secret = secret
        self.endpoint = endpoint
        self.envVarName = envVarName
        self.expiresAt = expiresAt
    }
}

public struct SshKeyData: Codable, Sendable, Hashable {
    public var keyType: String
    public var publicKey: String
    public var privateKey: String
    public var passphrase: String
    public var fingerprint: String
    public var hostAlias: String

    enum CodingKeys: String, CodingKey {
        case passphrase, fingerprint
        case keyType = "key_type"
        case publicKey = "public_key"
        case privateKey = "private_key"
        case hostAlias = "host_alias"
    }

    public init(keyType: String = "ed25519", publicKey: String = "", privateKey: String = "", passphrase: String = "", fingerprint: String = "", hostAlias: String = "") {
        self.keyType = keyType
        self.publicKey = publicKey
        self.privateKey = privateKey
        self.passphrase = passphrase
        self.fingerprint = fingerprint
        self.hostAlias = hostAlias
    }
}

public struct CryptoRecoveryData: Codable, Sendable, Hashable {
    public var network: String
    public var walletAddress: String
    public var seedPhrase: String
    public var privateKey: String
    public var backupCodes: [String]

    enum CodingKeys: String, CodingKey {
        case network
        case walletAddress = "wallet_address"
        case seedPhrase = "seed_phrase"
        case privateKey = "private_key"
        case backupCodes = "backup_codes"
    }

    public init(network: String = "", walletAddress: String = "", seedPhrase: String = "", privateKey: String = "", backupCodes: [String] = []) {
        self.network = network
        self.walletAddress = walletAddress
        self.seedPhrase = seedPhrase
        self.privateKey = privateKey
        self.backupCodes = backupCodes
    }
}

public struct BankAccountData: Codable, Sendable, Hashable {
    public var bankName: String
    public var accountHolder: String
    public var accountType: String
    public var routingOrBsb: String
    public var accountNumber: String
    public var swiftBic: String
    public var iban: String

    enum CodingKeys: String, CodingKey {
        case iban
        case bankName = "bank_name"
        case accountHolder = "account_holder"
        case accountType = "account_type"
        case routingOrBsb = "routing_or_bsb"
        case accountNumber = "account_number"
        case swiftBic = "swift_bic"
    }

    public init(bankName: String = "", accountHolder: String = "", accountType: String = "", routingOrBsb: String = "", accountNumber: String = "", swiftBic: String = "", iban: String = "") {
        self.bankName = bankName
        self.accountHolder = accountHolder
        self.accountType = accountType
        self.routingOrBsb = routingOrBsb
        self.accountNumber = accountNumber
        self.swiftBic = swiftBic
        self.iban = iban
    }
}

public struct SecureNoteData: Codable, Sendable, Hashable {
    public var subtitle: String
    public var body: String

    public init(subtitle: String = "", body: String = "") {
        self.subtitle = subtitle
        self.body = body
    }
}

/// Externally/internally tagged payload matching Rust `#[serde(tag = "kind", rename_all = "snake_case")]`.
public enum ItemPayload: Codable, Sendable, Hashable {
    case login(LoginData)
    case card(CardData)
    case identity(IdentityData)
    case apiKey(ApiKeyData)
    case sshKey(SshKeyData)
    case cryptoRecovery(CryptoRecoveryData)
    case bankAccount(BankAccountData)
    case secureNote(SecureNoteData)

    enum TagKey: String, CodingKey { case kind }

    public var kind: ItemKind {
        switch self {
        case .login: .login
        case .card: .card
        case .identity: .identity
        case .apiKey: .apiKey
        case .sshKey: .sshKey
        case .cryptoRecovery: .cryptoRecovery
        case .bankAccount: .bankAccount
        case .secureNote: .secureNote
        }
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: TagKey.self)
        let kind = try c.decode(ItemKind.self, forKey: .kind)
        switch kind {
        case .login: self = .login(try LoginData(from: decoder))
        case .card: self = .card(try CardData(from: decoder))
        case .identity: self = .identity(try IdentityData(from: decoder))
        case .apiKey: self = .apiKey(try ApiKeyData(from: decoder))
        case .sshKey: self = .sshKey(try SshKeyData(from: decoder))
        case .cryptoRecovery: self = .cryptoRecovery(try CryptoRecoveryData(from: decoder))
        case .bankAccount: self = .bankAccount(try BankAccountData(from: decoder))
        case .secureNote: self = .secureNote(try SecureNoteData(from: decoder))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: TagKey.self)
        try c.encode(kind, forKey: .kind)
        switch self {
        case .login(let v): try v.encode(to: encoder)
        case .card(let v): try v.encode(to: encoder)
        case .identity(let v): try v.encode(to: encoder)
        case .apiKey(let v): try v.encode(to: encoder)
        case .sshKey(let v): try v.encode(to: encoder)
        case .cryptoRecovery(let v): try v.encode(to: encoder)
        case .bankAccount(let v): try v.encode(to: encoder)
        case .secureNote(let v): try v.encode(to: encoder)
        }
    }
}

public struct AttachmentMeta: Codable, Sendable, Identifiable, Hashable {
    public var id: String
    public var filename: String
    public var mimeType: String
    public var sizeBytes: UInt64
    public var sha256: String
    public var createdMs: UInt64

    enum CodingKeys: String, CodingKey {
        case id, filename, sha256
        case mimeType = "mime_type"
        case sizeBytes = "size_bytes"
        case createdMs = "created_ms"
    }

    public init(id: String = UUID().uuidString, filename: String, mimeType: String, sizeBytes: UInt64, sha256: String, createdMs: UInt64 = 0) {
        self.id = id
        self.filename = filename
        self.mimeType = mimeType
        self.sizeBytes = sizeBytes
        self.sha256 = sha256
        self.createdMs = createdMs
    }
}

public struct EncryptedAttachment: Codable, Sendable, Hashable {
    public var itemId: String
    public var sha256: String
    public var ciphertextB64: String

    enum CodingKeys: String, CodingKey {
        case sha256
        case itemId = "item_id"
        case ciphertextB64 = "ciphertext_b64"
    }

    public init(itemId: String, sha256: String, ciphertextB64: String) {
        self.itemId = itemId
        self.sha256 = sha256
        self.ciphertextB64 = ciphertextB64
    }
}

public struct AttachmentPayload: Codable, Sendable {
    public let meta: AttachmentMeta
    public let dataB64: String

    enum CodingKeys: String, CodingKey {
        case meta
        case dataB64 = "data_b64"
    }
}

public struct VaultItem: Codable, Sendable, Identifiable, Hashable {
    public var id: String
    public var title: String
    public var payload: ItemPayload
    public var notes: String
    public var tags: [String]
    public var favorite: Bool
    public var pinned: Bool
    public var customFields: [CustomField]
    public var attachments: [AttachmentMeta]
    public var createdMs: UInt64
    public var updatedMs: UInt64
    public var lastUsedMs: UInt64
    public var trashedMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case id, title, payload, notes, tags, favorite, pinned, attachments
        case customFields = "custom_fields"
        case createdMs = "created_ms"
        case updatedMs = "updated_ms"
        case lastUsedMs = "last_used_ms"
        case trashedMs = "trashed_ms"
    }

    public init(
        id: String = UUID().uuidString,
        title: String,
        payload: ItemPayload,
        notes: String = "",
        tags: [String] = [],
        favorite: Bool = false,
        pinned: Bool = false,
        customFields: [CustomField] = [],
        attachments: [AttachmentMeta] = [],
        createdMs: UInt64 = 0,
        updatedMs: UInt64 = 0,
        lastUsedMs: UInt64 = 0,
        trashedMs: UInt64? = nil
    ) {
        self.id = id
        self.title = title
        self.payload = payload
        self.notes = notes
        self.tags = tags
        self.favorite = favorite
        self.pinned = pinned
        self.customFields = customFields
        self.attachments = attachments
        self.createdMs = createdMs
        self.updatedMs = updatedMs
        self.lastUsedMs = lastUsedMs
        self.trashedMs = trashedMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        title = try c.decode(String.self, forKey: .title)
        payload = try c.decode(ItemPayload.self, forKey: .payload)
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        favorite = try c.decodeIfPresent(Bool.self, forKey: .favorite) ?? false
        pinned = try c.decodeIfPresent(Bool.self, forKey: .pinned) ?? false
        customFields = try c.decodeIfPresent([CustomField].self, forKey: .customFields) ?? []
        attachments = try c.decodeIfPresent([AttachmentMeta].self, forKey: .attachments) ?? []
        createdMs = try c.decodeIfPresent(UInt64.self, forKey: .createdMs) ?? 0
        updatedMs = try c.decodeIfPresent(UInt64.self, forKey: .updatedMs) ?? 0
        lastUsedMs = try c.decodeIfPresent(UInt64.self, forKey: .lastUsedMs) ?? 0
        trashedMs = try c.decodeIfPresent(UInt64.self, forKey: .trashedMs)
    }

    public var isTrashed: Bool { trashedMs != nil }

    public var primaryTotpUri: String? {
        if case .login(let l) = payload, !l.totp.trimmingCharacters(in: .whitespaces).isEmpty {
            return l.totp.trimmingCharacters(in: .whitespaces)
        }
        return customFields.first(where: { $0.kind == .totp && !$0.value.trimmingCharacters(in: .whitespaces).isEmpty })?.value.trimmingCharacters(in: .whitespaces)
    }

    public var computedSubtitle: String {
        switch payload {
        case .login(let l):
            if !l.username.trimmingCharacters(in: .whitespaces).isEmpty { return l.username }
            return l.urls.first.map(AxionHost.hostOf) ?? ""
        case .card(let c):
            let digits = c.number.filter(\.isNumber)
            if digits.count >= 4 {
                let tail = String(digits.suffix(4))
                return c.brand.isEmpty ? "•••• \(tail)" : "\(c.brand) •••• \(tail)"
            }
            return c.cardholder
        case .identity(let i):
            if !i.documentType.isEmpty { return i.documentType }
            return i.fullName.isEmpty ? i.email : i.fullName
        case .apiKey(let a):
            return [a.provider, a.environment].filter { !$0.isEmpty }.joined(separator: " · ")
        case .sshKey(let s):
            if !s.hostAlias.isEmpty { return s.hostAlias }
            return s.keyType.isEmpty ? s.fingerprint : s.keyType
        case .cryptoRecovery(let c):
            if !c.network.isEmpty { return c.network }
            return c.walletAddress.isEmpty ? "Recovery phrase" : c.walletAddress
        case .bankAccount(let b):
            return b.bankName.isEmpty ? b.accountHolder : b.bankName
        case .secureNote(let n):
            return n.subtitle.isEmpty ? String(n.body.prefix(48)) : n.subtitle
        }
    }

    public var primaryHost: String? {
        switch payload {
        case .login(let l):
            return l.urls.first.map(AxionHost.hostOf).flatMap { $0.isEmpty ? nil : $0 }
        case .apiKey(let a):
            let h = AxionHost.hostOf(a.endpoint)
            return h.isEmpty ? nil : h
        default:
            return nil
        }
    }
}

public enum AxionHost {
    public static func hostOf(_ url: String) -> String {
        var s = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if let range = s.range(of: "://") { s = String(s[range.upperBound...]) }
        if let slash = s.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { s = String(s[..<slash]) }
        if let at = s.lastIndex(of: "@") { s = String(s[s.index(after: at)...]) }
        if let colon = s.firstIndex(of: ":") { s = String(s[..<colon]) }
        s = s.lowercased()
        if s.hasPrefix("www.") && s.dropFirst(4).contains(".") {
            return String(s.dropFirst(4))
        }
        return s
    }
}

public struct ItemSummary: Codable, Sendable, Identifiable, Hashable {
    public let id: String
    public let title: String
    public let kind: ItemKind
    public let subtitle: String
    public let primaryHost: String?
    public let tags: [String]
    public let favorite: Bool
    public let pinned: Bool
    public let hasTotp: Bool
    public let fluxSynced: Bool
    public let attachmentCount: Int
    public let createdMs: UInt64
    public let updatedMs: UInt64
    public let lastUsedMs: UInt64
    public let trashedMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case id, title, kind, subtitle, tags, favorite, pinned
        case primaryHost = "primary_host"
        case hasTotp = "has_totp"
        case fluxSynced = "flux_synced"
        case attachmentCount = "attachment_count"
        case createdMs = "created_ms"
        case updatedMs = "updated_ms"
        case lastUsedMs = "last_used_ms"
        case trashedMs = "trashed_ms"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        title = try c.decode(String.self, forKey: .title)
        kind = try c.decode(ItemKind.self, forKey: .kind)
        subtitle = try c.decode(String.self, forKey: .subtitle)
        primaryHost = try c.decodeIfPresent(String.self, forKey: .primaryHost)
        tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        favorite = try c.decodeIfPresent(Bool.self, forKey: .favorite) ?? false
        pinned = try c.decodeIfPresent(Bool.self, forKey: .pinned) ?? false
        hasTotp = try c.decodeIfPresent(Bool.self, forKey: .hasTotp) ?? false
        fluxSynced = try c.decodeIfPresent(Bool.self, forKey: .fluxSynced) ?? false
        attachmentCount = try c.decodeIfPresent(Int.self, forKey: .attachmentCount) ?? 0
        createdMs = try c.decodeIfPresent(UInt64.self, forKey: .createdMs) ?? 0
        updatedMs = try c.decodeIfPresent(UInt64.self, forKey: .updatedMs) ?? 0
        lastUsedMs = try c.decodeIfPresent(UInt64.self, forKey: .lastUsedMs) ?? 0
        trashedMs = try c.decodeIfPresent(UInt64.self, forKey: .trashedMs)
    }

    public init(from item: VaultItem) {
        self.id = item.id
        self.title = item.title
        self.kind = item.payload.kind
        self.subtitle = item.computedSubtitle
        self.primaryHost = item.primaryHost
        self.tags = item.tags
        self.favorite = item.favorite
        self.pinned = item.pinned
        self.hasTotp = item.primaryTotpUri != nil
        if case .login(let l) = item.payload {
            self.fluxSynced = l.fluxId != nil || item.tags.contains("flux")
        } else {
            self.fluxSynced = false
        }
        self.attachmentCount = item.attachments.count
        self.createdMs = item.createdMs
        self.updatedMs = item.updatedMs
        self.lastUsedMs = item.lastUsedMs
        self.trashedMs = item.trashedMs
    }

    public var isTrashed: Bool { trashedMs != nil }
}

public struct VaultStatus: Codable, Sendable {
    public let deviceName: String
    public let vaultId: String
    public let locked: Bool
    public let protection: String
    public let keySource: String
    public let totalItems: Int
    public let trashedItems: Int
    public let loginCount: Int
    public let autolockMinutes: UInt64
    public let clipboardClearSeconds: UInt64
    public let fluxAutoSync: Bool
    public let icloudMirror: Bool
    public let sshAgentEnabled: Bool
    public let sshAgentTouchId: Bool
    public let sshAgentGraceSeconds: UInt64
    public let storageMode: String
    public let remoteUrl: String?
    public let digest: String

    enum CodingKeys: String, CodingKey {
        case locked, protection, digest
        case deviceName = "device_name"
        case vaultId = "vault_id"
        case keySource = "key_source"
        case totalItems = "total_items"
        case trashedItems = "trashed_items"
        case loginCount = "login_count"
        case autolockMinutes = "autolock_minutes"
        case clipboardClearSeconds = "clipboard_clear_seconds"
        case fluxAutoSync = "flux_auto_sync"
        case icloudMirror = "icloud_mirror"
        case sshAgentEnabled = "ssh_agent_enabled"
        case sshAgentTouchId = "ssh_agent_touchid"
        case sshAgentGraceSeconds = "ssh_agent_grace_seconds"
        case storageMode = "storage_mode"
        case remoteUrl = "remote_url"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        deviceName = try c.decode(String.self, forKey: .deviceName)
        vaultId = try c.decode(String.self, forKey: .vaultId)
        locked = try c.decode(Bool.self, forKey: .locked)
        protection = try c.decode(String.self, forKey: .protection)
        keySource = try c.decode(String.self, forKey: .keySource)
        totalItems = try c.decode(Int.self, forKey: .totalItems)
        trashedItems = try c.decode(Int.self, forKey: .trashedItems)
        loginCount = try c.decode(Int.self, forKey: .loginCount)
        autolockMinutes = try c.decode(UInt64.self, forKey: .autolockMinutes)
        clipboardClearSeconds = try c.decode(UInt64.self, forKey: .clipboardClearSeconds)
        fluxAutoSync = try c.decode(Bool.self, forKey: .fluxAutoSync)
        icloudMirror = try c.decode(Bool.self, forKey: .icloudMirror)
        sshAgentEnabled = try c.decodeIfPresent(Bool.self, forKey: .sshAgentEnabled) ?? true
        sshAgentTouchId = try c.decodeIfPresent(Bool.self, forKey: .sshAgentTouchId) ?? true
        sshAgentGraceSeconds = try c.decodeIfPresent(UInt64.self, forKey: .sshAgentGraceSeconds) ?? 0
        storageMode = try c.decodeIfPresent(String.self, forKey: .storageMode) ?? "local"
        remoteUrl = try c.decodeIfPresent(String.self, forKey: .remoteUrl)
        digest = try c.decode(String.self, forKey: .digest)
    }
}

public struct SyncStatus: Codable, Sendable {
    public let deviceName: String
    public let vaultId: String
    public let listenAddr: String?
    public let peerName: String?
    public let peerUrl: String?
    public let peerOnline: Bool
    public let icloudMirror: Bool
    public let icloudPath: String?
    public let lastSyncMs: UInt64?
    public let lastError: String?
    public let localDigest: String
    public let remoteDigest: String?
    public let inSync: Bool

    enum CodingKeys: String, CodingKey {
        case deviceName = "device_name"
        case vaultId = "vault_id"
        case listenAddr = "listen_addr"
        case peerName = "peer_name"
        case peerUrl = "peer_url"
        case peerOnline = "peer_online"
        case icloudMirror = "icloud_mirror"
        case icloudPath = "icloud_path"
        case lastSyncMs = "last_sync_ms"
        case lastError = "last_error"
        case localDigest = "local_digest"
        case remoteDigest = "remote_digest"
        case inSync = "in_sync"
    }
}

public struct MergeStats: Codable, Sendable {
    public let added: Int
    public let updated: Int
    public let deleted: Int
    public let unchanged: Int

    public init(added: Int, updated: Int, deleted: Int, unchanged: Int) {
        self.added = added
        self.updated = updated
        self.deleted = deleted
        self.unchanged = unchanged
    }
}

public struct SyncResult: Codable, Sendable {
    public let pulled: MergeStats
    public let pushed: Bool
    public let icloudSynced: Bool
    public let peerOnline: Bool
    public let digest: String
    public let timestampMs: UInt64

    enum CodingKeys: String, CodingKey {
        case pulled, pushed, digest
        case icloudSynced = "icloud_synced"
        case peerOnline = "peer_online"
        case timestampMs = "timestamp_ms"
    }
}

public struct FluxBridgeStatus: Codable, Sendable {
    public let fluxDirFound: Bool
    public let fluxVaultPresent: Bool
    public let fluxProtection: String
    public let fluxLoginCount: Int?
    public let axionLoginCount: Int
    public let autoSyncEnabled: Bool
    public let socketPath: String

    enum CodingKeys: String, CodingKey {
        case fluxDirFound = "flux_dir_found"
        case fluxVaultPresent = "flux_vault_present"
        case fluxProtection = "flux_protection"
        case fluxLoginCount = "flux_login_count"
        case axionLoginCount = "axion_login_count"
        case autoSyncEnabled = "auto_sync_enabled"
        case socketPath = "socket_path"
    }
}

public struct FluxSyncResult: Codable, Sendable {
    public let imported: Int
    public let pushed: Int
    public let totalLogins: Int

    enum CodingKeys: String, CodingKey {
        case imported, pushed
        case totalLogins = "total_logins"
    }
}

public struct TotpCode: Codable, Sendable, Hashable {
    public let code: String
    public let period: UInt64
    public let remaining: UInt64

    public init(code: String, period: UInt64, remaining: UInt64) {
        self.code = code
        self.period = period
        self.remaining = remaining
    }
}

public enum StrengthTier: String, Codable, Sendable {
    case weak
    case fair
    case good
    case strong
    case vaultGrade = "vault_grade"
}

public struct PasswordStrength: Codable, Sendable {
    public let entropyBits: Double
    public let score: UInt8
    public let tier: StrengthTier

    enum CodingKeys: String, CodingKey {
        case score, tier
        case entropyBits = "entropy_bits"
    }
}

public struct GeneratedSecret: Codable, Sendable {
    public let value: String
    public let strength: PasswordStrength
}

public struct PasswordOptions: Codable, Sendable {
    public var length: Int = 22
    public var uppercase: Bool = true
    public var lowercase: Bool = true
    public var digits: Bool = true
    public var symbols: Bool = true
    public var excludeAmbiguous: Bool = true

    enum CodingKeys: String, CodingKey {
        case length, uppercase, lowercase, digits, symbols
        case excludeAmbiguous = "exclude_ambiguous"
    }

    public init(length: Int = 22, uppercase: Bool = true, lowercase: Bool = true, digits: Bool = true, symbols: Bool = true, excludeAmbiguous: Bool = true) {
        self.length = length
        self.uppercase = uppercase
        self.lowercase = lowercase
        self.digits = digits
        self.symbols = symbols
        self.excludeAmbiguous = excludeAmbiguous
    }
}

public struct PassphraseOptions: Codable, Sendable {
    public var words: Int = 5
    public var separator: String = "-"
    public var capitalize: Bool = true
    public var includeNumber: Bool = true

    enum CodingKeys: String, CodingKey {
        case words, separator, capitalize
        case includeNumber = "include_number"
    }

    public init(words: Int = 5, separator: String = "-", capitalize: Bool = true, includeNumber: Bool = true) {
        self.words = words
        self.separator = separator
        self.capitalize = capitalize
        self.includeNumber = includeNumber
    }
}

public enum FindingKind: String, Codable, Sendable {
    case weakPassword = "weak_password"
    case reusedPassword = "reused_password"
    case missingTwoFactor = "missing_two_factor"
    case expiringSoon = "expiring_soon"
    case expired
    case oldPassword = "old_password"
}

public enum FindingSeverity: String, Codable, Sendable {
    case critical
    case warning
    case info
}

public struct HealthFinding: Codable, Sendable, Identifiable {
    public var id: String { "\(itemId)-\(kind.rawValue)-\(message)" }
    public let itemId: String
    public let itemTitle: String
    public let kind: FindingKind
    public let severity: FindingSeverity
    public let message: String

    enum CodingKeys: String, CodingKey {
        case kind, severity, message
        case itemId = "item_id"
        case itemTitle = "item_title"
    }
}

public struct HealthReport: Codable, Sendable {
    public let score: UInt8
    public let totalItems: Int
    public let totalLogins: Int
    public let weakCount: Int
    public let reusedCount: Int
    public let missing2faCount: Int
    public let expiringCount: Int
    public let oldCount: Int
    public let findings: [HealthFinding]

    enum CodingKeys: String, CodingKey {
        case score, findings
        case totalItems = "total_items"
        case totalLogins = "total_logins"
        case weakCount = "weak_count"
        case reusedCount = "reused_count"
        case missing2faCount = "missing_2fa_count"
        case expiringCount = "expiring_count"
        case oldCount = "old_count"
    }
}

public struct ImportResult: Codable, Sendable {
    public let imported: Int
}

public struct ExportResult: Codable, Sendable {
    public let exported: Int
    public let path: String
}

public struct AuditEntry: Codable, Sendable, Identifiable {
    public var id: UInt64 { seq }
    public let seq: UInt64
    public let timestampMs: UInt64
    public let event: String
    public let actor: String
    public let detail: String
    public let prevHash: String
    public let mac: String

    enum CodingKeys: String, CodingKey {
        case seq, event, actor, detail, mac
        case timestampMs = "timestamp_ms"
        case prevHash = "prev_hash"
    }
}

public struct AuditLogReport: Codable, Sendable {
    public let chainValid: Bool
    public let totalEntries: Int
    public let entries: [AuditEntry]

    enum CodingKeys: String, CodingKey {
        case entries
        case chainValid = "chain_valid"
        case totalEntries = "total_entries"
    }
}

public struct SecurityPosture: Codable, Sendable {
    public let keySource: String
    public let protection: String
    public let vaultFormat: String
    public let memoryLocked: Bool
    public let coreDumpsDisabled: Bool
    public let peerAuth: String
    public let tailscaleOnly: Bool
    public let listenAddr: String?
    public let auditChainValid: Bool
    public let auditEntries: Int
    public let unlockFailures: UInt32
    public let storageMode: String
    public let remoteUrl: String?

    enum CodingKeys: String, CodingKey {
        case protection
        case keySource = "key_source"
        case vaultFormat = "vault_format"
        case memoryLocked = "memory_locked"
        case coreDumpsDisabled = "core_dumps_disabled"
        case peerAuth = "peer_auth"
        case tailscaleOnly = "tailscale_only"
        case listenAddr = "listen_addr"
        case auditChainValid = "audit_chain_valid"
        case auditEntries = "audit_entries"
        case unlockFailures = "unlock_failures"
        case storageMode = "storage_mode"
        case remoteUrl = "remote_url"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        keySource = try c.decode(String.self, forKey: .keySource)
        protection = try c.decode(String.self, forKey: .protection)
        vaultFormat = try c.decode(String.self, forKey: .vaultFormat)
        memoryLocked = try c.decode(Bool.self, forKey: .memoryLocked)
        coreDumpsDisabled = try c.decode(Bool.self, forKey: .coreDumpsDisabled)
        peerAuth = try c.decode(String.self, forKey: .peerAuth)
        tailscaleOnly = try c.decode(Bool.self, forKey: .tailscaleOnly)
        listenAddr = try c.decodeIfPresent(String.self, forKey: .listenAddr)
        auditChainValid = try c.decode(Bool.self, forKey: .auditChainValid)
        auditEntries = try c.decode(Int.self, forKey: .auditEntries)
        unlockFailures = try c.decode(UInt32.self, forKey: .unlockFailures)
        storageMode = try c.decodeIfPresent(String.self, forKey: .storageMode) ?? "local"
        remoteUrl = try c.decodeIfPresent(String.self, forKey: .remoteUrl)
    }
}

public struct SshAgentKeyInfo: Codable, Sendable, Identifiable, Hashable {
    public var id: String { "\(itemId)-\(fingerprint)" }
    public let itemId: String
    public let title: String
    public let keyType: String
    public let fingerprint: String
    public let comment: String

    enum CodingKeys: String, CodingKey {
        case title, fingerprint, comment
        case itemId = "item_id"
        case keyType = "key_type"
    }
}

public struct SshAgentInfo: Codable, Sendable {
    public let enabled: Bool
    public let listening: Bool
    public let socketPath: String
    public let requireTouchId: Bool
    public let touchIdHelperReady: Bool
    public let graceSeconds: UInt64
    public let keysLoaded: Int
    public let keys: [SshAgentKeyInfo]
    public let sshConfigInstalled: Bool

    enum CodingKeys: String, CodingKey {
        case enabled, listening, keys
        case socketPath = "socket_path"
        case requireTouchId = "require_touchid"
        case touchIdHelperReady = "touchid_helper_ready"
        case graceSeconds = "grace_seconds"
        case keysLoaded = "keys_loaded"
        case sshConfigInstalled = "ssh_config_installed"
    }
}

public struct PairingBundle: Codable, Sendable, Equatable {
    public let version: UInt32
    public let vaultId: String
    public let deviceName: String
    public let peerUrl: String?
    public let syncToken: String
    public let vaultKeyHex: String
    public let icloudMirror: Bool

    enum CodingKeys: String, CodingKey {
        case version
        case vaultId = "vault_id"
        case deviceName = "device_name"
        case peerUrl = "peer_url"
        case syncToken = "sync_token"
        case vaultKeyHex = "vault_key_hex"
        case icloudMirror = "icloud_mirror"
    }

    public init(version: UInt32 = 1, vaultId: String, deviceName: String, peerUrl: String?, syncToken: String, vaultKeyHex: String, icloudMirror: Bool) {
        self.version = version
        self.vaultId = vaultId
        self.deviceName = deviceName
        self.peerUrl = peerUrl
        self.syncToken = syncToken
        self.vaultKeyHex = vaultKeyHex
        self.icloudMirror = icloudMirror
    }
}

public struct SyncEnvelopeHeader: Codable, Sendable, Equatable {
    public let vaultId: String
    public let sourceDevice: String
    public let updatedMs: UInt64
    public let digest: String
    public let itemCount: Int

    enum CodingKeys: String, CodingKey {
        case digest
        case vaultId = "vault_id"
        case sourceDevice = "source_device"
        case updatedMs = "updated_ms"
        case itemCount = "item_count"
    }

    public init(vaultId: String, sourceDevice: String, updatedMs: UInt64, digest: String, itemCount: Int) {
        self.vaultId = vaultId
        self.sourceDevice = sourceDevice
        self.updatedMs = updatedMs
        self.digest = digest
        self.itemCount = itemCount
    }
}

/// Full decrypted Axion vault JSON schema matching Rust `axion_vault::Vault`.
public struct VaultDocument: Codable, Sendable {
    public var version: UInt32
    public var vaultId: String
    public var items: [VaultItem]
    public var tombstones: [String: UInt64]
    public var attachmentBlobs: [String: EncryptedAttachment]

    enum CodingKeys: String, CodingKey {
        case version, items, tombstones
        case vaultId = "vault_id"
        case attachmentBlobs = "attachment_blobs"
    }

    public init(
        version: UInt32 = 2,
        vaultId: String = UUID().uuidString,
        items: [VaultItem] = [],
        tombstones: [String: UInt64] = [:],
        attachmentBlobs: [String: EncryptedAttachment] = [:]
    ) {
        self.version = version
        self.vaultId = vaultId
        self.items = items
        self.tombstones = tombstones
        self.attachmentBlobs = attachmentBlobs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(UInt32.self, forKey: .version) ?? 2
        vaultId = try c.decodeIfPresent(String.self, forKey: .vaultId) ?? UUID().uuidString
        items = try c.decodeIfPresent([VaultItem].self, forKey: .items) ?? []
        tombstones = try c.decodeIfPresent([String: UInt64].self, forKey: .tombstones) ?? [:]
        attachmentBlobs = try c.decodeIfPresent([String: EncryptedAttachment].self, forKey: .attachmentBlobs) ?? [:]
    }

    public var activeItems: [VaultItem] { items.filter { !$0.isTrashed } }
    public var activeLogins: [VaultItem] {
        activeItems.filter { if case .login = $0.payload { return true } else { return false } }
    }
}

// MARK: - Local AI Assistant (Gemma 4 + Zero-Secret Capabilities)

public enum JSONValue: Codable, Sendable, Hashable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? c.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? c.decode(Double.self) {
            self = .double(d)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let a = try? c.decode([JSONValue].self) {
            self = .array(a)
        } else if let o = try? c.decode([String: JSONValue].self) {
            self = .object(o)
        } else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "Unsupported JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .int(let i): try c.encode(i)
        case .double(let d): try c.encode(d)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    public var compactString: String {
        switch self {
        case .null: return "null"
        case .bool(let b): return b ? "true" : "false"
        case .int(let i): return String(i)
        case .double(let d): return String(d)
        case .string(let s): return "\"\(s)\""
        case .array(let a): return "[\(a.map(\.compactString).joined(separator: ", "))]"
        case .object(let o):
            let pairs = o.keys.sorted().map { "\($0): \(o[$0]!.compactString)" }
            return "{\(pairs.joined(separator: ", "))}"
        }
    }
}

public struct AiBoundaryPolicy: Codable, Sendable, Hashable {
    public let secretsRedacted: Bool
    public let tailscaleOnly: Bool
    public let mutationsRequireApproval: Bool
    public let includeNotes: Bool
    public let maxToolRounds: UInt32

    enum CodingKeys: String, CodingKey {
        case secretsRedacted = "secrets_redacted"
        case tailscaleOnly = "tailscale_only"
        case mutationsRequireApproval = "mutations_require_approval"
        case includeNotes = "include_notes"
        case maxToolRounds = "max_tool_rounds"
    }
}

public struct AiStatusInfo: Codable, Sendable, Hashable {
    public let enabled: Bool
    public let endpoint: String
    public let defaultModel: String
    public let online: Bool
    public let latencyMs: UInt64?
    public let availableModels: [String]
    public let error: String?
    public let boundary: AiBoundaryPolicy
    public let thinkEnabled: Bool
    public let toolCount: Int
    public let resourceCount: Int
    public let promptCount: Int

    enum CodingKeys: String, CodingKey {
        case enabled, endpoint, online, error, boundary
        case defaultModel = "default_model"
        case latencyMs = "latency_ms"
        case availableModels = "available_models"
        case thinkEnabled = "think_enabled"
        case toolCount = "tool_count"
        case resourceCount = "resource_count"
        case promptCount = "prompt_count"
    }
}

public struct AiToolDescriptor: Codable, Sendable, Identifiable, Hashable {
    public var id: String { name }
    public let name: String
    public let title: String
    public let description: String
    public let category: String
    public let readOnly: Bool
    public let requiresApproval: Bool
    public let parametersSchema: JSONValue

    enum CodingKeys: String, CodingKey {
        case name, title, description, category
        case readOnly = "read_only"
        case requiresApproval = "requires_approval"
        case parametersSchema = "parameters_schema"
    }
}

public struct AiResourceDescriptor: Codable, Sendable, Identifiable, Hashable {
    public var id: String { uri }
    public let uri: String
    public let name: String
    public let description: String
    public let mimeType: String

    enum CodingKeys: String, CodingKey {
        case uri, name, description
        case mimeType = "mime_type"
    }
}

public struct AiPromptArg: Codable, Sendable, Identifiable, Hashable {
    public var id: String { name }
    public let name: String
    public let description: String
    public let required: Bool
    public let defaultValue: String?

    enum CodingKeys: String, CodingKey {
        case name, description, required
        case defaultValue = "default_value"
    }
}

public struct AiPromptDescriptor: Codable, Sendable, Identifiable, Hashable {
    public let id: String
    public let title: String
    public let description: String
    public let icon: String
    public let suggestedResources: [String]
    public let arguments: [AiPromptArg]

    enum CodingKeys: String, CodingKey {
        case id, title, description, icon, arguments
        case suggestedResources = "suggested_resources"
    }
}

public struct AiCapabilityCatalog: Codable, Sendable, Hashable {
    public let tools: [AiToolDescriptor]
    public let resources: [AiResourceDescriptor]
    public let prompts: [AiPromptDescriptor]
    public let boundary: AiBoundaryPolicy
}

public struct AiResourceContent: Codable, Sendable, Hashable {
    public let uri: String
    public let mimeType: String
    public let text: String
    public let redacted: Bool

    enum CodingKeys: String, CodingKey {
        case uri, text, redacted
        case mimeType = "mime_type"
    }
}

public struct AiChatMessage: Codable, Sendable, Hashable {
    public let role: String
    public let content: String

    public init(role: String, content: String) {
        self.role = role
        self.content = content
    }
}

public struct AiToolTraceEntry: Codable, Sendable, Hashable, Identifiable {
    public var id: String { "\(tool)-\(elapsedMs)-\(summary)" }
    public let tool: String
    public let arguments: JSONValue
    public let ok: Bool
    public let summary: String
    public let elapsedMs: UInt64
    public let proposedActionId: String?

    enum CodingKeys: String, CodingKey {
        case tool, arguments, ok, summary
        case elapsedMs = "elapsed_ms"
        case proposedActionId = "proposed_action_id"
    }
}

public struct AiProposedAction: Codable, Sendable, Identifiable, Hashable {
    public let id: String
    public let tool: String
    public let title: String
    public let summary: String
    public let reason: String
    public let itemId: String
    public let itemTitle: String
    public let changes: [String]
    public var status: String
    public let createdMs: UInt64

    enum CodingKeys: String, CodingKey {
        case id, tool, title, summary, reason, changes, status
        case itemId = "item_id"
        case itemTitle = "item_title"
        case createdMs = "created_ms"
    }
}

public struct AiActionOutcome: Codable, Sendable, Hashable {
    public let actionId: String
    public let approved: Bool
    public let status: String
    public let message: String
    public let updatedItemId: String?

    enum CodingKeys: String, CodingKey {
        case approved, status, message
        case actionId = "action_id"
        case updatedItemId = "updated_item_id"
    }
}

public struct AiChatResponse: Codable, Sendable, Hashable {
    public let reply: String
    public let thinking: String?
    public let model: String
    public let latencyMs: UInt64
    public let toolTrace: [AiToolTraceEntry]
    public let proposedActions: [AiProposedAction]
    public let attachedResources: [String]

    enum CodingKeys: String, CodingKey {
        case reply, thinking, model
        case latencyMs = "latency_ms"
        case toolTrace = "tool_trace"
        case proposedActions = "proposed_actions"
        case attachedResources = "attached_resources"
    }
}
