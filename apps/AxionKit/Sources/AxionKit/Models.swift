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

public struct VaultItem: Codable, Sendable, Identifiable, Hashable {
    public var id: String
    public var title: String
    public var payload: ItemPayload
    public var notes: String
    public var tags: [String]
    public var favorite: Bool
    public var pinned: Bool
    public var customFields: [CustomField]
    public var createdMs: UInt64
    public var updatedMs: UInt64
    public var lastUsedMs: UInt64
    public var trashedMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case id, title, payload, notes, tags, favorite, pinned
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
        self.createdMs = createdMs
        self.updatedMs = updatedMs
        self.lastUsedMs = lastUsedMs
        self.trashedMs = trashedMs
    }

    public var isTrashed: Bool { trashedMs != nil }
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
    public let createdMs: UInt64
    public let updatedMs: UInt64
    public let lastUsedMs: UInt64
    public let trashedMs: UInt64?

    enum CodingKeys: String, CodingKey {
        case id, title, kind, subtitle, tags, favorite, pinned
        case primaryHost = "primary_host"
        case hasTotp = "has_totp"
        case fluxSynced = "flux_synced"
        case createdMs = "created_ms"
        case updatedMs = "updated_ms"
        case lastUsedMs = "last_used_ms"
        case trashedMs = "trashed_ms"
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
    }
}
