import Foundation
import Security

/// Shared Keychain + App Group container used by `AxionIOS` and `AxionAutoFill`
/// so both the companion app and iOS AutoFill Credential Provider Extension
/// securely access the paired vault key, sync configuration, and encrypted `AXIONSY2` blob.
public enum AxionSharedStore {
    public static let appGroupID = "group.dev.axion.shared"
    public static let keychainAccessGroup = "C63K728GC6.group.dev.axion.shared"
    private static let service = "dev.axion.mobile"
    private static let pairingAccount = "pairing-bundle-v1"
    private static let envelopeFilename = "vault-cache.axionsync"

    public static func savePairing(_ bundle: PairingBundle) throws {
        let data = try JSONEncoder().encode(bundle)
        try writeKeychain(account: pairingAccount, data: data)
    }

    public static func loadPairing() -> PairingBundle? {
        guard let data = readKeychain(account: pairingAccount) else { return nil }
        return try? JSONDecoder().decode(PairingBundle.self, from: data)
    }

    public static func clearPairing() {
        deleteKeychain(account: pairingAccount)
        if let url = envelopeFileURL() {
            try? FileManager.default.removeItem(at: url)
        }
    }

    public static func saveEncryptedEnvelope(_ blob: Data) throws {
        guard let url = envelopeFileURL() else { return }
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try blob.write(to: url, options: [.atomic, .completeFileProtection])
    }

    public static func loadEncryptedEnvelope() -> Data? {
        guard let url = envelopeFileURL() else { return nil }
        return try? Data(contentsOf: url)
    }

    public static func loadDecryptedVault() throws -> VaultDocument? {
        guard let pairing = loadPairing(),
              let masterKey = AxionCrypto.hexToData(pairing.vaultKeyHex),
              let blob = loadEncryptedEnvelope() else {
            return nil
        }
        let (_, vault) = try AxionCrypto.openEnvelope(blob, masterKey: masterKey)
        return vault
    }

    private static func envelopeFileURL() -> URL? {
        if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            return groupURL.appendingPathComponent(envelopeFilename)
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("Axion", isDirectory: true)
            .appendingPathComponent(envelopeFilename)
    }

    private static func baseQuery(account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        #if os(iOS)
        q[kSecAttrAccessGroup as String] = keychainAccessGroup
        #endif
        return q
    }

    private static func writeKeychain(account: String, data: Data) throws {
        deleteKeychain(account: account)
        var q = baseQuery(account: account)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        if status != errSecSuccess {
            // Fallback without access group when running in simulator without provisioning profile.
            let fallback: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]
            SecItemDelete(fallback as CFDictionary)
            let status2 = SecItemAdd(fallback as CFDictionary, nil)
            if status2 != errSecSuccess {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(status2))
            }
        }
    }

    private static func readKeychain(account: String) -> Data? {
        var q = baseQuery(account: account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        if SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data {
            return data
        }
        let fallback: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if SecItemCopyMatching(fallback as CFDictionary, &out) == errSecSuccess, let data = out as? Data {
            // Seamlessly migrate any pre-existing app-private Keychain entry into the shared AutoFill access group.
            try? writeKeychain(account: account, data: data)
            return data
        }
        return nil
    }

    private static func deleteKeychain(account: String) {
        SecItemDelete(baseQuery(account: account) as CFDictionary)
        let fallback: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(fallback as CFDictionary)
    }
}
