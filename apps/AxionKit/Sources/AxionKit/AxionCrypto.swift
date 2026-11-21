import CryptoKit
import Foundation

public enum AxionCryptoError: LocalizedError, Sendable {
    case invalidKey
    case invalidEnvelope
    case vaultIdMismatch
    case authenticationFailed
    case attachmentNotFound
    case integrityMismatch
    case invalidPairingURI

    public var errorDescription: String? {
        switch self {
        case .invalidKey: return "Invalid 256-bit vault key"
        case .invalidEnvelope: return "Corrupt or unsupported Axion sync envelope"
        case .vaultIdMismatch: return "Sync envelope belongs to a different vault"
        case .authenticationFailed: return "Vault decryption/AAD verification failed"
        case .attachmentNotFound: return "Attachment not found"
        case .integrityMismatch: return "Attachment SHA-256 checksum mismatch"
        case .invalidPairingURI: return "Invalid Axion pairing QR code or URI"
        }
    }
}

/// Pure-Swift Apple CryptoKit implementation of Axion's cryptographic formats:
/// - HKDF-SHA256 domain separation (`axion-hkdf-salt-v2`)
/// - `AXIONSY2` / `AXIONSY1` E2E encrypted sync envelopes (AES-256-GCM + AAD)
/// - `axion-v2-attachment-blob` encrypted document attachments (AES-256-GCM + AAD)
/// - Deterministic LWW + tombstone vault merge
/// - `axion-pair://v1` companion pairing URI codec
public enum AxionCrypto {
    public static let hkdfSalt = Data("axion-hkdf-salt-v2".utf8)
    public static let domainStorage = Data("axion-v2-vault-storage".utf8)
    public static let domainSync = Data("axion-v2-sync-envelope".utf8)
    public static let domainAttachment = Data("axion-v2-attachment-blob".utf8)

    public static let syncMagicV2 = Data("AXIONSY2".utf8)
    public static let syncMagicV1 = Data("AXIONSY1".utf8)

    public static func deriveSubkey(masterKey: Data, domain: Data) throws -> SymmetricKey {
        guard masterKey.count == 32 else { throw AxionCryptoError.invalidKey }
        let inputKey = SymmetricKey(data: masterKey)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: inputKey,
            salt: hkdfSalt,
            info: domain,
            outputByteCount: 32
        )
    }

    public static func sealWithAAD(key: SymmetricKey, plaintext: Data, aad: Data) throws -> Data {
        let nonce = AES.GCM.Nonce()
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        guard let combined = sealed.combined else { throw AxionCryptoError.authenticationFailed }
        return combined
    }

    public static func openWithAAD(key: SymmetricKey, blob: Data, aad: Data) throws -> Data {
        guard blob.count >= 12 + 16 else { throw AxionCryptoError.authenticationFailed }
        do {
            let box = try AES.GCM.SealedBox(combined: blob)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw AxionCryptoError.authenticationFailed
        }
    }

    public static func peekEnvelopeHeader(_ blob: Data) throws -> SyncEnvelopeHeader {
        let (_, headerBytes, _) = try splitEnvelope(blob)
        return try JSONDecoder().decode(SyncEnvelopeHeader.self, from: headerBytes)
    }

    public static func openEnvelope(_ blob: Data, masterKey: Data) throws -> (SyncEnvelopeHeader, VaultDocument) {
        let (isV2, headerBytes, body) = try splitEnvelope(blob)
        let header = try JSONDecoder().decode(SyncEnvelopeHeader.self, from: headerBytes)
        let key: SymmetricKey
        if isV2 {
            key = try deriveSubkey(masterKey: masterKey, domain: domainSync)
        } else {
            guard masterKey.count == 32 else { throw AxionCryptoError.invalidKey }
            key = SymmetricKey(data: masterKey)
        }
        let pt = try openWithAAD(key: key, blob: body, aad: headerBytes)
        let vault = try JSONDecoder().decode(VaultDocument.self, from: pt)
        if !header.vaultId.isEmpty && !vault.vaultId.isEmpty && header.vaultId != vault.vaultId {
            throw AxionCryptoError.vaultIdMismatch
        }
        return (header, vault)
    }

    public static func sealEnvelope(
        vault: VaultDocument,
        masterKey: Data,
        sourceDevice: String
    ) throws -> (SyncEnvelopeHeader, Data) {
        let encoder = JSONEncoder()
        let plaintext = try encoder.encode(vault)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let header = SyncEnvelopeHeader(
            vaultId: vault.vaultId,
            sourceDevice: sourceDevice,
            updatedMs: nowMs,
            digest: sha256Hex(plaintext),
            itemCount: vault.activeItems.count
        )
        let headerBytes = try encoder.encode(header)
        let subkey = try deriveSubkey(masterKey: masterKey, domain: domainSync)
        let body = try sealWithAAD(key: subkey, plaintext: plaintext, aad: headerBytes)

        var out = Data(capacity: 8 + 4 + headerBytes.count + body.count)
        out.append(syncMagicV2)
        var hdrLen = UInt32(headerBytes.count).littleEndian
        withUnsafeBytes(of: &hdrLen) { out.append(contentsOf: $0) }
        out.append(headerBytes)
        out.append(body)
        return (header, out)
    }

    public static func openAttachment(
        vault: VaultDocument,
        masterKey: Data,
        itemId: String,
        attachmentId: String
    ) throws -> (AttachmentMeta, Data) {
        guard let item = vault.items.first(where: { $0.id == itemId }),
              let meta = item.attachments.first(where: { $0.id == attachmentId }),
              let enc = vault.attachmentBlobs[attachmentId] else {
            throw AxionCryptoError.attachmentNotFound
        }
        guard enc.itemId == itemId, enc.sha256 == meta.sha256,
              let rawCt = Data(base64Encoded: enc.ciphertextB64) else {
            throw AxionCryptoError.authenticationFailed
        }
        let aad = Data("\(vault.vaultId):\(itemId):\(attachmentId):\(meta.sha256)".utf8)
        let subkey = try deriveSubkey(masterKey: masterKey, domain: domainAttachment)
        let pt = try openWithAAD(key: subkey, blob: rawCt, aad: aad)
        guard sha256Hex(pt) == meta.sha256 else {
            throw AxionCryptoError.integrityMismatch
        }
        return (meta, pt)
    }

    public static func mergeVaults(local: inout VaultDocument, incoming: VaultDocument) -> MergeStats {
        var added = 0
        var updated = 0
        var deleted = 0
        var unchanged = 0

        for (id, delMs) in incoming.tombstones {
            if let cur = local.tombstones[id] {
                if delMs > cur { local.tombstones[id] = delMs }
            } else {
                local.tombstones[id] = delMs
            }
        }

        var byId: [String: VaultItem] = [:]
        for item in local.items {
            if let delMs = local.tombstones[item.id], delMs >= item.updatedMs {
                deleted += 1
            } else {
                byId[item.id] = item
            }
        }

        for inc in incoming.items {
            if let delMs = local.tombstones[inc.id], delMs >= inc.updatedMs {
                continue
            }
            if let cur = byId[inc.id] {
                if inc == cur {
                    unchanged += 1
                } else if inc.updatedMs > cur.updatedMs {
                    byId[inc.id] = inc
                    updated += 1
                } else {
                    unchanged += 1
                }
            } else {
                byId[inc.id] = inc
                added += 1
            }
        }

        local.items = byId.values.sorted { $0.id < $1.id }
        for (attId, blob) in incoming.attachmentBlobs where local.attachmentBlobs[attId] == nil {
            local.attachmentBlobs[attId] = blob
        }
        let liveAttIds = Set(local.items.flatMap { $0.attachments.map(\.id) })
        local.attachmentBlobs = local.attachmentBlobs.filter { liveAttIds.contains($0.key) }

        return MergeStats(added: added, updated: updated, deleted: deleted, unchanged: unchanged)
    }

    private static func splitEnvelope(_ blob: Data) throws -> (Bool, Data, Data) {
        let isV2: Bool
        if blob.starts(with: syncMagicV2) {
            isV2 = true
        } else if blob.starts(with: syncMagicV1) {
            isV2 = false
        } else {
            throw AxionCryptoError.invalidEnvelope
        }
        guard blob.count >= 12 else { throw AxionCryptoError.invalidEnvelope }
        let hdrLen = blob.withUnsafeBytes { raw -> Int in
            let v = raw.loadUnaligned(fromByteOffset: 8, as: UInt32.self)
            return Int(UInt32(littleEndian: v))
        }
        guard hdrLen > 0, hdrLen <= 65_536, blob.count >= 12 + hdrLen else {
            throw AxionCryptoError.invalidEnvelope
        }
        let headerBytes = blob.subdata(in: 12..<(12 + hdrLen))
        let body = blob.subdata(in: (12 + hdrLen)..<blob.count)
        return (isV2, headerBytes, body)
    }

    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public static func hexToData(_ hex: String) -> Data? {
        let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count % 2 == 0 else { return nil }
        var data = Data(capacity: clean.count / 2)
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            guard let byte = UInt8(clean[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }

    public static func randomHex(bytes: Int) -> String {
        var raw = [UInt8](repeating: 0, count: bytes)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes, &raw)
        return raw.map { String(format: "%02x", $0) }.joined()
    }
}

public extension PairingBundle {
    func toPairingURI() throws -> String {
        let json = try JSONEncoder().encode(self)
        let b64 = json.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "axion-pair://v1?p=\(b64)"
    }

    static func fromPairingURI(_ uri: String) throws -> PairingBundle {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              comps.scheme?.lowercased() == "axion-pair",
              let raw = comps.queryItems?.first(where: { $0.name == "p" })?.value,
              !raw.isEmpty else {
            throw AxionCryptoError.invalidPairingURI
        }
        var b64 = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64.append("=") }
        guard let data = Data(base64Encoded: b64) else {
            throw AxionCryptoError.invalidPairingURI
        }
        return try JSONDecoder().decode(PairingBundle.self, from: data)
    }
}
