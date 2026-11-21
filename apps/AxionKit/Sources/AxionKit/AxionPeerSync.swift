import CryptoKit
import Foundation

public struct PeerHealthInfo: Codable, Sendable {
    public let device: String
    public let vaultId: String
    public let digest: String
    public let updatedMs: UInt64

    enum CodingKeys: String, CodingKey {
        case device, digest
        case vaultId = "vault_id"
        case updatedMs = "updated_ms"
    }
}

public enum PeerSyncError: LocalizedError, Sendable {
    case invalidURL
    case httpError(Int, String)
    case missingCredentials

    public var errorDescription: String? {
        switch self {
        case .invalidURL: return "Invalid peer Tailscale URL"
        case .httpError(let code, let msg): return "Peer HTTP \(code): \(msg)"
        case .missingCredentials: return "Pair with a Mac first to enable sync"
        }
    }
}

/// Cross-platform HMAC-SHA256 signed Tailscale peer sync client matching `axiond/src/peer.rs`.
/// The shared `sync_token` NEVER travels over the wire; every request is signed with
/// timestamp + random 128-bit nonce + SHA-256(body).
public enum AxionPeerSync {
    public static func computeSignature(
        secret: String,
        method: String,
        path: String,
        timestamp: String,
        nonce: String,
        body: Data
    ) -> String {
        let bodyHash = AxionCrypto.sha256Hex(body)
        let canonical = "\(method)\n\(path)\n\(timestamp)\n\(nonce)\n\(bodyHash)"
        let key = SymmetricKey(data: Data(secret.utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: Data(canonical.utf8), using: key)
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    public static func fetchHealth(baseURL: String, syncToken: String) async throws -> PeerHealthInfo {
        let data = try await signedRequest(baseURL: baseURL, syncToken: syncToken, method: "GET", path: "/v1/health", body: Data())
        return try JSONDecoder().decode(PeerHealthInfo.self, from: data)
    }

    public static func pullEnvelope(baseURL: String, syncToken: String) async throws -> Data {
        try await signedRequest(baseURL: baseURL, syncToken: syncToken, method: "GET", path: "/v1/envelope", body: Data())
    }

    public static func pushEnvelope(baseURL: String, syncToken: String, envelope: Data) async throws {
        _ = try await signedRequest(baseURL: baseURL, syncToken: syncToken, method: "POST", path: "/v1/envelope", body: envelope)
    }

    private static func isAllowedPeerHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        if lower == "localhost" || lower == "::1" || lower.hasSuffix(".ts.net") || lower.hasSuffix(".local") {
            return true
        }
        let parts = lower.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return false }
        // Loopback 127.0.0.0/8 or Tailscale CGNAT 100.64.0.0/10
        if parts[0] == 127 { return true }
        if parts[0] == 100 && (parts[1] & 0b1100_0000) == 64 { return true }
        return false
    }

    private static func signedRequest(
        baseURL: String,
        syncToken: String,
        method: String,
        path: String,
        body: Data
    ) async throws -> Data {
        let cleanBase = baseURL.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: "\(cleanBase)\(path)"),
              let host = url.host,
              isAllowedPeerHost(host) else {
            throw PeerSyncError.invalidURL
        }
        let ts = String(Int64(Date().timeIntervalSince1970))
        let nonce = AxionCrypto.randomHex(bytes: 16)
        let sig = computeSignature(secret: syncToken, method: method, path: path, timestamp: ts, nonce: nonce, body: body)

        var req = URLRequest(url: url, timeoutInterval: 8)
        req.httpMethod = method
        req.setValue(ts, forHTTPHeaderField: "X-Axion-Timestamp")
        req.setValue(nonce, forHTTPHeaderField: "X-Axion-Nonce")
        req.setValue(sig, forHTTPHeaderField: "X-Axion-Signature")
        req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        if !body.isEmpty {
            req.httpBody = body
        }

        let (data, response) = try await URLSession.shared.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw PeerSyncError.httpError(0, "Non-HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let msg = String(data: data, encoding: .utf8) ?? "Request failed"
            throw PeerSyncError.httpError(http.statusCode, msg)
        }
        return data
    }
}
