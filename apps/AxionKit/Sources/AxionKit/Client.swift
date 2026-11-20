import Darwin
import Foundation
import LocalAuthentication

public enum AxionClientError: LocalizedError, Sendable {
    case daemonUnavailable(String)
    case rpc(String)
    case decode(String)

    public var errorDescription: String? {
        switch self {
        case .daemonUnavailable(let m): return "axiond unreachable: \(m)"
        case .rpc(let m): return m
        case .decode(let m): return "Invalid daemon response: \(m)"
        }
    }
}

/// Async JSON-lines RPC client talking directly to `~/.axion/axiond.sock`.
public final class AxionClient: Sendable {
    public let socketPath: String
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(socketPath: String? = nil) {
        if let p = socketPath {
            self.socketPath = p
        } else if let env = ProcessInfo.processInfo.environment["AXION_SOCKET"], !env.isEmpty {
            self.socketPath = env
        } else {
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            self.socketPath = "\(home)/.axion/axiond.sock"
        }
        self.encoder = JSONEncoder()
        self.decoder = JSONDecoder()
    }

    // MARK: - Core RPC Transport

    private struct RawReply: Decodable {
        let ok: Bool
        let result: AnyCodableValue?
        let error: String?
    }

    private func sendRaw(method: String, paramsData: Data? = nil) async throws -> Data {
        let path = socketPath
        var payload = "{\"id\":1,\"method\":\"\(method)\""
        if let paramsData, let json = String(data: paramsData, encoding: .utf8) {
            payload += ",\"params\":\(json)"
        }
        payload += "}\n"
        let requestBytes = Data(payload.utf8)

        return try await Task.detached(priority: .userInitiated) {
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw AxionClientError.daemonUnavailable("socket() failed")
            }
            defer { Darwin.close(fd) }

            var timeout = timeval(tv_sec: 12, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let pathBytes = Array(path.utf8CString)
            let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
            guard pathBytes.count <= maxLen else {
                throw AxionClientError.daemonUnavailable("socket path too long")
            }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dest in
                    for (i, ch) in pathBytes.enumerated() { dest[i] = ch }
                }
            }

            let connResult = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard connResult == 0 else {
                let msg = String(cString: strerror(errno))
                throw AxionClientError.daemonUnavailable(msg)
            }

            try requestBytes.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var sent = 0
                while sent < requestBytes.count {
                    let n = Darwin.write(fd, base.advanced(by: sent), requestBytes.count - sent)
                    if n <= 0 {
                        throw AxionClientError.daemonUnavailable("write failed")
                    }
                    sent += n
                }
            }

            var response = Data()
            var buf = [UInt8](repeating: 0, count: 8192)
            while true {
                let n = Darwin.read(fd, &buf, buf.count)
                if n < 0 {
                    throw AxionClientError.daemonUnavailable("read failed")
                }
                if n == 0 { break }
                response.append(contentsOf: buf[0..<n])
                if buf[0..<n].contains(UInt8(ascii: "\n")) { break }
            }
            return response
        }.value
    }

    private func call<R: Decodable>(_ method: String) async throws -> R {
        let data = try await sendRaw(method: method, paramsData: nil)
        return try unwrapReply(data)
    }

    private func call<P: Encodable, R: Decodable>(_ method: String, params: P) async throws -> R {
        let encoded = try encoder.encode(params)
        let data = try await sendRaw(method: method, paramsData: encoded)
        return try unwrapReply(data)
    }

    private func unwrapReply<R: Decodable>(_ data: Data) throws -> R {
        guard !data.isEmpty else {
            throw AxionClientError.daemonUnavailable("empty reply from axiond")
        }
        do {
            let env = try decoder.decode(RpcEnvelope<R>.self, from: data)
            if !env.ok {
                throw AxionClientError.rpc(env.error ?? "Daemon error")
            }
            guard let res = env.result else {
                throw AxionClientError.decode("missing result")
            }
            return res
        } catch let e as AxionClientError {
            throw e
        } catch {
            // Try decoding error string even if result shape mismatched.
            if let errEnv = try? decoder.decode(RawReply.self, from: data), !errEnv.ok {
                throw AxionClientError.rpc(errEnv.error ?? "Daemon error")
            }
            throw AxionClientError.decode(error.localizedDescription)
        }
    }

    // MARK: - High-level API

    public func status() async throws -> VaultStatus { try await call("status") }

    public func unlock(password: String) async throws -> VaultStatus {
        struct P: Encodable { let password: String }
        return try await call("unlock", params: P(password: password))
    }

    public func lock() async throws -> VaultStatus { try await call("lock") }

    public func setMasterPassword(_ password: String) async throws -> VaultStatus {
        struct P: Encodable { let password: String }
        return try await call("set_master_password", params: P(password: password))
    }

    public func disableMasterPassword(_ password: String) async throws -> VaultStatus {
        struct P: Encodable { let password: String }
        return try await call("disable_master_password", params: P(password: password))
    }

    public func setSettings(autolockMinutes: UInt64? = nil, clipboardClearSeconds: UInt64? = nil, fluxAutoSync: Bool? = nil, icloudMirror: Bool? = nil) async throws -> VaultStatus {
        struct P: Encodable {
            let autolock_minutes: UInt64?
            let clipboard_clear_seconds: UInt64?
            let flux_auto_sync: Bool?
            let icloud_mirror: Bool?
        }
        return try await call("set_settings", params: P(
            autolock_minutes: autolockMinutes,
            clipboard_clear_seconds: clipboardClearSeconds,
            flux_auto_sync: fluxAutoSync,
            icloud_mirror: icloudMirror
        ))
    }

    public func listItems(includeTrashed: Bool = true) async throws -> [ItemSummary] {
        struct P: Encodable { let include_trashed: Bool }
        return try await call("list_items", params: P(include_trashed: includeTrashed))
    }

    public func getItem(id: String) async throws -> VaultItem {
        struct P: Encodable { let id: String }
        return try await call("get_item", params: P(id: id))
    }

    public func upsertItem(_ item: VaultItem) async throws -> VaultItem {
        struct P: Encodable { let item: VaultItem }
        return try await call("upsert_item", params: P(item: item))
    }

    public func trashItem(id: String) async throws {
        struct P: Encodable { let id: String }
        let _: [String: Bool] = try await call("trash_item", params: P(id: id))
    }

    public func restoreItem(id: String) async throws {
        struct P: Encodable { let id: String }
        let _: [String: Bool] = try await call("restore_item", params: P(id: id))
    }

    public func purgeItem(id: String) async throws {
        struct P: Encodable { let id: String }
        let _: [String: Bool] = try await call("purge_item", params: P(id: id))
    }

    public func emptyTrash() async throws -> Int {
        let res: [String: Int] = try await call("empty_trash")
        return res["purged"] ?? 0
    }

    public func touchItem(id: String) async throws {
        struct P: Encodable { let id: String }
        let _: [String: Bool] = try await call("touch_item", params: P(id: id))
    }

    public func toggleFavorite(id: String) async throws -> Bool {
        struct P: Encodable { let id: String }
        let res: [String: Bool] = try await call("toggle_favorite", params: P(id: id))
        return res["favorite"] ?? false
    }

    public func togglePinned(id: String) async throws -> Bool {
        struct P: Encodable { let id: String }
        let res: [String: Bool] = try await call("toggle_pinned", params: P(id: id))
        return res["pinned"] ?? false
    }

    public func getTotp(id: String) async throws -> TotpCode {
        struct P: Encodable { let id: String }
        return try await call("get_totp", params: P(id: id))
    }

    public func computeTotp(uri: String) async throws -> TotpCode {
        struct P: Encodable { let uri: String }
        return try await call("compute_totp", params: P(uri: uri))
    }

    public func generatePassword(_ options: PasswordOptions = PasswordOptions()) async throws -> GeneratedSecret {
        struct P: Encodable { let options: PasswordOptions }
        return try await call("generate_password", params: P(options: options))
    }

    public func generatePassphrase(_ options: PassphraseOptions = PassphraseOptions()) async throws -> GeneratedSecret {
        struct P: Encodable { let options: PassphraseOptions }
        return try await call("generate_passphrase", params: P(options: options))
    }

    public func healthAudit() async throws -> HealthReport { try await call("health_audit") }

    public func syncStatus() async throws -> SyncStatus { try await call("sync_status") }

    public func syncNow() async throws -> SyncResult { try await call("sync_now") }

    public func configurePeer(peerUrl: String?, peerName: String?, syncToken: String? = nil, icloudMirror: Bool? = nil) async throws -> SyncStatus {
        struct P: Encodable {
            let peer_url: String?
            let peer_name: String?
            let sync_token: String?
            let icloud_mirror: Bool?
        }
        return try await call("configure_peer", params: P(
            peer_url: peerUrl,
            peer_name: peerName,
            sync_token: syncToken,
            icloud_mirror: icloudMirror
        ))
    }

    public func fluxBridgeStatus() async throws -> FluxBridgeStatus { try await call("flux_bridge_status") }

    public func fluxImportVault(fluxPassword: String? = nil) async throws -> FluxSyncResult {
        struct P: Encodable { let flux_password: String? }
        return try await call("flux_import_vault", params: P(flux_password: fluxPassword))
    }

    public func fluxPushVault(fluxPassword: String? = nil) async throws -> FluxSyncResult {
        struct P: Encodable { let flux_password: String? }
        return try await call("flux_push_vault", params: P(flux_password: fluxPassword))
    }

    public func importFile(path: String, passphrase: String? = nil) async throws -> ImportResult {
        struct P: Encodable { let path: String; let passphrase: String? }
        return try await call("import_file", params: P(path: path, passphrase: passphrase))
    }

    public func exportFile(path: String, format: String, passphrase: String) async throws -> ExportResult {
        struct P: Encodable { let path: String; let format: String; let passphrase: String }
        return try await call("export_file", params: P(path: path, format: format, passphrase: passphrase))
    }
}

private struct AnyCodableValue: Decodable {}

private struct RpcEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let result: T?
    let error: String?
}

/// Biometric / macOS device owner authentication via Touch ID or login password.
public enum BiometricGate {
    public static func canUseTouchID() -> Bool {
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    public static func authenticate(reason: String) async -> Bool {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = "Use Password"
        do {
            return try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }
}
