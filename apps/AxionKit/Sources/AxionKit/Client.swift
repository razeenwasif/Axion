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

#if os(macOS)
import Darwin

/// Persistent keep-alive POSIX Unix domain socket actor with automatic reconnect
/// and strict owner/permission verification on `~/.axion/axiond.sock`.
private actor SocketPool {
    private let path: String
    private let rcvTimeoutSec: Int
    private var fd: Int32 = -1
    private var nextID: UInt64 = 1

    init(path: String, rcvTimeoutSec: Int = 12) {
        self.path = path
        self.rcvTimeoutSec = rcvTimeoutSec
    }

    deinit {
        if fd >= 0 { Darwin.close(fd) }
    }

    func exchange(method: String, paramsData: Data?) throws -> Data {
        let reqID = nextID
        nextID &+= 1
        var payload = "{\"id\":\(reqID),\"method\":\"\(method)\""
        if let paramsData, let json = String(data: paramsData, encoding: .utf8) {
            payload += ",\"params\":\(json)"
        }
        payload += "}\n"
        let bytes = Data(payload.utf8)

        // Try existing persistent socket first; on broken pipe / idle EOF reconnect once.
        do {
            return try sendAndReadLine(bytes)
        } catch {
            closeFD()
            return try sendAndReadLine(bytes)
        }
    }

    private func closeFD() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    private func ensureConnected() throws -> Int32 {
        if fd >= 0 { return fd }

        // Verify socket is owned by current UID and not group/world accessible.
        var st = Darwin.stat()
        guard Darwin.lstat(path, &st) == 0 else {
            throw AxionClientError.daemonUnavailable(String(cString: strerror(errno)))
        }
        guard (st.st_mode & S_IFMT) == S_IFSOCK else {
            throw AxionClientError.daemonUnavailable("socket path is not a Unix socket")
        }
        guard st.st_uid == Darwin.geteuid(), (st.st_mode & 0o077) == 0 else {
            throw AxionClientError.daemonUnavailable("refusing insecure socket permissions")
        }

        let newFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard newFD >= 0 else {
            throw AxionClientError.daemonUnavailable("socket() failed")
        }

        // Prevent SIGPIPE crashes if daemon restarts mid-write.
        var noSigPipe: Int32 = 1
        setsockopt(newFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: rcvTimeoutSec, tv_usec: 0)
        setsockopt(newFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var sndTimeout = timeval(tv_sec: 15, tv_usec: 0)
        setsockopt(newFD, SOL_SOCKET, SO_SNDTIMEO, &sndTimeout, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8CString)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else {
            Darwin.close(newFD)
            throw AxionClientError.daemonUnavailable("socket path too long")
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dest in
                for (i, ch) in pathBytes.enumerated() { dest[i] = ch }
            }
        }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(newFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            let msg = String(cString: strerror(errno))
            Darwin.close(newFD)
            throw AxionClientError.daemonUnavailable(msg)
        }
        fd = newFD
        return newFD
    }

    private func sendAndReadLine(_ requestBytes: Data) throws -> Data {
        let sock = try ensureConnected()

        try requestBytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var sent = 0
            while sent < requestBytes.count {
                let n = Darwin.write(sock, base.advanced(by: sent), requestBytes.count - sent)
                if n <= 0 {
                    throw AxionClientError.daemonUnavailable("write failed")
                }
                sent += n
            }
        }

        var response = Data()
        response.reserveCapacity(4096)
        var buf = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = Darwin.read(sock, &buf, buf.count)
            if n < 0 {
                throw AxionClientError.daemonUnavailable("read failed")
            }
            if n == 0 {
                throw AxionClientError.daemonUnavailable("connection closed")
            }
            response.append(contentsOf: buf[0..<n])
            if buf[0..<n].contains(UInt8(ascii: "\n")) { break }
        }
        return response
    }
}

/// Async JSON-lines RPC client with keep-alive connection pooling to `~/.axion/axiond.sock`.
public final class AxionClient: Sendable {
    public let socketPath: String
    private let pool: SocketPool
    private let aiPool: SocketPool
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(socketPath: String? = nil) {
        let resolved: String
        if let p = socketPath {
            resolved = p
        } else if let env = ProcessInfo.processInfo.environment["AXION_SOCKET"], !env.isEmpty {
            resolved = env
        } else {
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            resolved = "\(home)/.axion/axiond.sock"
        }
        self.socketPath = resolved
        self.pool = SocketPool(path: resolved, rcvTimeoutSec: 12)
        self.aiPool = SocketPool(path: resolved, rcvTimeoutSec: 130)
        self.encoder = JSONEncoder()
        self.decoder = JSONDecoder()
    }

    private struct RawReply: Decodable {
        let ok: Bool
        let result: AnyCodableValue?
        let error: String?
    }

    private func call<R: Decodable>(_ method: String) async throws -> R {
        let data = try await pool.exchange(method: method, paramsData: nil)
        return try unwrapReply(data)
    }

    private func call<P: Encodable, R: Decodable>(_ method: String, params: P) async throws -> R {
        let encoded = try encoder.encode(params)
        let data = try await pool.exchange(method: method, paramsData: encoded)
        return try unwrapReply(data)
    }

    private func callAI<R: Decodable>(_ method: String) async throws -> R {
        let data = try await aiPool.exchange(method: method, paramsData: nil)
        return try unwrapReply(data)
    }

    private func callAI<P: Encodable, R: Decodable>(_ method: String, params: P) async throws -> R {
        let encoded = try encoder.encode(params)
        let data = try await aiPool.exchange(method: method, paramsData: encoded)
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

    public func setSettings(
        autolockMinutes: UInt64? = nil,
        clipboardClearSeconds: UInt64? = nil,
        fluxAutoSync: Bool? = nil,
        icloudMirror: Bool? = nil,
        sshAgentEnabled: Bool? = nil,
        sshAgentTouchId: Bool? = nil,
        sshAgentGraceSeconds: UInt64? = nil
    ) async throws -> VaultStatus {
        struct P: Encodable {
            let autolock_minutes: UInt64?
            let clipboard_clear_seconds: UInt64?
            let flux_auto_sync: Bool?
            let icloud_mirror: Bool?
            let ssh_agent_enabled: Bool?
            let ssh_agent_touchid: Bool?
            let ssh_agent_grace_seconds: UInt64?
        }
        return try await call("set_settings", params: P(
            autolock_minutes: autolockMinutes,
            clipboard_clear_seconds: clipboardClearSeconds,
            flux_auto_sync: fluxAutoSync,
            icloud_mirror: icloudMirror,
            ssh_agent_enabled: sshAgentEnabled,
            ssh_agent_touchid: sshAgentTouchId,
            ssh_agent_grace_seconds: sshAgentGraceSeconds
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

    public func securityInfo() async throws -> SecurityPosture { try await call("security_info") }

    public func auditLog(limit: Int = 30) async throws -> AuditLogReport {
        struct P: Encodable { let limit: Int }
        return try await call("audit_log", params: P(limit: limit))
    }

    public func migrateKeyToKeychain() async throws -> String {
        let res: [String: String] = try await call("migrate_key_to_keychain")
        return res["key_source"] ?? "keychain"
    }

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

    // MARK: - Encrypted Attachments, SSH Agent & Companion Pairing

    public func addAttachment(itemId: String, filename: String, mimeType: String, data: Data) async throws -> AttachmentMeta {
        struct P: Encodable {
            let item_id: String
            let filename: String
            let mime_type: String
            let data_b64: String
        }
        return try await call("add_attachment", params: P(
            item_id: itemId,
            filename: filename,
            mime_type: mimeType,
            data_b64: data.base64EncodedString()
        ))
    }

    public func getAttachment(itemId: String, attachmentId: String) async throws -> (AttachmentMeta, Data) {
        struct P: Encodable {
            let item_id: String
            let attachment_id: String
        }
        let payload: AttachmentPayload = try await call("get_attachment", params: P(item_id: itemId, attachment_id: attachmentId))
        guard let raw = Data(base64Encoded: payload.dataB64) else {
            throw AxionClientError.decode("invalid attachment base64")
        }
        return (payload.meta, raw)
    }

    public func deleteAttachment(itemId: String, attachmentId: String) async throws -> Bool {
        struct P: Encodable {
            let item_id: String
            let attachment_id: String
        }
        let res: [String: Bool] = try await call("delete_attachment", params: P(item_id: itemId, attachment_id: attachmentId))
        return res["deleted"] ?? false
    }

    public func sshAgentStatus() async throws -> SshAgentInfo {
        try await call("ssh_agent_status")
    }

    public func installSshConfig() async throws -> String {
        struct R: Decodable { let path: String }
        let res: R = try await call("install_ssh_config")
        return res.path
    }

    public func pairingPayload() async throws -> PairingBundle {
        try await call("pairing_payload")
    }

    // MARK: - Local AI Assistant (Gemma 4 + Zero-Secret Capabilities)

    public func aiStatus() async throws -> AiStatusInfo {
        try await callAI("ai_status")
    }

    public func aiConfigure(
        endpoint: String? = nil,
        model: String? = nil,
        enabled: Bool? = nil,
        includeNotes: Bool? = nil,
        thinkEnabled: Bool? = nil
    ) async throws -> AiStatusInfo {
        struct P: Encodable {
            let endpoint: String?
            let model: String?
            let enabled: Bool?
            let include_notes: Bool?
            let think_enabled: Bool?
        }
        return try await callAI("ai_configure", params: P(
            endpoint: endpoint,
            model: model,
            enabled: enabled,
            include_notes: includeNotes,
            think_enabled: thinkEnabled
        ))
    }

    public func aiCapabilities() async throws -> AiCapabilityCatalog {
        try await callAI("ai_capabilities")
    }

    public func aiReadResource(uri: String) async throws -> AiResourceContent {
        struct P: Encodable { let uri: String }
        return try await callAI("ai_read_resource", params: P(uri: uri))
    }

    public func aiChat(
        messages: [AiChatMessage],
        model: String? = nil,
        promptId: String? = nil,
        promptArgs: [String: String]? = nil,
        resourceUris: [String] = [],
        think: Bool? = nil
    ) async throws -> AiChatResponse {
        struct P: Encodable {
            let messages: [AiChatMessage]
            let model: String?
            let prompt_id: String?
            let prompt_args: [String: String]?
            let resource_uris: [String]
            let think: Bool?
        }
        return try await callAI("ai_chat", params: P(
            messages: messages,
            model: model,
            prompt_id: promptId,
            prompt_args: promptArgs,
            resource_uris: resourceUris,
            think: think
        ))
    }

    public func aiListPendingActions() async throws -> [AiProposedAction] {
        try await callAI("ai_list_pending_actions")
    }

    public func aiResolveAction(actionId: String, approve: Bool) async throws -> AiActionOutcome {
        struct P: Encodable {
            let action_id: String
            let approve: Bool
        }
        return try await callAI("ai_resolve_action", params: P(action_id: actionId, approve: approve))
    }
}

private struct AnyCodableValue: Decodable {}

private struct RpcEnvelope<T: Decodable>: Decodable {
    let ok: Bool
    let result: T?
    let error: String?
}
#endif

/// Biometric / device owner authentication via Touch ID, Face ID, or passcode.
public enum BiometricGate {
    public static func canUseTouchID() -> Bool {
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    public static func authenticate(reason: String) async -> Bool {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = "Use Passcode"
        do {
            return try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }
}
