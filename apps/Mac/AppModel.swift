import AppKit
import AxionKit
import Foundation
import SwiftUI

enum NavDestination: Hashable {
    case home
    case all
    case favorites
    case recent
    case category(ItemKind)
    case tag(String)
    case trash
    case health
    case generator
    case assistant
    case syncAndFlux
}

struct AssistantChatTurn: Identifiable, Hashable {
    let id: UUID
    let role: String // "user" | "assistant"
    var content: String
    var model: String?
    var latencyMs: UInt64?
    var thinking: String?
    var toolTrace: [AiToolTraceEntry]
    var proposedActions: [AiProposedAction]
    var attachedResources: [String]
    var isError: Bool

    init(
        id: UUID = UUID(),
        role: String,
        content: String,
        model: String? = nil,
        latencyMs: UInt64? = nil,
        thinking: String? = nil,
        toolTrace: [AiToolTraceEntry] = [],
        proposedActions: [AiProposedAction] = [],
        attachedResources: [String] = [],
        isError: Bool = false
    ) {
        self.id = id
        self.role = role
        self.content = content
        self.model = model
        self.latencyMs = latencyMs
        self.thinking = thinking
        self.toolTrace = toolTrace
        self.proposedActions = proposedActions
        self.attachedResources = attachedResources
        self.isError = isError
    }
}

enum SortOrder: String, CaseIterable {
    case name = "Name"
    case updated = "Recently Modified"
    case recent = "Recently Used"
}

enum DaemonConnection: Equatable {
    case connecting
    case connected
    case offline(String)
}

@MainActor
@Observable
final class AppModel {
    let client = AxionClient()

    var connection: DaemonConnection = .connecting
    var status: VaultStatus?
    var syncStatus: SyncStatus?
    var fluxStatus: FluxBridgeStatus?
    var healthReport: HealthReport?
    var securityPosture: SecurityPosture?
    var auditReport: AuditLogReport?
    var sshAgentInfo: SshAgentInfo?

    var items: [ItemSummary] = [] {
        didSet { rebuildIndices() }
    }
    var selectedID: String?
    var selectedItem: VaultItem?
    var selectedTotp: TotpCode?

    var destination: NavDestination = .home {
        didSet { recomputeFiltered() }
    }
    var searchQuery: String = "" {
        didSet {
            if !searchQuery.trimmingCharacters(in: .whitespaces).isEmpty && destination == .home {
                destination = .all
            }
            recomputeFiltered()
        }
    }
    var sortOrder: SortOrder = .name {
        didSet { recomputeFiltered() }
    }

    // Precomputed indices (rebuilt only when items/filter/sort actually change).
    private(set) var activeItems: [ItemSummary] = []
    private(set) var trashedItems: [ItemSummary] = []
    private(set) var filteredItems: [ItemSummary] = []
    private(set) var allTags: [String] = []
    private var categoryCounts: [ItemKind: Int] = [:]
    private var searchHaystack: [String: String] = [:]

    var paletteOpen = false
    var editorMode: EditorMode?
    var softLocked = false
    var screenCaptureShield: Bool = UserDefaults.standard.object(forKey: "axion.screenCaptureShield") as? Bool ?? true {
        didSet {
            UserDefaults.standard.set(screenCaptureShield, forKey: "axion.screenCaptureShield")
            applyWindowProtection()
        }
    }

    var toastMessage: String?
    var toastIsError = false
    var isSyncing = false

    // AI Assistant (Gemma 4 on Amaterasu Tailscale + Zero-Secret Capabilities)
    var aiStatus: AiStatusInfo?
    var aiCapabilities: AiCapabilityCatalog?
    var aiMessages: [AssistantChatTurn] = []
    var aiPendingActions: [AiProposedAction] = []
    var aiAttachedResources: [String] = []
    var aiSelectedModel: String = "gemma4:12b-it-qat"
    var aiIsGenerating = false
    var aiThinkEnabled = false
    var aiResourcePreview: AiResourceContent?

    private var toastTask: Task<Void, Never>?
    private var clipboardTask: Task<Void, Never>?
    private var lastSecretClipboardChangeCount: Int?
    private var pollTask: Task<Void, Never>?
    private var totpTask: Task<Void, Never>?
    private var observers: [NSObjectProtocol] = []
    private var started = false

    enum EditorMode: Identifiable {
        case create(ItemKind)
        case edit(VaultItem)

        var id: String {
            switch self {
            case .create(let k): "create-\(k.rawValue)"
            case .edit(let item): "edit-\(item.id)"
            }
        }
    }

    var isLocked: Bool {
        (status?.locked ?? false) || softLocked
    }

    func count(for kind: ItemKind) -> Int {
        categoryCounts[kind] ?? 0
    }

    // MARK: - Indexed Filtering & Sorting

    private func rebuildIndices() {
        var active: [ItemSummary] = []
        var trashed: [ItemSummary] = []
        var counts: [ItemKind: Int] = [:]
        var tagSet: Set<String> = []
        var haystack: [String: String] = [:]
        active.reserveCapacity(items.count)
        haystack.reserveCapacity(items.count)

        for item in items {
            let hay = "\(item.title)\n\(item.subtitle)\n\(item.primaryHost ?? "")\n\(item.tags.joined(separator: " "))\n\(A.singularLabel(for: item.kind))".lowercased()
            haystack[item.id] = hay
            if item.isTrashed {
                trashed.append(item)
            } else {
                active.append(item)
                counts[item.kind, default: 0] += 1
                for t in item.tags {
                    let trimmed = t.trimmingCharacters(in: .whitespaces)
                    if !trimmed.isEmpty { tagSet.insert(trimmed) }
                }
            }
        }

        activeItems = active
        trashedItems = trashed
        categoryCounts = counts
        allTags = tagSet.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
        searchHaystack = haystack
        recomputeFiltered()
    }

    private func recomputeFiltered() {
        var list: [ItemSummary]
        switch destination {
        case .all:
            list = activeItems
        case .favorites:
            list = activeItems.filter { $0.favorite || $0.pinned }
        case .recent:
            list = activeItems
                .filter { $0.lastUsedMs > 0 || $0.updatedMs > 0 }
                .sorted { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) }
        case .category(let kind):
            list = activeItems.filter { $0.kind == kind }
        case .tag(let tag):
            list = activeItems.filter { $0.tags.contains { $0.caseInsensitiveCompare(tag) == .orderedSame } }
        case .trash:
            list = trashedItems
        case .home, .health, .generator, .assistant, .syncAndFlux:
            list = activeItems
        }

        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter { (searchHaystack[$0.id] ?? "").contains(q) }
        }

        if destination != .recent {
            switch sortOrder {
            case .name:
                list.sort {
                    if $0.pinned != $1.pinned { return $0.pinned }
                    if $0.favorite != $1.favorite { return $0.favorite }
                    return $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
                }
            case .updated:
                list.sort { $0.updatedMs > $1.updatedMs }
            case .recent:
                list.sort { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) }
            }
        }
        filteredItems = list
    }

    // MARK: - Lifecycle & OS Security Observers

    func start() {
        guard !started else { return }
        started = true
        installSecurityObservers()
        Task {
            applyWindowProtection()
            await connectAndLoad()
            startPolling()
            startTotpTicker()
        }
    }

    func applyWindowProtection() {
        guard let app = NSApp else { return }
        let sharing: NSWindow.SharingType = screenCaptureShield ? .none : .readOnly
        for win in app.windows {
            win.sharingType = sharing
        }
    }

    private func installSecurityObservers() {
        let ws = NSWorkspace.shared.notificationCenter
        let lockHandler: @Sendable (Notification) -> Void = { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.lockDueToSystemEvent()
            }
        }
        observers.append(ws.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main, using: lockHandler))
        observers.append(ws.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main, using: lockHandler))
        observers.append(ws.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main, using: lockHandler))
        observers.append(
            DistributedNotificationCenter.default().addObserver(
                forName: Notification.Name("com.apple.screenIsLocked"),
                object: nil,
                queue: .main,
                using: lockHandler
            )
        )
        observers.append(
            NotificationCenter.default.addObserver(
                forName: NSApplication.willTerminateNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.clearSecretClipboardIfOwned()
                }
            }
        )
        observers.append(
            NotificationCenter.default.addObserver(
                forName: NSWindow.didBecomeKeyNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.applyWindowProtection()
                }
            }
        )
    }

    private func lockDueToSystemEvent() async {
        clearSecretClipboardIfOwned()
        selectedItem = nil
        selectedTotp = nil
        paletteOpen = false
        if status?.protection == "password" {
            status = try? await client.lock()
        } else {
            softLocked = true
        }
    }

    func connectAndLoad() async {
        do {
            let st = try await client.status()
            status = st
            connection = .connected
            await refreshAll()
        } catch {
            tryLaunchLocalDaemon()
            try? await Task.sleep(for: .milliseconds(450))
            do {
                let st = try await client.status()
                status = st
                connection = .connected
                await refreshAll()
            } catch {
                connection = .offline(error.localizedDescription)
            }
        }
    }

    private func tryLaunchLocalDaemon() {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let bin = "\(home)/.axion/bin/axiond"
        guard FileManager.default.isExecutableFile(atPath: bin) else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try? proc.run()
    }

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(10))
                guard let self else { break }
                await self.refreshQuiet()
            }
        }
    }

    /// Local 1Hz countdown ticker: only fetches from `axiond` when a TOTP period rolls over (30x fewer IPC calls).
    private func startTotpTicker() {
        totpTask?.cancel()
        totpTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self else { break }
                guard !self.isLocked, let item = self.selectedItem, self.itemHasTotp(item) else { continue }
                if let cur = self.selectedTotp, cur.remaining > 1 {
                    self.selectedTotp = TotpCode(code: cur.code, period: cur.period, remaining: cur.remaining - 1)
                } else if let fresh = try? await self.client.getTotp(id: item.id) {
                    self.selectedTotp = fresh
                }
            }
        }
    }

    private func itemHasTotp(_ item: VaultItem) -> Bool {
        if case .login(let l) = item.payload, !l.totp.trimmingCharacters(in: .whitespaces).isEmpty {
            return true
        }
        return item.customFields.contains { $0.kind == .totp && !$0.value.trimmingCharacters(in: .whitespaces).isEmpty }
    }

    func refreshAll() async {
        do {
            let st = try await client.status()
            status = st
            connection = .connected
            async let syncReq = client.syncStatus()
            async let fluxReq = client.fluxBridgeStatus()
            syncStatus = try? await syncReq
            fluxStatus = try? await fluxReq

            if !st.locked {
                let fetched = try await client.listItems(includeTrashed: true)
                items = fetched
                if let sel = selectedID {
                    if fetched.contains(where: { $0.id == sel }) {
                        await loadSelected(id: sel)
                    } else {
                        selectedID = filteredItems.first?.id
                        if let next = selectedID { await loadSelected(id: next) } else { selectedItem = nil; selectedTotp = nil }
                    }
                } else if let first = filteredItems.first {
                    selectedID = first.id
                    await loadSelected(id: first.id)
                }
                if destination == .health || destination == .home {
                    healthReport = try? await client.healthAudit()
                }
                if destination == .syncAndFlux || destination == .home {
                    await loadSecurity()
                }
                publishWidgetSnapshot()
            } else {
                items = []
                selectedItem = nil
                selectedTotp = nil
            }
        } catch {
            connection = .offline(error.localizedDescription)
        }
    }

    private func refreshQuiet() async {
        guard let st = try? await client.status() else {
            connection = .offline("axiond not responding")
            return
        }
        let digestChanged = status?.digest != st.digest || status?.locked != st.locked
        status = st
        connection = .connected
        syncStatus = try? await client.syncStatus()
        fluxStatus = try? await client.fluxBridgeStatus()
        if !st.locked, digestChanged || items.isEmpty {
            if let fetched = try? await client.listItems(includeTrashed: true) {
                items = fetched
                if let sel = selectedID, fetched.contains(where: { $0.id == sel }) {
                    await loadSelected(id: sel)
                }
            }
        }
    }

    func loadHomeData() async {
        guard !isLocked else { return }
        async let hReq = client.healthAudit()
        async let secReq = client.securityInfo()
        async let auditReq = client.auditLog(limit: 10)
        async let sshReq = client.sshAgentStatus()
        healthReport = try? await hReq
        securityPosture = try? await secReq
        auditReport = try? await auditReq
        sshAgentInfo = try? await sshReq
        publishWidgetSnapshot()
    }

    func handleDeepLink(_ url: URL) {
        guard url.scheme?.lowercased() == "axion" else { return }
        NSApp?.activate(ignoringOtherApps: true)
        let host = (url.host ?? "").lowercased()
        let pathParts = url.pathComponents.filter { $0 != "/" }
        switch host {
        case "home":
            destination = .home
        case "search":
            paletteOpen = true
        case "generator":
            destination = .generator
        case "sync":
            destination = .syncAndFlux
            Task { await triggerSync() }
        case "category":
            if let raw = pathParts.first, let kind = ItemKind(rawValue: raw) {
                destination = .category(kind)
            } else {
                destination = .all
            }
        case "item":
            if let itemId = pathParts.first {
                Task { await jumpToItem(id: itemId) }
            }
        default:
            destination = .home
        }
    }

    func publishWidgetSnapshot() {
        let active = activeItems
        let pinnedSrc = active.filter { $0.pinned || $0.favorite }
        let topList = (pinnedSrc.isEmpty ? active.sorted { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) } : pinnedSrc).prefix(4)
        let pinned = topList.map {
            WidgetPinnedItem(
                id: $0.id,
                title: $0.title.isEmpty ? "Untitled" : $0.title,
                subtitle: $0.subtitle,
                kind: $0.kind,
                hasTotp: $0.hasTotp
            )
        }
        let snap = AxionWidgetSnapshot(
            deviceName: status?.deviceName ?? "Mac",
            peerName: syncStatus?.peerName,
            inSync: syncStatus?.inSync == true || syncStatus?.peerOnline == true,
            protection: status?.protection == "password" ? "Argon2id" : "Keychain",
            totalItems: active.count,
            loginCount: count(for: .login),
            sshKeyCount: count(for: .sshKey),
            cardCount: count(for: .card),
            apiKeyCount: count(for: .apiKey),
            identityCount: count(for: .identity),
            cryptoCount: count(for: .cryptoRecovery),
            bankCount: count(for: .bankAccount),
            noteCount: count(for: .secureNote),
            totpCount: active.filter(\.hasTotp).count,
            autoFillCount: count(for: .login),
            weakCount: healthReport?.weakCount ?? 0,
            reusedCount: healthReport?.reusedCount ?? 0,
            healthScore: Int(healthReport?.score ?? 100),
            pinnedItems: pinned
        )
        AxionWidgetStore.save(snap)
    }

    func loadSecurity() async {
        async let secReq = client.securityInfo()
        async let auditReq = client.auditLog(limit: 25)
        async let sshReq = client.sshAgentStatus()
        securityPosture = try? await secReq
        auditReport = try? await auditReq
        sshAgentInfo = try? await sshReq
    }

    func installSshAgentConfig() async {
        do {
            let path = try await client.installSshConfig()
            await loadSecurity()
            toast("Configured IdentityAgent in \(path)")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func generatePairingURI() async -> String? {
        if BiometricGate.canUseTouchID() {
            let ok = await BiometricGate.authenticate(reason: "Authenticate to generate iPhone / iPad pairing QR code")
            guard ok else {
                toast("Pairing cancelled", isError: true)
                return nil
            }
        }
        do {
            let bundle = try await client.pairingPayload()
            return try bundle.toPairingURI()
        } catch {
            toast(error.localizedDescription, isError: true)
            return nil
        }
    }

    func attachFile(to itemId: String, url: URL) async {
        do {
            let data = try Data(contentsOf: url)
            if data.count > 16 * 1024 * 1024 {
                toast("Attachment exceeds 16 MiB limit", isError: true)
                return
            }
            let filename = url.lastPathComponent
            let mime = mimeType(for: url)
            let meta = try await client.addAttachment(itemId: itemId, filename: filename, mimeType: mime, data: data)
            await refreshAll()
            toast("Attached \(meta.filename) (AES-256-GCM encrypted)")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func exportAttachment(itemId: String, attachment: AttachmentMeta) async {
        do {
            let (meta, raw) = try await client.getAttachment(itemId: itemId, attachmentId: attachment.id)
            let panel = NSSavePanel()
            panel.nameFieldStringValue = meta.filename
            panel.canCreateDirectories = true
            guard panel.runModal() == .OK, let dest = panel.url else { return }
            try raw.write(to: dest, options: .atomic)
            toast("Saved \(meta.filename)")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func deleteAttachment(itemId: String, attachment: AttachmentMeta) async {
        do {
            _ = try await client.deleteAttachment(itemId: itemId, attachmentId: attachment.id)
            await refreshAll()
            toast("Removed \(attachment.filename)")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    private func mimeType(for url: URL) -> String {
        switch url.pathExtension.lowercased() {
        case "pdf": return "application/pdf"
        case "png": return "image/png"
        case "jpg", "jpeg": return "image/jpeg"
        case "txt", "md", "log", "conf": return "text/plain"
        case "json": return "application/json"
        case "pem", "crt", "cer", "pub": return "application/x-pem-file"
        case "p12", "pfx": return "application/x-pkcs12"
        case "zip": return "application/zip"
        default: return "application/octet-stream"
        }
    }

    func migrateToKeychain() async {
        do {
            _ = try await client.migrateKeyToKeychain()
            await refreshAll()
            await loadSecurity()
            toast("Key migrated to macOS Keychain & key.bin shredded")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func selectItem(id: String) async {
        selectedID = id
        await loadSelected(id: id)
    }

    func loadSelected(id: String) async {
        guard !isLocked else { return }
        do {
            let item = try await client.getItem(id: id)
            selectedItem = item
            if itemHasTotp(item) {
                selectedTotp = try? await client.getTotp(id: id)
            } else {
                selectedTotp = nil
            }
        } catch {
            selectedItem = nil
            selectedTotp = nil
        }
    }

    func jumpToItem(id: String) async {
        if items.first(where: { $0.id == id })?.isTrashed == true {
            destination = .trash
        } else {
            destination = .all
        }
        await selectItem(id: id)
    }

    // MARK: - Lock / Unlock

    func unlock(password: String) async throws {
        if status?.locked == true {
            status = try await client.unlock(password: password)
        }
        softLocked = false
        await refreshAll()
    }

    func unlockWithTouchID() async -> Bool {
        guard status?.locked == false else { return false }
        let ok = await BiometricGate.authenticate(reason: "Unlock Axion Vault")
        if ok {
            softLocked = false
            await refreshAll()
        }
        return ok
    }

    func lockNow() async {
        clearSecretClipboardIfOwned()
        if status?.protection == "password" {
            status = try? await client.lock()
        } else {
            softLocked = true
        }
        selectedItem = nil
        selectedTotp = nil
        toast("Vault locked")
    }

    // MARK: - CRUD

    func saveItem(_ item: VaultItem) async {
        do {
            let saved = try await client.upsertItem(item)
            await refreshAll()
            selectedID = saved.id
            selectedItem = saved
            if itemHasTotp(saved) {
                selectedTotp = try? await client.getTotp(id: saved.id)
            }
            toast("Saved \"\(saved.title)\"")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func toggleFavorite(_ id: String) async {
        do {
            let fav = try await client.toggleFavorite(id: id)
            await refreshAll()
            toast(fav ? "Added to Favorites" : "Removed from Favorites")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func togglePinned(_ id: String) async {
        do {
            let pin = try await client.togglePinned(id: id)
            await refreshAll()
            toast(pin ? "Pinned to top" : "Unpinned")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func trashItem(_ id: String) async {
        do {
            try await client.trashItem(id: id)
            if selectedID == id { selectedID = nil; selectedItem = nil }
            await refreshAll()
            toast("Moved to Trash")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func restoreItem(_ id: String) async {
        do {
            try await client.restoreItem(id: id)
            await refreshAll()
            toast("Item restored")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func purgeItem(_ id: String) async {
        do {
            try await client.purgeItem(id: id)
            if selectedID == id { selectedID = nil; selectedItem = nil }
            await refreshAll()
            toast("Permanently deleted")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func emptyTrash() async {
        do {
            let n = try await client.emptyTrash()
            selectedID = nil
            selectedItem = nil
            await refreshAll()
            toast("Emptied \(n) item\(n == 1 ? "" : "s")")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func duplicateItem(_ item: VaultItem) async {
        var copy = item
        copy.id = UUID().uuidString
        copy.title = "\(item.title) Copy"
        copy.createdMs = 0
        copy.updatedMs = 0
        await saveItem(copy)
    }

    // MARK: - Sync & Flux Bridge

    func triggerSync() async {
        guard !isSyncing else { return }
        isSyncing = true
        defer { isSyncing = false }
        do {
            let res = try await client.syncNow()
            await refreshAll()
            let changes = res.pulled.added + res.pulled.updated + res.pulled.deleted
            if changes > 0 {
                toast("Synced · pulled \(changes) change\(changes == 1 ? "" : "s")")
            } else if res.pushed {
                toast("Synced · pushed latest vault to peer")
            } else if res.peerOnline {
                toast("Already in sync with \(syncStatus?.peerName ?? "peer")")
            } else if res.icloudSynced {
                toast("Synced via encrypted iCloud mirror")
            } else {
                toast("No sync peer configured")
            }
        } catch {
            syncStatus = try? await client.syncStatus()
            toast(error.localizedDescription, isError: true)
        }
    }

    func importFromFlux(password: String? = nil) async {
        do {
            let res = try await client.fluxImportVault(fluxPassword: password)
            await refreshAll()
            toast("Imported \(res.imported) login\(res.imported == 1 ? "" : "s") from Flux")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func pushToFlux(password: String? = nil) async {
        do {
            let res = try await client.fluxPushVault(fluxPassword: password)
            await refreshAll()
            toast("Pushed \(res.pushed) login\(res.pushed == 1 ? "" : "s") to Flux")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func loadHealth() async {
        healthReport = try? await client.healthAudit()
    }

    // MARK: - Local AI Assistant (Gemma 4 + Zero-Secret Capabilities)

    func loadAi() async {
        async let stReq = client.aiStatus()
        async let capReq = client.aiCapabilities()
        async let actReq = client.aiListPendingActions()

        if let st = try? await stReq {
            aiStatus = st
            if !st.defaultModel.isEmpty {
                aiSelectedModel = st.defaultModel
            }
            aiThinkEnabled = st.thinkEnabled
        }
        if let cap = try? await capReq {
            aiCapabilities = cap
        }
        if let pending = try? await actReq {
            aiPendingActions = pending
        }
    }

    func toggleAiResourceAttachment(_ uri: String) {
        if let idx = aiAttachedResources.firstIndex(of: uri) {
            aiAttachedResources.remove(at: idx)
        } else {
            aiAttachedResources.append(uri)
        }
    }

    func clearAiChat() {
        aiMessages.removeAll()
        aiAttachedResources.removeAll()
        aiResourcePreview = nil
    }

    func previewAiResource(uri: String) async {
        do {
            aiResourcePreview = try await client.aiReadResource(uri: uri)
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func updateAiConfig(
        endpoint: String? = nil,
        model: String? = nil,
        enabled: Bool? = nil,
        includeNotes: Bool? = nil,
        thinkEnabled: Bool? = nil
    ) async {
        do {
            let st = try await client.aiConfigure(
                endpoint: endpoint,
                model: model,
                enabled: enabled,
                includeNotes: includeNotes,
                thinkEnabled: thinkEnabled
            )
            aiStatus = st
            aiSelectedModel = st.defaultModel
            aiThinkEnabled = st.thinkEnabled
            toast(st.online ? "Gemma 4 connected (\(st.defaultModel))" : "Saved AI settings")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func sendAiMessage(_ text: String, promptId: String? = nil, promptArgs: [String: String]? = nil) async {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (!trimmed.isEmpty || promptId != nil), !aiIsGenerating else { return }

        let resources = aiAttachedResources
        let displayPromptTitle = promptId.flatMap { pid in
            aiCapabilities?.prompts.first(where: { $0.id == pid })?.title
        }
        let visibleUserText = if !trimmed.isEmpty {
            trimmed
        } else {
            "Run Playbook: \(displayPromptTitle ?? (promptId ?? "Assistant"))"
        }

        aiMessages.append(AssistantChatTurn(
            role: "user",
            content: visibleUserText,
            attachedResources: resources
        ))

        let wireHistory: [AiChatMessage] = aiMessages.compactMap { turn in
            guard !turn.isError else { return nil }
            let role = turn.role == "assistant" ? "assistant" : "user"
            return AiChatMessage(role: role, content: turn.content)
        }

        // Avoid sending the synthetic playbook banner inside messages when promptId carries it.
        let historyToSend = (promptId != nil && trimmed.isEmpty) ? Array(wireHistory.dropLast()) : wireHistory

        aiIsGenerating = true
        defer { aiIsGenerating = false }

        do {
            let resp = try await client.aiChat(
                messages: historyToSend,
                model: aiSelectedModel,
                promptId: promptId,
                promptArgs: promptArgs,
                resourceUris: resources,
                think: aiThinkEnabled
            )
            aiAttachedResources.removeAll()
            aiMessages.append(AssistantChatTurn(
                role: "assistant",
                content: resp.reply,
                model: resp.model,
                latencyMs: resp.latencyMs,
                thinking: resp.thinking,
                toolTrace: resp.toolTrace,
                proposedActions: resp.proposedActions,
                attachedResources: resp.attachedResources
            ))
            if let pending = try? await client.aiListPendingActions() {
                aiPendingActions = pending
            }
        } catch {
            aiMessages.append(AssistantChatTurn(
                role: "assistant",
                content: error.localizedDescription,
                isError: true
            ))
            toast(error.localizedDescription, isError: true)
        }
    }

    func runAiPrompt(_ prompt: AiPromptDescriptor, customArgs: [String: String]? = nil) async {
        for uri in prompt.suggestedResources where !aiAttachedResources.contains(uri) {
            aiAttachedResources.append(uri)
        }
        await sendAiMessage("", promptId: prompt.id, promptArgs: customArgs)
    }

    func resolveAiAction(id: String, approve: Bool) async {
        do {
            let outcome = try await client.aiResolveAction(actionId: id, approve: approve)
            for idx in aiMessages.indices {
                for aIdx in aiMessages[idx].proposedActions.indices where aiMessages[idx].proposedActions[aIdx].id == id {
                    aiMessages[idx].proposedActions[aIdx].status = outcome.status
                }
            }
            if let pending = try? await client.aiListPendingActions() {
                aiPendingActions = pending
            } else {
                aiPendingActions.removeAll { $0.id == id }
            }
            toast(outcome.message)
            if outcome.approved {
                await refreshAll()
                await loadHealth()
            }
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    // MARK: - Secure Clipboard with Auto-Clear & Lock Wipe

    func copySecret(_ value: String, label: String, sensitive: Bool = true, itemID: String? = nil) {
        guard !value.isEmpty else { return }
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        if sensitive {
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.AutoGeneratedType"))
        }
        pb.writeObjects([item])
        let expectedCount = pb.changeCount

        if let itemID {
            Task { try? await client.touchItem(id: itemID) }
        }

        let clearSecs = status?.clipboardClearSeconds ?? 30
        if sensitive {
            lastSecretClipboardChangeCount = expectedCount
            if clearSecs > 0 {
                toast("Copied \(label) · clears in \(clearSecs)s")
                clipboardTask?.cancel()
                clipboardTask = Task {
                    try? await Task.sleep(for: .seconds(clearSecs))
                    guard !Task.isCancelled else { return }
                    self.clearSecretClipboardIfOwned()
                }
            } else {
                toast("Copied \(label)")
            }
        } else {
            toast("Copied \(label)")
        }
    }

    func clearSecretClipboardIfOwned() {
        guard let expected = lastSecretClipboardChangeCount else { return }
        if NSPasteboard.general.changeCount == expected {
            NSPasteboard.general.clearContents()
        }
        lastSecretClipboardChangeCount = nil
    }

    func quickCopyPrimarySecret(for id: String) async {
        guard let item = try? await client.getItem(id: id) else { return }
        switch item.payload {
        case .login(let l):
            if !l.password.isEmpty { copySecret(l.password, label: "password", sensitive: true, itemID: id) }
        case .card(let c):
            if !c.number.isEmpty { copySecret(c.number, label: "card number", sensitive: true, itemID: id) }
        case .identity(let i):
            if !i.documentNumber.isEmpty { copySecret(i.documentNumber, label: "document number", sensitive: true, itemID: id) }
        case .apiKey(let a):
            if !a.secret.isEmpty { copySecret(a.secret, label: "API secret", sensitive: true, itemID: id) }
        case .sshKey(let s):
            if !s.publicKey.isEmpty { copySecret(s.publicKey, label: "SSH public key", sensitive: false, itemID: id) }
        case .cryptoRecovery(let c):
            if !c.seedPhrase.isEmpty { copySecret(c.seedPhrase, label: "recovery phrase", sensitive: true, itemID: id) }
        case .bankAccount(let b):
            if !b.accountNumber.isEmpty { copySecret(b.accountNumber, label: "account number", sensitive: true, itemID: id) }
        case .secureNote(let n):
            if !n.body.isEmpty { copySecret(n.body, label: "note", sensitive: true, itemID: id) }
        }
    }

    func toast(_ message: String, isError: Bool = false) {
        toastTask?.cancel()
        toastMessage = message
        toastIsError = isError
        toastTask = Task {
            try? await Task.sleep(for: .seconds(isError ? 4.0 : 2.6))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.2)) {
                toastMessage = nil
            }
        }
    }
}
