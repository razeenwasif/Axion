import AppKit
import AxionKit
import Foundation
import SwiftUI

enum NavDestination: Hashable {
    case all
    case favorites
    case recent
    case category(ItemKind)
    case tag(String)
    case trash
    case health
    case generator
    case syncAndFlux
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

    var items: [ItemSummary] = []
    var selectedID: String?
    var selectedItem: VaultItem?
    var selectedTotp: TotpCode?

    var destination: NavDestination = .all
    var searchQuery: String = ""
    var sortOrder: SortOrder = .name

    var paletteOpen = false
    var editorMode: EditorMode?
    var softLocked = false // Local Touch ID / session lock even in keychain mode

    var toastMessage: String?
    var toastIsError = false
    var isSyncing = false

    private var toastTask: Task<Void, Never>?
    private var clipboardTask: Task<Void, Never>?
    private var pollTask: Task<Void, Never>?
    private var totpTask: Task<Void, Never>?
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

    var activeItems: [ItemSummary] {
        items.filter { !$0.isTrashed }
    }

    var trashedItems: [ItemSummary] {
        items.filter { $0.isTrashed }
    }

    var allTags: [String] {
        let set = Set(activeItems.flatMap(\.tags).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })
        return set.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    var filteredItems: [ItemSummary] {
        var list: [ItemSummary]
        switch destination {
        case .all:
            list = activeItems
        case .favorites:
            list = activeItems.filter { $0.favorite || $0.pinned }
        case .recent:
            list = activeItems.filter { $0.lastUsedMs > 0 || $0.updatedMs > 0 }
                .sorted { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) }
        case .category(let kind):
            list = activeItems.filter { $0.kind == kind }
        case .tag(let tag):
            list = activeItems.filter { $0.tags.contains(where: { $0.caseInsensitiveCompare(tag) == .orderedSame }) }
        case .trash:
            list = trashedItems
        case .health, .generator, .syncAndFlux:
            list = activeItems
        }

        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter { item in
                item.title.lowercased().contains(q)
                    || item.subtitle.lowercased().contains(q)
                    || (item.primaryHost?.lowercased().contains(q) ?? false)
                    || item.tags.contains(where: { $0.lowercased().contains(q) })
                    || A.singularLabel(for: item.kind).lowercased().contains(q)
            }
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
        return list
    }

    func count(for kind: ItemKind) -> Int {
        activeItems.filter { $0.kind == kind }.count
    }

    // MARK: - Lifecycle

    func start() {
        guard !started else { return }
        started = true
        Task {
            await connectAndLoad()
            startPolling()
            startTotpTicker()
        }
    }

    func connectAndLoad() async {
        do {
            let st = try await client.status()
            status = st
            connection = .connected
            await refreshAll()
        } catch {
            // Try starting local axiond if installed in ~/.axion/bin/axiond.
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
                try? await Task.sleep(for: .seconds(8))
                guard let self else { break }
                await self.refreshQuiet()
            }
        }
    }

    private func startTotpTicker() {
        totpTask?.cancel()
        totpTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self else { break }
                if !self.isLocked, let item = self.selectedItem,
                   self.itemHasTotp(item) {
                    if let code = try? await self.client.getTotp(id: item.id) {
                        self.selectedTotp = code
                    }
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
                if destination == .health {
                    healthReport = try? await client.healthAudit()
                }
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

    // MARK: - Secure Clipboard with Auto-Clear

    func copySecret(_ value: String, label: String, sensitive: Bool = true, itemID: String? = nil) {
        guard !value.isEmpty else { return }
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        if sensitive {
            // Standard macOS concealed/transient markers so clipboard history tools ignore secrets.
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        }
        pb.writeObjects([item])
        let expectedCount = pb.changeCount

        if let itemID {
            Task { try? await client.touchItem(id: itemID) }
        }

        let clearSecs = status?.clipboardClearSeconds ?? 30
        if sensitive && clearSecs > 0 {
            toast("Copied \(label) · clears in \(clearSecs)s")
            clipboardTask?.cancel()
            clipboardTask = Task {
                try? await Task.sleep(for: .seconds(clearSecs))
                guard !Task.isCancelled else { return }
                if NSPasteboard.general.changeCount == expectedCount {
                    NSPasteboard.general.clearContents()
                }
            }
        } else {
            toast("Copied \(label)")
        }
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
