import AuthenticationServices
import AxionKit
import Foundation
import SwiftUI
import UIKit

enum IOSTab: Hashable {
    case home
    case vault
    case generator
    case sync
}

@MainActor
@Observable
final class IOSVaultModel {
    var selectedTab: IOSTab = .home
    var pairing: PairingBundle?
    var vault: VaultDocument?
    var isLocked = true
    var isSyncing = false
    var lastSyncMessage: String?
    var toastMessage: String?
    var toastIsError = false
    var autoFillIndexedCount = 0

    var searchQuery = ""
    var selectedCategory: ItemKind? = nil
    var favoritesOnly = false
    var deepLinkedItem: VaultItem?

    private var toastTask: Task<Void, Never>?

    init() {
        pairing = AxionSharedStore.loadPairing()
        if pairing == nil {
            isLocked = false
        }
    }

    func openCategory(_ kind: ItemKind?) {
        favoritesOnly = false
        selectedCategory = kind
        selectedTab = .vault
    }

    func openFavorites() {
        selectedCategory = nil
        favoritesOnly = true
        selectedTab = .vault
    }

    func count(for kind: ItemKind) -> Int {
        activeItems.filter { $0.payload.kind == kind }.count
    }

    var totpItems: [VaultItem] {
        activeItems.filter { $0.primaryTotpUri != nil }
    }

    var quickAccessItems: [VaultItem] {
        let pinnedOrFav = activeItems.filter { $0.pinned || $0.favorite }
        if !pinnedOrFav.isEmpty { return Array(pinnedOrFav.prefix(4)) }
        return Array(
            activeItems
                .sorted { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) }
                .prefix(4)
        )
    }

    var recentItems: [VaultItem] {
        Array(
            activeItems
                .sorted { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) }
                .prefix(4)
        )
    }

    var healthSummary: (weak: Int, reused: Int) {
        var pwCounts: [String: Int] = [:]
        var weak = 0
        for item in activeItems {
            guard case .login(let l) = item.payload, !l.password.isEmpty else { continue }
            pwCounts[l.password, default: 0] += 1
            if l.password.count < 10 { weak += 1 }
        }
        let reused = pwCounts.values.filter { $0 > 1 }.reduce(0, +)
        return (weak, reused)
    }

    func quickCopyPrimarySecret(for item: VaultItem) {
        switch item.payload {
        case .login(let l):
            if !l.password.isEmpty { copySecret(l.password, label: "\(item.title) password", sensitive: true) }
        case .card(let c):
            if !c.number.isEmpty { copySecret(c.number, label: "card number", sensitive: true) }
        case .identity(let i):
            if !i.documentNumber.isEmpty { copySecret(i.documentNumber, label: "document number", sensitive: true) }
        case .apiKey(let a):
            if !a.secret.isEmpty { copySecret(a.secret, label: "API key", sensitive: true) }
        case .sshKey(let s):
            if !s.publicKey.isEmpty { copySecret(s.publicKey, label: "SSH public key", sensitive: false) }
        case .cryptoRecovery(let c):
            if !c.seedPhrase.isEmpty { copySecret(c.seedPhrase, label: "recovery phrase", sensitive: true) }
        case .bankAccount(let b):
            if !b.accountNumber.isEmpty { copySecret(b.accountNumber, label: "account number", sensitive: true) }
        case .secureNote(let n):
            if !n.body.isEmpty { copySecret(n.body, label: "note", sensitive: true) }
        }
    }

    var activeItems: [VaultItem] {
        (vault?.activeItems ?? []).sorted {
            if $0.pinned != $1.pinned { return $0.pinned }
            if $0.favorite != $1.favorite { return $0.favorite }
            return $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
        }
    }

    var filteredItems: [VaultItem] {
        var list = activeItems
        if favoritesOnly {
            list = list.filter { $0.favorite || $0.pinned }
        }
        if let cat = selectedCategory {
            list = list.filter { $0.payload.kind == cat }
        }
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter { item in
                item.title.lowercased().contains(q)
                    || item.computedSubtitle.lowercased().contains(q)
                    || (item.primaryHost?.lowercased().contains(q) ?? false)
                    || item.tags.contains { $0.lowercased().contains(q) }
            }
        }
        return list
    }

    func unlockWithBiometrics() async {
        guard pairing != nil else {
            isLocked = false
            return
        }
        let ok = await BiometricGate.authenticate(reason: "Unlock Axion Vault")
        if ok {
            loadCachedVault()
            isLocked = false
            await syncNow(silent: true)
        }
    }

    func lockNow() {
        guard pairing != nil else { return }
        vault = nil
        isLocked = true
    }

    func loadCachedVault() {
        do {
            vault = try AxionSharedStore.loadDecryptedVault()
            publishWidgetSnapshot()
            Task { await refreshAutoFillStore() }
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func handleDeepLink(_ url: URL) {
        guard url.scheme?.lowercased() == "axion" else { return }
        let host = (url.host ?? "").lowercased()
        let pathParts = url.pathComponents.filter { $0 != "/" }
        switch host {
        case "home":
            selectedTab = .home
        case "search":
            selectedCategory = nil
            favoritesOnly = false
            selectedTab = .vault
        case "generator":
            selectedTab = .generator
        case "sync":
            selectedTab = .sync
            Task { await syncNow(silent: false) }
        case "category":
            if let raw = pathParts.first, let kind = ItemKind(rawValue: raw) {
                openCategory(kind)
            } else {
                openCategory(nil)
            }
        case "item":
            if let itemId = pathParts.first, let item = activeItems.first(where: { $0.id == itemId }) {
                selectedTab = .vault
                deepLinkedItem = item
            } else {
                selectedTab = .vault
            }
        default:
            selectedTab = .home
        }
    }

    func publishWidgetSnapshot() {
        let items = activeItems
        let health = healthSummary
        let pinned = quickAccessItems.prefix(4).map { item in
            WidgetPinnedItem(
                id: item.id,
                title: item.title.isEmpty ? "Untitled" : item.title,
                subtitle: item.computedSubtitle,
                kind: item.payload.kind,
                hasTotp: item.primaryTotpUri != nil
            )
        }
        let snap = AxionWidgetSnapshot(
            deviceName: UIDevice.current.name,
            peerName: pairing?.deviceName,
            inSync: pairing != nil,
            protection: "Face ID",
            totalItems: items.count,
            loginCount: count(for: .login),
            sshKeyCount: count(for: .sshKey),
            cardCount: count(for: .card),
            apiKeyCount: count(for: .apiKey),
            identityCount: count(for: .identity),
            cryptoCount: count(for: .cryptoRecovery),
            bankCount: count(for: .bankAccount),
            noteCount: count(for: .secureNote),
            totpCount: totpItems.count,
            autoFillCount: autoFillIndexedCount > 0 ? autoFillIndexedCount : count(for: .login),
            weakCount: health.weak,
            reusedCount: health.reused,
            healthScore: health.weak == 0 ? 96 : max(10, 100 - health.weak * 2),
            pinnedItems: pinned
        )
        AxionWidgetStore.save(snap)
    }

    func pair(uri: String) async {
        do {
            let bundle = try PairingBundle.fromPairingURI(uri)
            try AxionSharedStore.savePairing(bundle)
            pairing = bundle
            isLocked = false
            toast("Paired with \(bundle.deviceName)")
            await syncNow(silent: false)
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func unpair() {
        AxionSharedStore.clearPairing()
        pairing = nil
        vault = nil
        isLocked = false
        Task {
            try? await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
            autoFillIndexedCount = 0
        }
        toast("Unpaired and wiped local vault cache")
    }

    func syncNow(silent: Bool = false) async {
        guard let pairing,
              let masterKey = AxionCrypto.hexToData(pairing.vaultKeyHex),
              let peerURL = pairing.peerUrl, !peerURL.isEmpty else {
            if !silent { toast("No Tailscale peer URL configured — use iCloud Drive import or pair again", isError: true) }
            return
        }
        guard !isSyncing else { return }
        isSyncing = true
        defer { isSyncing = false }

        do {
            let blob = try await AxionPeerSync.pullEnvelope(baseURL: peerURL, syncToken: pairing.syncToken)
            let (_, incoming) = try AxionCrypto.openEnvelope(blob, masterKey: masterKey)
            if var local = vault {
                let stats = AxionCrypto.mergeVaults(local: &local, incoming: incoming)
                vault = local
                let (_, mergedBlob) = try AxionCrypto.sealEnvelope(vault: local, masterKey: masterKey, sourceDevice: UIDevice.current.name)
                try AxionSharedStore.saveEncryptedEnvelope(mergedBlob)
                lastSyncMessage = "Synced · \(local.activeItems.count) items (+\(stats.added) ~\(stats.updated))"
            } else {
                vault = incoming
                try AxionSharedStore.saveEncryptedEnvelope(blob)
                lastSyncMessage = "Synced · \(incoming.activeItems.count) items"
            }
            await refreshAutoFillStore()
            publishWidgetSnapshot()
            if !silent { toast(lastSyncMessage ?? "Vault synced") }
        } catch {
            lastSyncMessage = error.localizedDescription
            if !silent { toast(error.localizedDescription, isError: true) }
        }
    }

    func importSyncEnvelope(from url: URL) async {
        guard let pairing, let masterKey = AxionCrypto.hexToData(pairing.vaultKeyHex) else {
            toast("Pair with your Mac first so Axion has your vault key", isError: true)
            return
        }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        do {
            let blob = try Data(contentsOf: url)
            let (_, incoming) = try AxionCrypto.openEnvelope(blob, masterKey: masterKey)
            if var local = vault {
                _ = AxionCrypto.mergeVaults(local: &local, incoming: incoming)
                vault = local
                let (_, mergedBlob) = try AxionCrypto.sealEnvelope(vault: local, masterKey: masterKey, sourceDevice: UIDevice.current.name)
                try AxionSharedStore.saveEncryptedEnvelope(mergedBlob)
            } else {
                vault = incoming
                try AxionSharedStore.saveEncryptedEnvelope(blob)
            }
            await refreshAutoFillStore()
            publishWidgetSnapshot()
            toast("Imported encrypted vault (\(vault?.activeItems.count ?? 0) items)")
        } catch {
            toast(error.localizedDescription, isError: true)
        }
    }

    func refreshAutoFillStore() async {
        guard let vault else { return }
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else {
            autoFillIndexedCount = 0
            return
        }
        var identities: [ASPasswordCredentialIdentity] = []
        for item in vault.activeLogins {
            guard case .login(let l) = item.payload, !l.username.isEmpty else { continue }
            let domains = l.urls.map(AxionHost.hostOf).filter { !$0.isEmpty }
            let primary = domains.first ?? item.title
            let service = ASCredentialServiceIdentifier(identifier: primary, type: .domain)
            identities.append(
                ASPasswordCredentialIdentity(
                    serviceIdentifier: service,
                    user: l.username,
                    recordIdentifier: item.id
                )
            )
        }
        do {
            try await store.replaceCredentialIdentities(identities)
            autoFillIndexedCount = identities.count
        } catch {
            // Silently ignore if AutoFill permission hasn't been enabled yet in iOS Settings.
        }
    }

    func decryptAttachmentToTempFile(itemId: String, attachment: AttachmentMeta) throws -> URL {
        guard let vault, let pairing, let masterKey = AxionCrypto.hexToData(pairing.vaultKeyHex) else {
            throw AxionCryptoError.invalidKey
        }
        let (meta, raw) = try AxionCrypto.openAttachment(vault: vault, masterKey: masterKey, itemId: itemId, attachmentId: attachment.id)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("axion-preview", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let dest = dir.appendingPathComponent(meta.filename)
        try raw.write(to: dest, options: [.atomic, .completeFileProtection])
        return dest
    }

    func copySecret(_ value: String, label: String, sensitive: Bool = true) {
        guard !value.isEmpty else { return }
        let pb = UIPasteboard.general
        if sensitive {
            let expiry = Date().addingTimeInterval(30)
            pb.setItems(
                [[UIPasteboard.typeAutomatic: value]],
                options: [.localOnly: true, .expirationDate: expiry]
            )
            toast("Copied \(label) · expires in 30s")
        } else {
            pb.string = value
            toast("Copied \(label)")
        }
    }

    func toast(_ message: String, isError: Bool = false) {
        toastTask?.cancel()
        toastMessage = message
        toastIsError = isError
        toastTask = Task {
            try? await Task.sleep(for: .seconds(isError ? 4.0 : 2.5))
            guard !Task.isCancelled else { return }
            withAnimation { toastMessage = nil }
        }
    }
}
