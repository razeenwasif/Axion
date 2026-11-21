import AuthenticationServices
import AxionKit
import Foundation
import SwiftUI
import UIKit

@MainActor
@Observable
final class IOSVaultModel {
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

    private var toastTask: Task<Void, Never>?

    init() {
        pairing = AxionSharedStore.loadPairing()
        if pairing == nil {
            isLocked = false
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
        } catch {
            toast(error.localizedDescription, isError: true)
        }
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
