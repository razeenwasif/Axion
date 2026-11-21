import Foundation
#if canImport(WidgetKit)
import WidgetKit
#endif

/// Strictly non-sensitive metadata for pinned/recent items surfaced on Home/Lock Screen widgets.
/// Never carries passwords, keys, TOTP secrets, CVVs, or seed phrases.
public struct WidgetPinnedItem: Codable, Sendable, Identifiable, Hashable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let kind: ItemKind
    public let hasTotp: Bool

    public init(id: String, title: String, subtitle: String, kind: ItemKind, hasTotp: Bool) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.kind = kind
        self.hasTotp = hasTotp
    }
}

/// Zero-secret summary snapshot shared between the Axion app and its WidgetKit extensions.
public struct AxionWidgetSnapshot: Codable, Sendable {
    public let updatedMs: UInt64
    public let deviceName: String
    public let peerName: String?
    public let inSync: Bool
    public let protection: String
    public let totalItems: Int
    public let loginCount: Int
    public let sshKeyCount: Int
    public let cardCount: Int
    public let apiKeyCount: Int
    public let identityCount: Int
    public let cryptoCount: Int
    public let bankCount: Int
    public let noteCount: Int
    public let totpCount: Int
    public let autoFillCount: Int
    public let weakCount: Int
    public let reusedCount: Int
    public let healthScore: Int
    public let pinnedItems: [WidgetPinnedItem]

    public init(
        updatedMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000),
        deviceName: String,
        peerName: String? = nil,
        inSync: Bool = true,
        protection: String = "AXIONDB2",
        totalItems: Int,
        loginCount: Int,
        sshKeyCount: Int,
        cardCount: Int,
        apiKeyCount: Int,
        identityCount: Int = 0,
        cryptoCount: Int = 0,
        bankCount: Int = 0,
        noteCount: Int = 0,
        totpCount: Int = 0,
        autoFillCount: Int = 0,
        weakCount: Int = 0,
        reusedCount: Int = 0,
        healthScore: Int = 100,
        pinnedItems: [WidgetPinnedItem] = []
    ) {
        self.updatedMs = updatedMs
        self.deviceName = deviceName
        self.peerName = peerName
        self.inSync = inSync
        self.protection = protection
        self.totalItems = totalItems
        self.loginCount = loginCount
        self.sshKeyCount = sshKeyCount
        self.cardCount = cardCount
        self.apiKeyCount = apiKeyCount
        self.identityCount = identityCount
        self.cryptoCount = cryptoCount
        self.bankCount = bankCount
        self.noteCount = noteCount
        self.totpCount = totpCount
        self.autoFillCount = autoFillCount
        self.weakCount = weakCount
        self.reusedCount = reusedCount
        self.healthScore = healthScore
        self.pinnedItems = pinnedItems
    }

    public static let placeholder = AxionWidgetSnapshot(
        deviceName: "Tsukuyomi",
        peerName: "Mac mini",
        inSync: true,
        protection: "AXIONDB2",
        totalItems: 412,
        loginCount: 404,
        sshKeyCount: 3,
        cardCount: 2,
        apiKeyCount: 1,
        identityCount: 1,
        noteCount: 1,
        totpCount: 2,
        autoFillCount: 404,
        weakCount: 34,
        reusedCount: 211,
        healthScore: 84,
        pinnedItems: [
            WidgetPinnedItem(id: "sample-1", title: "GitHub", subtitle: "Login · 2FA", kind: .login, hasTotp: true),
            WidgetPinnedItem(id: "sample-2", title: "Primary SSH Key", subtitle: "id_ed25519", kind: .sshKey, hasTotp: false),
            WidgetPinnedItem(id: "sample-3", title: "NAB", subtitle: "Login", kind: .login, hasTotp: false),
        ]
    )
}

public enum AxionWidgetStore {
    #if os(macOS)
    public static let widgetGroupID = "C63K728GC6.group.dev.axion.shared"
    #else
    public static let widgetGroupID = "group.dev.axion.shared"
    #endif
    private static let filename = "widget-snapshot.json"

    public static func save(_ snapshot: AxionWidgetSnapshot) {
        guard let url = snapshotURL() else { return }
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            let data = try JSONEncoder().encode(snapshot)
            try data.write(to: url, options: .atomic)
            #if canImport(WidgetKit)
            WidgetCenter.shared.reloadAllTimelines()
            #endif
        } catch {
            // Non-fatal: widget will refresh on next app activation.
        }
    }

    public static func load() -> AxionWidgetSnapshot? {
        guard let url = snapshotURL(),
              let data = try? Data(contentsOf: url) else {
            return nil
        }
        return try? JSONDecoder().decode(AxionWidgetSnapshot.self, from: data)
    }

    private static func snapshotURL() -> URL? {
        if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: widgetGroupID) {
            return container.appendingPathComponent(filename)
        }
        #if os(macOS)
        let manual = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Group Containers", isDirectory: true)
            .appendingPathComponent(widgetGroupID, isDirectory: true)
            .appendingPathComponent(filename)
        return manual
        #else
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("Axion", isDirectory: true)
            .appendingPathComponent(filename)
        #endif
    }
}
