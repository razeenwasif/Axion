import AxionKit
import SwiftUI
import WidgetKit

// MARK: - Timeline Provider

struct AxionEntry: TimelineEntry {
    let date: Date
    let snapshot: AxionWidgetSnapshot
    let isPlaceholder: Bool
}

struct AxionTimelineProvider: TimelineProvider {
    func placeholder(in context: Context) -> AxionEntry {
        AxionEntry(date: Date(), snapshot: .placeholder, isPlaceholder: true)
    }

    func getSnapshot(in context: Context, completion: @escaping (AxionEntry) -> Void) {
        let snap = AxionWidgetStore.load() ?? .placeholder
        completion(AxionEntry(date: Date(), snapshot: snap, isPlaceholder: context.isPreview))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<AxionEntry>) -> Void) {
        let snap = AxionWidgetStore.load() ?? .placeholder
        let now = Date()
        let entry = AxionEntry(date: now, snapshot: snap, isPlaceholder: false)
        let next = Calendar.current.date(byAdding: .minute, value: 30, to: now) ?? now.addingTimeInterval(1800)
        completion(Timeline(entries: [entry], policy: .after(next)))
    }
}

// MARK: - Widget Definition & Bundle

@main
struct AxionWidgetBundle: WidgetBundle {
    var body: some Widget {
        AxionVaultWidget()
    }
}

struct AxionVaultWidget: Widget {
    let kind: String = "dev.axion.widget.vault"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: AxionTimelineProvider()) { entry in
            AxionWidgetEntryView(entry: entry)
        }
        .configurationDisplayName("Axion Vault")
        .description("Obsidian vault posture, sync status, category counts, and instant deep-links — zero secrets exposed.")
        .supportedFamilies(supportedFamilies)
        .contentMarginsDisabled()
    }

    private var supportedFamilies: [WidgetFamily] {
        #if os(iOS)
        [.systemSmall, .systemMedium, .systemLarge, .accessoryCircular, .accessoryRectangular]
        #else
        [.systemSmall, .systemMedium, .systemLarge]
        #endif
    }
}

// MARK: - Root Entry View

struct AxionWidgetEntryView: View {
    @Environment(\.widgetFamily) private var family
    let entry: AxionEntry

    var body: some View {
        Group {
            switch family {
            case .systemSmall:
                SmallVaultWidget(snap: entry.snapshot)
            case .systemMedium:
                MediumVaultWidget(snap: entry.snapshot)
            case .systemLarge:
                LargeVaultWidget(snap: entry.snapshot)
            #if os(iOS)
            case .accessoryCircular:
                LockCircularWidget(snap: entry.snapshot)
            case .accessoryRectangular:
                LockRectangularWidget(snap: entry.snapshot)
            #endif
            default:
                SmallVaultWidget(snap: entry.snapshot)
            }
        }
        .containerBackground(for: .widget) {
            #if os(iOS)
            if family == .accessoryCircular || family == .accessoryRectangular {
                Color.clear
            } else {
                obsidianBackground
            }
            #else
            obsidianBackground
            #endif
        }
    }

    private var obsidianBackground: some View {
        ZStack {
            LinearGradient(
                colors: [Color(hex: 0x0B0F17), Color(hex: 0x07090D)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            RadialGradient(
                colors: [A.accent.opacity(0.16), .clear],
                center: .topLeading,
                startRadius: 2,
                endRadius: 170
            )
        }
    }
}

// MARK: - Small Widget (Obsidian Posture Ring)

private struct SmallVaultWidget: View {
    let snap: AxionWidgetSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                WidgetHexEmblem(size: 24)
                Spacer()
                HStack(spacing: 4) {
                    Circle()
                        .fill(snap.inSync ? A.ok : A.warn)
                        .frame(width: 6, height: 6)
                    Text(snap.inSync ? "SYNC" : "LOCAL")
                        .font(A.mono(9.5, weight: .bold))
                        .foregroundStyle(snap.inSync ? A.ok : A.warn)
                }
                .padding(.horizontal, 7)
                .frame(height: 19)
                .background(Color.white.opacity(0.06), in: Capsule())
            }

            Spacer(minLength: 6)

            HStack(alignment: .center, spacing: 10) {
                VaultPostureRing(total: snap.totalItems, size: 52, lineWidth: 4.5)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Axion")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(A.text)
                    Text("\(snap.loginCount) Logins")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(A.muted)
                    Text("\(snap.sshKeyCount) SSH Keys")
                        .font(.system(size: 11))
                        .foregroundStyle(A.faint)
                }
            }

            Spacer(minLength: 6)

            HStack {
                Text("AXIONDB2")
                    .font(A.mono(9.5, weight: .semibold))
                    .foregroundStyle(A.accent)
                Spacer()
                Text(snap.peerName ?? snap.deviceName)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(A.faint)
                    .lineLimit(1)
            }
        }
        .padding(14)
        .widgetURL(URL(string: "axion://home"))
    }
}

// MARK: - Medium Widget (Posture Ring + 2x2 Quick-Jump Controls)

private struct MediumVaultWidget: View {
    let snap: AxionWidgetSnapshot

    var body: some View {
        HStack(spacing: 12) {
            // Left: Vault Posture Column
            Link(destination: URL(string: "axion://home")!) {
                VStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: 7) {
                        WidgetHexEmblem(size: 22)
                        Text("Axion")
                            .font(.system(size: 15, weight: .bold))
                            .foregroundStyle(A.text)
                    }

                    Spacer(minLength: 6)

                    HStack(spacing: 10) {
                        VaultPostureRing(total: snap.totalItems, size: 50, lineWidth: 4.5)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Protected")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(A.text)
                            Text("AES-256")
                                .font(A.mono(10, weight: .semibold))
                                .foregroundStyle(A.accent)
                            HStack(spacing: 4) {
                                Circle()
                                    .fill(snap.inSync ? A.ok : A.warn)
                                    .frame(width: 5.5, height: 5.5)
                                Text(snap.peerName ?? snap.deviceName)
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(A.muted)
                                    .lineLimit(1)
                            }
                        }
                    }

                    Spacer(minLength: 6)

                    HStack(spacing: 6) {
                        Text(snap.weakCount > 0 ? "\(snap.weakCount) weak" : "Healthy")
                            .font(A.mono(10, weight: .semibold))
                            .foregroundStyle(snap.weakCount > 0 ? A.warn : A.ok)
                            .padding(.horizontal, 7)
                            .frame(height: 18)
                            .background((snap.weakCount > 0 ? A.warn : A.ok).opacity(0.14), in: Capsule())
                        Text("AutoFill")
                            .font(A.mono(9.5, weight: .medium))
                            .foregroundStyle(A.muted)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            }

            // Right: 2x2 Quick-Jump Bento Actions
            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    quickTile(icon: "magnifyingglass", title: "Search", sub: "\(snap.totalItems) items", tint: A.accent, url: "axion://search")
                    quickTile(icon: "wand.and.stars", title: "Generate", sub: "CSPRNG", tint: A.violet, url: "axion://generator")
                }
                HStack(spacing: 8) {
                    quickTile(icon: "key.fill", title: "Logins", sub: "\(snap.loginCount)", tint: A.info, url: "axion://category/login")
                    quickTile(icon: "lock.laptopcomputer", title: "SSH Keys", sub: "\(snap.sshKeyCount)", tint: A.ok, url: "axion://category/ssh_key")
                }
            }
            .frame(width: 174)
        }
        .padding(14)
    }

    private func quickTile(icon: String, title: String, sub: String, tint: Color, url: String) -> some View {
        Link(destination: URL(string: url)!) {
            VStack(alignment: .leading, spacing: 4) {
                Image(systemName: icon)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(tint)
                Spacer(minLength: 0)
                Text(title)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(A.text)
                    .lineLimit(1)
                Text(sub)
                    .font(A.mono(9.5))
                    .foregroundStyle(A.muted)
                    .lineLimit(1)
            }
            .padding(9)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            .background(A.island, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.065), lineWidth: 1)
            )
        }
    }
}

// MARK: - Large Widget (Command Center + Categories + Pinned Quick-Jump)

private struct LargeVaultWidget: View {
    let snap: AxionWidgetSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Top Hero Strip
            HStack(spacing: 12) {
                VaultPostureRing(total: snap.totalItems, size: 50, lineWidth: 4.5)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text("Axion Vault")
                            .font(.system(size: 16, weight: .bold))
                            .foregroundStyle(A.text)
                        Text("AXIONDB2")
                            .font(A.mono(9.5, weight: .semibold))
                            .foregroundStyle(A.accent)
                            .padding(.horizontal, 7)
                            .frame(height: 18)
                            .background(A.accent.opacity(0.14), in: Capsule())
                    }
                    HStack(spacing: 5) {
                        Circle()
                            .fill(snap.inSync ? A.ok : A.warn)
                            .frame(width: 6, height: 6)
                        Text(snap.inSync ? "In Sync · \(snap.peerName ?? snap.deviceName)" : snap.deviceName)
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.muted)
                    }
                }
                Spacer()
                Link(destination: URL(string: "axion://search")!) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(A.onAccent)
                        .frame(width: 32, height: 32)
                        .background(A.accent, in: Circle())
                }
            }
            .padding(12)
            .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(A.accent.opacity(0.2), lineWidth: 1)
            )

            // 4 Category Quick-Jump Pills
            HStack(spacing: 8) {
                catChip(kind: .login, count: snap.loginCount)
                catChip(kind: .sshKey, count: snap.sshKeyCount)
                catChip(kind: .card, count: snap.cardCount)
                catChip(kind: .apiKey, count: snap.apiKeyCount)
            }

            // Pinned / Recent Quick-Jump List (metadata only, zero secrets)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("QUICK ACCESS")
                        .font(.system(size: 10, weight: .semibold))
                        .tracking(0.8)
                        .foregroundStyle(A.faint)
                    Spacer()
                    Link(destination: URL(string: "axion://generator")!) {
                        Label("Generator", systemImage: "wand.and.stars")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(A.accent)
                    }
                }

                VStack(spacing: 1) {
                    ForEach(Array(snap.pinnedItems.prefix(3).enumerated()), id: \.element.id) { idx, item in
                        if idx > 0 {
                            Divider().overlay(A.hairline)
                        }
                        Link(destination: URL(string: "axion://item/\(item.id)")!) {
                            HStack(spacing: 10) {
                                let tint = A.tint(for: item.kind)
                                ZStack {
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill(tint.opacity(0.16))
                                    Image(systemName: A.icon(for: item.kind))
                                        .font(.system(size: 12, weight: .semibold))
                                        .foregroundStyle(tint)
                                }
                                .frame(width: 28, height: 28)

                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.title)
                                        .font(.system(size: 12.5, weight: .semibold))
                                        .foregroundStyle(A.text)
                                        .lineLimit(1)
                                    Text(item.subtitle.isEmpty ? A.singularLabel(for: item.kind) : item.subtitle)
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(A.muted)
                                        .lineLimit(1)
                                }
                                Spacer()
                                if item.hasTotp {
                                    Text("2FA")
                                        .font(A.mono(9, weight: .semibold))
                                        .foregroundStyle(A.accent)
                                        .padding(.horizontal, 6)
                                        .frame(height: 16)
                                        .background(A.accent.opacity(0.14), in: Capsule())
                                }
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(A.faint)
                            }
                            .padding(.horizontal, 11)
                            .padding(.vertical, 8)
                        }
                    }
                }
                .background(A.island, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.06), lineWidth: 1)
                )
            }

            Spacer(minLength: 0)
        }
        .padding(14)
    }

    private func catChip(kind: ItemKind, count: Int) -> some View {
        let tint = A.tint(for: kind)
        return Link(destination: URL(string: "axion://category/\(kind.rawValue)")!) {
            VStack(spacing: 4) {
                Image(systemName: A.icon(for: kind))
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(tint)
                Text("\(count)")
                    .font(A.mono(12, weight: .bold))
                    .foregroundStyle(A.text)
                Text(shortLabel(kind))
                    .font(.system(size: 9.5, weight: .medium))
                    .foregroundStyle(A.muted)
                    .lineLimit(1)
            }
            .padding(.vertical, 9)
            .frame(maxWidth: .infinity)
            .background(A.island, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(tint.opacity(0.22), lineWidth: 1)
            )
        }
    }

    private func shortLabel(_ kind: ItemKind) -> String {
        switch kind {
        case .login: "Logins"
        case .sshKey: "SSH"
        case .card: "Cards"
        case .apiKey: "API"
        case .identity: "IDs"
        case .cryptoRecovery: "Crypto"
        case .bankAccount: "Bank"
        case .secureNote: "Notes"
        }
    }
}

// MARK: - iOS Lock Screen Accessories

#if os(iOS)
private struct LockCircularWidget: View {
    let snap: AxionWidgetSnapshot

    var body: some View {
        ZStack {
            AccessoryWidgetBackground()
            VStack(spacing: 1) {
                Image(systemName: "hexagon.fill")
                    .font(.system(size: 14, weight: .semibold))
                Text("\(snap.totalItems)")
                    .font(.system(size: 13, weight: .bold, design: .monospaced))
            }
        }
        .widgetURL(URL(string: "axion://home"))
    }
}

private struct LockRectangularWidget: View {
    let snap: AxionWidgetSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Image(systemName: "hexagon.fill")
                    .font(.system(size: 11))
                Text("Axion · \(snap.totalItems) Secured")
                    .font(.system(size: 12.5, weight: .bold))
                    .lineLimit(1)
            }
            Text("\(snap.loginCount) Logins · \(snap.sshKeyCount) SSH Keys")
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Text(snap.inSync ? "In Sync · \(snap.peerName ?? snap.deviceName)" : "Face ID Protected")
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .widgetURL(URL(string: "axion://home"))
    }
}
#endif

// MARK: - Shared Widget Atoms

private struct WidgetHexEmblem: View {
    let size: CGFloat

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.3, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [A.accent.opacity(0.24), A.accent.opacity(0.06)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .overlay(
                    RoundedRectangle(cornerRadius: size * 0.3, style: .continuous)
                        .strokeBorder(A.accent.opacity(0.35), lineWidth: 1)
                )
            Image(systemName: "hexagon.fill")
                .font(.system(size: size * 0.48, weight: .semibold))
                .foregroundStyle(A.accent)
        }
        .frame(width: size, height: size)
    }
}

private struct VaultPostureRing: View {
    let total: Int
    let size: CGFloat
    let lineWidth: CGFloat

    var body: some View {
        ZStack {
            Circle()
                .stroke(Color.white.opacity(0.09), lineWidth: lineWidth)
            Circle()
                .trim(from: 0, to: total == 0 ? 0.15 : 0.85)
                .stroke(
                    AngularGradient(colors: [A.accent, A.info, A.accent], center: .center),
                    style: StrokeStyle(lineWidth: lineWidth, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
            Text("\(total)")
                .font(A.mono(size * 0.27, weight: .bold))
                .foregroundStyle(A.text)
                .minimumScaleFactor(0.7)
        }
        .frame(width: size, height: size)
    }
}
