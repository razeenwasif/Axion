import AxionKit
import SwiftUI

/// Obsidian Bento Home Command Center for Axion on iPhone / iPad.
struct IOSHomeView: View {
    @Environment(IOSVaultModel.self) private var model
    @State private var now = Date()
    @State private var showScanner = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    topHeader

                    if model.pairing == nil {
                        onboardingHeroCard
                    } else {
                        searchPill
                        heroPostureIsland

                        if !model.totpItems.isEmpty {
                            liveTotpCarousel
                        }

                        if !model.quickAccessItems.isEmpty {
                            quickAccessGrid
                        }

                        categoryBentoGrid

                        if !model.recentItems.isEmpty {
                            recentActivityCard
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 32)
            }
            .scrollIndicators(.never)
            .background(A.ground.ignoresSafeArea())
            .refreshable {
                await model.syncNow(silent: false)
            }
            .navigationBarHidden(true)
            .navigationDestination(for: VaultItem.self) { item in
                IOSDetailView(item: item)
            }
            .sheet(isPresented: $showScanner) {
                QRScannerView { code in
                    Task { await model.pair(uri: code) }
                }
            }
            .task {
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(1))
                    now = Date()
                }
            }
        }
    }

    // MARK: - Top Header

    private var topHeader: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [A.accent.opacity(0.24), A.accent.opacity(0.06)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .overlay {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(A.accent.opacity(0.32), lineWidth: 1)
                    }
                Image(systemName: "hexagon.fill")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(A.accent)
            }
            .frame(width: 38, height: 38)

            VStack(alignment: .leading, spacing: 2) {
                Text("Axion")
                    .font(.system(size: 20, weight: .bold))
                    .foregroundStyle(A.text)
                Button {
                    if model.pairing != nil {
                        Task { await model.syncNow(silent: false) }
                    } else {
                        model.selectedTab = .sync
                    }
                } label: {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(model.pairing != nil ? (model.isSyncing ? A.info : A.ok) : A.warn)
                            .frame(width: 7, height: 7)
                            .shadow(color: (model.pairing != nil ? A.ok : A.warn).opacity(0.8), radius: 4)
                        Text(syncSubtitle)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(A.muted)
                            .lineLimit(1)
                    }
                }
                .buttonStyle(.plain)
            }

            Spacer()

            if model.pairing != nil {
                Button {
                    Task { await model.syncNow(silent: false) }
                } label: {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(A.accent)
                        .rotationEffect(.degrees(model.isSyncing ? 360 : 0))
                        .animation(model.isSyncing ? .linear(duration: 0.9).repeatForever(autoreverses: false) : .default, value: model.isSyncing)
                        .frame(width: 36, height: 36)
                        .background(A.raised, in: Circle())
                        .overlay(Circle().strokeBorder(A.sheen, lineWidth: 1))
                }

                Button {
                    model.lockNow()
                } label: {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(A.muted)
                        .frame(width: 36, height: 36)
                        .background(A.raised, in: Circle())
                        .overlay(Circle().strokeBorder(A.sheen, lineWidth: 1))
                }
            }
        }
    }

    private var syncSubtitle: String {
        if model.isSyncing { return "Syncing via Tailscale…" }
        if let p = model.pairing { return "In Sync · \(p.deviceName)" }
        return "Not paired yet"
    }

    // MARK: - Unpaired Onboarding Card

    private var onboardingHeroCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "qrcode.viewfinder")
                    .font(.system(size: 32))
                    .foregroundStyle(A.accent)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Pair with Your Mac")
                        .font(.system(size: 18, weight: .bold))
                        .foregroundStyle(A.text)
                    Text("Sync your 256-bit encrypted Axion vault over Tailscale & iCloud Drive.")
                        .font(.system(size: 13))
                        .foregroundStyle(A.muted)
                }
            }

            Text("On your MacBook, open Axion → Sync & Flux → Show Pairing QR, then scan it below to unlock Face ID AutoFill across Safari and all apps.")
                .font(.system(size: 13))
                .foregroundStyle(A.body)

            HStack(spacing: 10) {
                Button {
                    showScanner = true
                } label: {
                    Label("Scan Pairing QR", systemImage: "camera.viewfinder")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(A.onAccent)
                        .frame(maxWidth: .infinity)
                        .frame(height: 44)
                        .background(A.accent, in: Capsule())
                }

                Button {
                    model.selectedTab = .sync
                } label: {
                    Text("Manual Setup")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(A.text)
                        .padding(.horizontal, 18)
                        .frame(height: 44)
                        .background(A.raised, in: Capsule())
                }
            }
        }
        .padding(20)
        .background(heroBackground)
        .overlay(
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .strokeBorder(A.accent.opacity(0.24), lineWidth: 1)
        )
    }

    // MARK: - Search Pill

    private var searchPill: some View {
        Button {
            model.openCategory(nil)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(A.faint)
                Text("Search \(model.activeItems.count) items, domains, SSH keys…")
                    .font(.system(size: 13.5))
                    .foregroundStyle(A.faint)
                    .lineLimit(1)
                Spacer()
                Text("\(model.activeItems.count)")
                    .font(A.mono(11.5, weight: .semibold))
                    .foregroundStyle(A.muted)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(A.raised, in: Capsule())
            }
            .padding(.horizontal, 14)
            .frame(height: 44)
            .background(A.well, in: RoundedRectangle(cornerRadius: 15, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 15, style: .continuous)
                    .strokeBorder(A.hairline, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Hero Vault Posture Island

    private var heroPostureIsland: some View {
        let total = model.activeItems.count
        let health = model.healthSummary

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 14) {
                ZStack {
                    Circle()
                        .stroke(Color.white.opacity(0.08), lineWidth: 4.5)
                    Circle()
                        .trim(from: 0, to: total == 0 ? 0.15 : 0.85)
                        .stroke(
                            AngularGradient(colors: [A.accent, A.info, A.accent], center: .center),
                            style: StrokeStyle(lineWidth: 4.5, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                    Text("\(total)")
                        .font(A.mono(15, weight: .bold))
                        .foregroundStyle(A.text)
                }
                .frame(width: 56, height: 56)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 7) {
                        Text("Vault Protected")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("AES-256")
                            .font(A.mono(10.5, weight: .semibold))
                            .foregroundStyle(A.accent)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(A.accent.opacity(0.14), in: Capsule())
                    }
                    Text("AXIONDB2 · Face ID & Keychain")
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.muted)
                }
                Spacer(minLength: 0)
            }

            HStack(spacing: 8) {
                microStat(
                    title: "AutoFill",
                    value: model.autoFillIndexedCount > 0 ? "\(model.autoFillIndexedCount) Ready" : "\(model.count(for: .login)) Logins",
                    color: A.ok
                ) {
                    model.selectedTab = .sync
                }
                microStat(
                    title: "Health",
                    value: health.weak > 0 ? "\(health.weak) Weak" : "Strong",
                    color: health.weak > 0 ? A.warn : A.ok
                ) {
                    model.openCategory(.login)
                }
                microStat(
                    title: "Mesh Sync",
                    value: model.pairing?.icloudMirror == true ? "TS + iCloud" : "Tailscale",
                    color: A.info
                ) {
                    Task { await model.syncNow(silent: false) }
                }
            }
        }
        .padding(16)
        .background(heroBackground)
        .overlay(
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .strokeBorder(A.accent.opacity(0.22), lineWidth: 1)
        )
    }

    private var heroBackground: some View {
        RoundedRectangle(cornerRadius: 22, style: .continuous)
            .fill(
                LinearGradient(
                    colors: [Color(hex: 0x131A26), Color(hex: 0x0E131B)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .overlay(alignment: .topLeading) {
                RadialGradient(
                    colors: [A.accent.opacity(0.16), .clear],
                    center: .topLeading,
                    startRadius: 4,
                    endRadius: 200
                )
                .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
            }
    }

    private func microStat(title: String, value: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(A.faint)
                Text(value)
                    .font(A.mono(12, weight: .semibold))
                    .foregroundStyle(color)
                    .lineLimit(1)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 9)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(A.well, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.05), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Live 2FA Carousel

    private var liveTotpCarousel: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text("LIVE 2FA CODES")
                    .font(.system(size: 11.5, weight: .semibold))
                    .tracking(0.8)
                    .foregroundStyle(A.faint)
                Spacer()
                Text("Tap to copy · 30s")
                    .font(.system(size: 11.5))
                    .foregroundStyle(A.muted)
            }
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    ForEach(model.totpItems.prefix(8)) { item in
                        if let uri = item.primaryTotpUri, let totp = AxionTotp.compute(uri: uri, now: now) {
                            let frac = Double(totp.remaining) / Double(max(totp.period, 1))
                            Button {
                                model.copySecret(totp.code, label: "\(item.title) 2FA", sensitive: true)
                            } label: {
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack {
                                        Text(item.title)
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundStyle(A.text)
                                            .lineLimit(1)
                                        Spacer()
                                        ZStack {
                                            Circle().stroke(Color.white.opacity(0.1), lineWidth: 2.5)
                                            Circle()
                                                .trim(from: 0, to: frac)
                                                .stroke(totp.remaining <= 5 ? A.danger : A.accent, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                                                .rotationEffect(.degrees(-90))
                                        }
                                        .frame(width: 20, height: 20)
                                    }
                                    Text(AFormat.formatTotp(totp.code))
                                        .font(A.mono(20, weight: .bold))
                                        .foregroundStyle(totp.remaining <= 5 ? A.danger : A.accent)
                                    HStack {
                                        Text(item.computedSubtitle)
                                            .font(.system(size: 11.5))
                                            .foregroundStyle(A.faint)
                                            .lineLimit(1)
                                        Spacer()
                                        Text("\(totp.remaining)s")
                                            .font(A.mono(11))
                                            .foregroundStyle(A.muted)
                                    }
                                }
                                .padding(13)
                                .frame(width: 176)
                                .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                                        .strokeBorder(A.sheen, lineWidth: 1)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Pinned & Quick Copy

    private var quickAccessGrid: some View {
        let hasFav = model.activeItems.contains { $0.pinned || $0.favorite }
        return VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text(hasFav ? "PINNED & QUICK COPY" : "QUICK ACCESS")
                    .font(.system(size: 11.5, weight: .semibold))
                    .tracking(0.8)
                    .foregroundStyle(A.faint)
                Spacer()
                Button("See All") {
                    if hasFav { model.openFavorites() } else { model.openCategory(nil) }
                }
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(A.accent)
            }

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                ForEach(model.quickAccessItems) { item in
                    let tint = A.tint(for: item.payload.kind)
                    NavigationLink(value: item) {
                        HStack(spacing: 10) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(tint.opacity(0.16))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .strokeBorder(tint.opacity(0.28), lineWidth: 1)
                                    )
                                Image(systemName: A.icon(for: item.payload.kind))
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(tint)
                            }
                            .frame(width: 36, height: 36)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.title.isEmpty ? "Untitled" : item.title)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(A.text)
                                    .lineLimit(1)
                                Text(item.computedSubtitle.isEmpty ? A.singularLabel(for: item.payload.kind) : item.computedSubtitle)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(A.muted)
                                    .lineLimit(1)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(12)
                        .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .strokeBorder(A.sheen, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .contextMenu {
                        Button("Copy Primary Secret", systemImage: "doc.on.doc") {
                            model.quickCopyPrimarySecret(for: item)
                        }
                    }
                }
            }
        }
    }

    // MARK: - 2x4 Category Bento Grid

    private var categoryBentoGrid: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text("VAULT CATEGORIES")
                    .font(.system(size: 11.5, weight: .semibold))
                    .tracking(0.8)
                    .foregroundStyle(A.faint)
                Spacer()
                Text("8 types")
                    .font(.system(size: 11.5))
                    .foregroundStyle(A.faint)
            }

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                ForEach(ItemKind.allCases) { kind in
                    let tint = A.tint(for: kind)
                    let count = model.count(for: kind)
                    Button {
                        model.openCategory(kind)
                    } label: {
                        HStack(spacing: 10) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(tint.opacity(0.16))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                                            .strokeBorder(tint.opacity(0.28), lineWidth: 1)
                                    )
                                Image(systemName: A.icon(for: kind))
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(tint)
                            }
                            .frame(width: 34, height: 34)

                            VStack(alignment: .leading, spacing: 1) {
                                Text(A.label(for: kind))
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(A.text)
                                    .lineLimit(1)
                                Text("\(count)")
                                    .font(A.mono(11.5))
                                    .foregroundStyle(count > 0 ? A.muted : A.faint)
                            }
                            Spacer(minLength: 0)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(A.faint)
                        }
                        .padding(12)
                        .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .strokeBorder(A.sheen, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    // MARK: - Recently Accessed Feed

    private var recentActivityCard: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text("RECENTLY ACCESSED")
                    .font(.system(size: 11.5, weight: .semibold))
                    .tracking(0.8)
                    .foregroundStyle(A.faint)
                Spacer()
                Text("Auto-synced")
                    .font(.system(size: 11.5))
                    .foregroundStyle(A.faint)
            }

            VStack(spacing: 0) {
                ForEach(Array(model.recentItems.enumerated()), id: \.element.id) { idx, item in
                    if idx > 0 {
                        Divider().overlay(A.hairline)
                    }
                    HStack(spacing: 11) {
                        NavigationLink(value: item) {
                            HStack(spacing: 11) {
                                let tint = A.tint(for: item.payload.kind)
                                ZStack {
                                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                                        .fill(tint.opacity(0.15))
                                    Image(systemName: A.icon(for: item.payload.kind))
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(tint)
                                }
                                .frame(width: 32, height: 32)

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.title)
                                        .font(.system(size: 13.5, weight: .semibold))
                                        .foregroundStyle(A.text)
                                        .lineLimit(1)
                                    Text("\(item.computedSubtitle) · \(AFormat.ago(ms: max(item.lastUsedMs, item.updatedMs)))")
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(A.muted)
                                        .lineLimit(1)
                                }
                                Spacer(minLength: 4)
                            }
                        }
                        .buttonStyle(.plain)

                        Button("Copy") {
                            model.quickCopyPrimarySecret(for: item)
                        }
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(A.accent)
                        .padding(.horizontal, 10)
                        .frame(height: 28)
                        .background(A.accent.opacity(0.14), in: Capsule())
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 11)
                }
            }
            .background(A.island, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(A.sheen, lineWidth: 1)
            )
        }
    }
}
