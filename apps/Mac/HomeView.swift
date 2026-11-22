import AxionKit
import SwiftUI

struct HomeView: View {
    @Environment(AppModel.self) private var model
    @State private var liveTotps: [String: TotpCode] = [:]

    private var totpItems: [ItemSummary] {
        Array(model.activeItems.filter(\.hasTotp).prefix(6))
    }

    private var quickAccessItems: [ItemSummary] {
        let favs = model.activeItems.filter { $0.pinned || $0.favorite }
        if !favs.isEmpty {
            return Array(favs.prefix(6))
        }
        return Array(
            model.activeItems
                .sorted { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) }
                .prefix(6)
        )
    }

    private var recentItems: [ItemSummary] {
        Array(
            model.activeItems
                .sorted { max($0.lastUsedMs, $0.updatedMs) > max($1.lastUsedMs, $1.updatedMs) }
                .prefix(5)
        )
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // ── Row 1: Hero Vault Posture + 2x2 Ecosystem Mesh ──
                HStack(alignment: .top, spacing: 14) {
                    heroPostureCard
                        .frame(maxWidth: .infinity)
                    ecosystemMeshGrid
                        .frame(width: 340)
                }

                // ── Row 2: Live 2FA Authenticator Strip (shown when 2FA items exist) ──
                if !totpItems.isEmpty {
                    liveTotpSection
                }

                // ── Row 3: Vault Categories 4x2 Bento Grid ──
                categoriesBentoSection

                // ── Row 4: Pinned / Quick Copy Grid ──
                if !quickAccessItems.isEmpty {
                    quickAccessSection
                }

                // ── Row 5: Recent Activity + Security Health & Audit Pulse ──
                HStack(alignment: .top, spacing: 14) {
                    recentActivityCard
                        .frame(maxWidth: .infinity)
                    healthAndAuditCard
                        .frame(width: 360)
                }
            }
            .padding(24)
        }
        .scrollIndicators(.never)
        .island()
        .task {
            await model.loadHomeData()
            await refreshHomeTotps()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                tickHomeTotps()
            }
        }
        .onChange(of: model.items.count) { _, _ in
            Task { await refreshHomeTotps() }
        }
    }

    // MARK: - Hero Posture Card

    private var heroPostureCard: some View {
        let total = model.activeItems.count
        let posture = model.securityPosture
        let status = model.status
        let score = Double(model.healthReport?.score ?? 100) / 100.0
        let ringProgress = total == 0 ? 0.0 : max(0.18, min(1.0, 0.85))

        return VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 16) {
                // Radial Vault Posture Ring
                ZStack {
                    Circle()
                        .stroke(Color.white.opacity(0.08), lineWidth: 5.5)
                    Circle()
                        .trim(from: 0, to: ringProgress)
                        .stroke(
                            AngularGradient(
                                colors: [A.accent, A.info, A.accent],
                                center: .center
                            ),
                            style: StrokeStyle(lineWidth: 5.5, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                    VStack(spacing: 0) {
                        Text("\(total)")
                            .font(A.mono(17, weight: .bold))
                            .foregroundStyle(A.text)
                        Text("ITEMS")
                            .font(.system(size: 8.5, weight: .semibold))
                            .tracking(0.6)
                            .foregroundStyle(A.faint)
                    }
                }
                .frame(width: 68, height: 68)

                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 8) {
                        Text("\(status?.deviceName ?? "Axion") Vault")
                            .font(.system(size: 19, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("AXIONDB2")
                            .font(A.mono(10, weight: .semibold))
                            .foregroundStyle(A.accent)
                            .padding(.horizontal, 8)
                            .frame(height: 20)
                            .background(A.accent.opacity(0.14), in: Capsule())
                        if status?.storageMode == "remote" {
                            Text("ZERO LOCAL")
                                .font(A.mono(10, weight: .semibold))
                                .foregroundStyle(A.info)
                                .padding(.horizontal, 8)
                                .frame(height: 20)
                                .background(A.info.opacity(0.14), in: Capsule())
                        }
                        if model.screenCaptureShield {
                            Label("Shield", systemImage: "eye.slash.fill")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(A.ok)
                                .padding(.horizontal, 8)
                                .frame(height: 20)
                                .background(A.ok.opacity(0.12), in: Capsule())
                        }
                    }

                    Text(postureSubtitle(status: status, posture: posture))
                        .font(.system(size: 12))
                        .foregroundStyle(A.muted)
                        .lineLimit(2)

                    if let rep = model.healthReport {
                        HStack(spacing: 8) {
                            Text("Health \(rep.score)/100")
                                .font(A.mono(11, weight: .semibold))
                                .foregroundStyle(score < 0.5 ? A.warn : A.ok)
                            Text("·")
                                .foregroundStyle(A.faint)
                            Text("\(rep.weakCount) weak · \(rep.reusedCount) reused")
                                .font(.system(size: 11.5))
                                .foregroundStyle(A.muted)
                        }
                    }
                }

                Spacer(minLength: 0)
            }

            // Quick Actions
            HStack(spacing: 8) {
                Button {
                    model.editorMode = .create(.login)
                } label: {
                    Label("New Login", systemImage: "plus")
                }
                .buttonStyle(PillButtonStyle(kind: .primary, height: 30))

                Button {
                    model.destination = .generator
                } label: {
                    Label("Generator", systemImage: "sparkles")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))

                Button {
                    model.paletteOpen = true
                } label: {
                    Label("Quick Jump ⌘K", systemImage: "magnifyingglass")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))

                Button {
                    model.destination = .syncAndFlux
                    Task { await model.loadSecurity() }
                } label: {
                    Label("Pair iPhone", systemImage: "qrcode")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))

                Button {
                    model.destination = .assistant
                    Task { await model.loadAi() }
                } label: {
                    Label("Axion AI · Gemma 4", systemImage: "cpu.fill")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))
            }
        }
        .padding(20)
        .background {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [Color(hex: 0x131A26), Color(hex: 0x0D121A)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .overlay(alignment: .topLeading) {
                    RadialGradient(
                        colors: [A.accent.opacity(0.16), .clear],
                        center: .topLeading,
                        startRadius: 4,
                        endRadius: 260
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                }
        }
        .overlay {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(A.accent.opacity(0.22), lineWidth: 1)
        }
    }

    private func postureSubtitle(status: VaultStatus?, posture: SecurityPosture?) -> String {
        var parts: [String] = []
        if status?.protection == "password" {
            parts.append("Argon2id Master Password")
        } else {
            parts.append("Keychain (\(status?.keySource ?? "keychain"))")
        }
        if posture?.memoryLocked == true { parts.append("RAM mlock") }
        if posture?.auditChainValid == true { parts.append("Audit chain verified") }
        return parts.joined(separator: " · ")
    }

    // MARK: - 2x2 Ecosystem Mesh

    private var ecosystemMeshGrid: some View {
        let sync = model.syncStatus
        let flux = model.fluxStatus
        let ssh = model.sshAgentInfo
        let isRemote = model.status?.storageMode == "remote"

        return LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
            meshTile(
                label: isRemote ? "Vault Server" : "Tailscale Peer",
                title: isRemote ? "Mac mini Server" : (sync?.peerName ?? "Standalone"),
                status: isRemote ? "Live RPC" : (sync?.peerOnline == true ? (sync?.inSync == true ? "In Sync" : "Online") : "Offline"),
                dotColor: isRemote ? A.ok : (sync?.peerOnline == true ? A.ok : A.warn),
                icon: isRemote ? "server.rack" : "arrow.triangle.2.circlepath"
            ) {
                if isRemote {
                    model.destination = .syncAndFlux
                } else {
                    Task { await model.triggerSync() }
                }
            }

            meshTile(
                label: "Flux Bridge",
                title: "\(flux?.axionLoginCount ?? model.count(for: .login)) Logins",
                status: flux?.fluxVaultPresent == true ? "Live IPC" : "Ready",
                dotColor: A.violet,
                icon: "bolt.shield.fill"
            ) {
                model.destination = .syncAndFlux
            }

            meshTile(
                label: "SSH Agent",
                title: "\(ssh?.keysLoaded ?? model.count(for: .sshKey)) Keys Live",
                status: ssh?.requireTouchId == true ? "Touch ID On" : "Agent Ready",
                dotColor: ssh?.listening == true ? A.accent : A.faint,
                icon: "terminal.fill"
            ) {
                let sock = ssh?.socketPath ?? "~/.axion/agent.sock"
                model.copySecret("export SSH_AUTH_SOCK=\"\(sock)\"", label: "SSH_AUTH_SOCK", sensitive: false)
            }

            meshTile(
                label: "iCloud Mirror",
                title: model.status?.icloudMirror == true ? "AXIONSY2" : "Disabled",
                status: model.status?.icloudMirror == true ? "Encrypted" : "Enable →",
                dotColor: model.status?.icloudMirror == true ? A.info : A.faint,
                icon: "icloud.fill"
            ) {
                model.destination = .syncAndFlux
            }
        }
    }

    private func meshTile(label: String, title: String, status: String, dotColor: Color, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text(label)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(A.muted)
                    Spacer()
                    Image(systemName: icon)
                        .font(.system(size: 11.5))
                        .foregroundStyle(dotColor)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(A.text)
                        .lineLimit(1)
                    HStack(spacing: 5) {
                        Dot(color: dotColor, glow: true, size: 5.5)
                        Text(status)
                            .font(A.mono(10.5, weight: .medium))
                            .foregroundStyle(dotColor)
                    }
                }
            }
            .padding(13)
            .frame(maxWidth: .infinity, alignment: .leading)
            .well(radius: 13)
        }
        .buttonStyle(.plain)
    }

    // MARK: - Live 2FA Strip

    private var liveTotpSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionLabel("Live 2FA Authenticator")
                Spacer()
                Text("Click any card to copy · clears automatically")
                    .font(.system(size: 11))
                    .foregroundStyle(A.faint)
            }
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    ForEach(totpItems) { item in
                        let totp = liveTotps[item.id]
                        Button {
                            if let code = totp?.code {
                                model.copySecret(code, label: "\(item.title) 2FA", sensitive: true, itemID: item.id)
                            }
                        } label: {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text(item.title)
                                        .font(.system(size: 12.5, weight: .semibold))
                                        .foregroundStyle(A.text)
                                        .lineLimit(1)
                                    Spacer()
                                    if let t = totp {
                                        let frac = Double(t.remaining) / Double(max(t.period, 1))
                                        ZStack {
                                            Circle().stroke(Color.white.opacity(0.08), lineWidth: 2.5)
                                            Circle()
                                                .trim(from: 0, to: frac)
                                                .stroke(t.remaining <= 5 ? A.danger : A.accent, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                                                .rotationEffect(.degrees(-90))
                                        }
                                        .frame(width: 18, height: 18)
                                    }
                                }
                                Text(totp.map { AFormat.formatTotp($0.code) } ?? "••• •••")
                                    .font(A.mono(19, weight: .bold))
                                    .foregroundStyle(totp?.remaining ?? 30 <= 5 ? A.danger : A.accent)
                                HStack {
                                    Text(item.subtitle)
                                        .font(.system(size: 11))
                                        .foregroundStyle(A.faint)
                                        .lineLimit(1)
                                    Spacer()
                                    if let t = totp {
                                        Text("\(t.remaining)s")
                                            .font(A.mono(10.5))
                                            .foregroundStyle(A.muted)
                                    }
                                }
                            }
                            .padding(13)
                            .frame(width: 196)
                            .well(radius: 13)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    // MARK: - 4x2 Vault Categories Bento Grid

    private var categoriesBentoSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionLabel("Vault Categories")
                Spacer()
                Button("Browse All \(model.activeItems.count) Items →") {
                    model.destination = .all
                }
                .buttonStyle(.plain)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(A.accent)
            }

            LazyVGrid(
                columns: [
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                ],
                spacing: 10
            ) {
                ForEach(ItemKind.allCases) { kind in
                    let count = model.count(for: kind)
                    let tint = A.tint(for: kind)
                    Button {
                        model.destination = .category(kind)
                    } label: {
                        HStack(spacing: 11) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(tint.opacity(0.16))
                                    .overlay {
                                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                                            .strokeBorder(tint.opacity(0.28), lineWidth: 1)
                                    }
                                Image(systemName: A.icon(for: kind))
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(tint)
                            }
                            .frame(width: 34, height: 34)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(A.label(for: kind))
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(A.text)
                                    .lineLimit(1)
                                Text("\(count) \(count == 1 ? "item" : "items")")
                                    .font(A.mono(11))
                                    .foregroundStyle(count > 0 ? A.muted : A.faint)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(12)
                        .well(radius: 12)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    // MARK: - Quick Access Cards

    private var quickAccessSection: some View {
        let hasPinned = model.activeItems.contains { $0.pinned || $0.favorite }
        return VStack(alignment: .leading, spacing: 10) {
            SectionLabel(hasPinned ? "Pinned & Favorites" : "Quick Access")
            LazyVGrid(
                columns: [
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                    GridItem(.flexible(), spacing: 10),
                ],
                spacing: 10
            ) {
                ForEach(quickAccessItems) { item in
                    HStack(spacing: 10) {
                        ItemBadgeIcon(kind: item.kind, title: item.title, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title.isEmpty ? "Untitled" : item.title)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(A.text)
                                .lineLimit(1)
                            Text(item.subtitle.isEmpty ? A.singularLabel(for: item.kind) : item.subtitle)
                                .font(.system(size: 11))
                                .foregroundStyle(A.muted)
                                .lineLimit(1)
                        }
                        Spacer(minLength: 4)
                        Button {
                            Task { await model.quickCopyPrimarySecret(for: item.id) }
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 11))
                                .foregroundStyle(A.accent)
                                .frame(width: 26, height: 26)
                                .background(A.accent.opacity(0.14), in: Circle())
                        }
                        .buttonStyle(.plain)
                        .help("Copy primary secret")
                    }
                    .padding(11)
                    .well(radius: 12)
                    .contentShape(Rectangle())
                    .onTapGesture {
                        Task { await model.jumpToItem(id: item.id) }
                    }
                }
            }
        }
    }

    // MARK: - Recent Activity & Audit Pulse

    private var recentActivityCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionLabel("Recently Modified & Used")
            VStack(spacing: 1) {
                ForEach(Array(recentItems.enumerated()), id: \.element.id) { idx, item in
                    if idx > 0 { Divider().overlay(A.hairline) }
                    HStack(spacing: 10) {
                        ItemBadgeIcon(kind: item.kind, title: item.title, size: 30)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(item.title)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(A.text)
                                .lineLimit(1)
                            Text("\(item.subtitle) · \(AFormat.ago(ms: max(item.lastUsedMs, item.updatedMs)))")
                                .font(.system(size: 11))
                                .foregroundStyle(A.muted)
                                .lineLimit(1)
                        }
                        Spacer()
                        Button("Copy") {
                            Task { await model.quickCopyPrimarySecret(for: item.id) }
                        }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                        Button("Open") {
                            Task { await model.jumpToItem(id: item.id) }
                        }
                        .buttonStyle(PillButtonStyle(kind: .quiet, height: 24))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                }
            }
            .well(radius: 13)
        }
    }

    private var healthAndAuditCard: some View {
        let rep = model.healthReport
        let audit = model.auditReport
        return VStack(alignment: .leading, spacing: 10) {
            SectionLabel("Health & Tamper-Evident Audit")
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Password Health")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(A.muted)
                        if let rep {
                            Text("\(rep.weakCount) Weak · \(rep.reusedCount) Reused")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(rep.weakCount > 0 || rep.reusedCount > 0 ? A.warn : A.ok)
                        } else {
                            Text("Analyzing…")
                                .font(.system(size: 13))
                                .foregroundStyle(A.faint)
                        }
                    }
                    Spacer()
                    Button("Review →") {
                        model.destination = .health
                        Task { await model.loadHealth() }
                    }
                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 26))
                }

                Divider().overlay(A.hairline)

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Recent Audit Chain")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(A.muted)
                        Spacer()
                        let valid = audit?.chainValid ?? true
                        HStack(spacing: 4) {
                            Dot(color: valid ? A.ok : A.danger, glow: true, size: 5)
                            Text(valid ? "HMAC Verified" : "Mismatch")
                                .font(A.mono(10, weight: .semibold))
                                .foregroundStyle(valid ? A.ok : A.danger)
                        }
                    }

                    ForEach((audit?.entries ?? []).prefix(4)) { entry in
                        HStack(spacing: 8) {
                            Text(entry.event)
                                .font(A.mono(10.5, weight: .semibold))
                                .foregroundStyle(entry.event.contains("fail") || entry.event.contains("denied") ? A.danger : A.accent)
                                .frame(width: 115, alignment: .leading)
                                .lineLimit(1)
                            Text(entry.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(A.muted)
                                .lineLimit(1)
                            Spacer()
                            Text(AFormat.ago(ms: entry.timestampMs))
                                .font(.system(size: 10))
                                .foregroundStyle(A.faint)
                        }
                    }
                }
            }
            .padding(14)
            .well(radius: 13)
        }
    }

    // MARK: - Live TOTP Helpers

    private func refreshHomeTotps() async {
        for item in totpItems {
            if let code = try? await model.client.getTotp(id: item.id) {
                liveTotps[item.id] = code
            }
        }
    }

    private func tickHomeTotps() {
        var expired: [String] = []
        for (id, cur) in liveTotps {
            if cur.remaining > 1 {
                liveTotps[id] = TotpCode(code: cur.code, period: cur.period, remaining: cur.remaining - 1)
            } else {
                expired.append(id)
            }
        }
        if !expired.isEmpty {
            Task {
                for id in expired {
                    if let fresh = try? await model.client.getTotp(id: id) {
                        liveTotps[id] = fresh
                    }
                }
            }
        }
    }
}
