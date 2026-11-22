import AxionKit
import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model

        ZStack {
            VStack(spacing: 10) {
                HeaderBar()
                HStack(alignment: .top, spacing: 10) {
                    Sidebar()
                        .frame(width: 222)

                    if case .offline(let reason) = model.connection {
                        EmptyStateView(
                            icon: "bolt.slash",
                            title: "axiond isn't running",
                            message: "\(reason)\nStart the local vault daemon or click Retry.",
                            actionLabel: "Reconnect"
                        ) {
                            Task { await model.connectAndLoad() }
                        }
                        .island()
                    } else {
                        switch model.destination {
                        case .home:
                            HomeView()
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        case .health:
                            HealthView()
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        case .generator:
                            GeneratorView()
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        case .assistant:
                            AssistantView()
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        case .syncAndFlux:
                            SyncFluxView()
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        default:
                            ItemListPane()
                                .frame(width: 302)
                            DetailPane()
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        }
                    }
                }
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 10)
            .padding(.top, 8)
            .ignoresSafeArea(.container, edges: .top)
            .background(A.ground.ignoresSafeArea())
            .foregroundStyle(A.body)
            .blur(radius: model.isLocked ? 14 : 0)
            .allowsHitTesting(!model.isLocked)

            if model.isLocked && model.connection == .connected {
                LockScreenView()
                    .transition(.opacity)
            }

            if model.paletteOpen && !model.isLocked {
                ZStack(alignment: .top) {
                    Color.black.opacity(0.42)
                        .ignoresSafeArea()
                        .onTapGesture { model.paletteOpen = false }
                    CommandPaletteView()
                        .padding(.top, 88)
                }
                .transition(.opacity)
            }

            if let toast = model.toastMessage {
                VStack {
                    Spacer()
                    HStack(spacing: 8) {
                        Dot(color: model.toastIsError ? A.danger : A.accent, glow: true, size: 7)
                        Text(toast)
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(A.text)
                    }
                    .padding(.horizontal, 16)
                    .frame(height: 36)
                    .background(A.raised, in: Capsule())
                    .overlay {
                        Capsule().strokeBorder(
                            (model.toastIsError ? A.danger : A.accent).opacity(0.32),
                            lineWidth: 1
                        )
                    }
                    .shadow(color: .black.opacity(0.5), radius: 16, y: 8)
                    .padding(.bottom, 18)
                }
                .transition(.move(edge: .bottom).combined(with: .opacity))
                .allowsHitTesting(false)
            }
        }
        .animation(.easeOut(duration: 0.16), value: model.paletteOpen)
        .animation(.easeOut(duration: 0.2), value: model.isLocked)
        .animation(.spring(response: 0.25, dampingFraction: 0.85), value: model.toastMessage)
        .sheet(item: $model.editorMode) { mode in
            ItemEditorSheet(mode: mode)
                .environment(model)
        }
        .task { model.start() }
    }
}

// MARK: - Header Bar

struct HeaderBar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model

        HStack(spacing: 10) {
            // Leave breathing room for macOS traffic lights
            Color.clear.frame(width: 68, height: 1)

            Button {
                model.destination = .home
            } label: {
                HStack(spacing: 7) {
                    AxionEmblem(size: 20)
                    Text("Axion")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(A.text)
                }
                .padding(.horizontal, 11)
                .frame(height: 30)
                .background(A.island, in: Capsule())
            }
            .buttonStyle(.plain)
            .help("Go to Home (⌘1)")

            // Unified Search + Command Palette Pill
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(A.faint)
                TextField("Search vault…", text: $model.searchQuery)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5))
                    .foregroundStyle(A.text)
                if !model.searchQuery.isEmpty {
                    Button {
                        model.searchQuery = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(A.faint)
                    }
                    .buttonStyle(.plain)
                } else {
                    Text("⌘K")
                        .font(A.mono(10.5, weight: .medium))
                        .foregroundStyle(A.faint)
                        .padding(.horizontal, 6)
                        .frame(height: 18)
                        .background(Color.white.opacity(0.05), in: Capsule())
                        .onTapGesture { model.paletteOpen = true }
                }
            }
            .padding(.horizontal, 12)
            .frame(width: 280, height: 30)
            .background(A.island, in: Capsule())
            .overlay {
                Capsule().strokeBorder(Color.white.opacity(0.055), lineWidth: 1)
            }

            Spacer(minLength: 10)

            // Flux Bridge Status Pill
            Button {
                model.destination = .syncAndFlux
            } label: {
                let fluxUp = model.fluxStatus?.fluxVaultPresent == true
                HStack(spacing: 6) {
                    Image(systemName: "bolt.shield.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(fluxUp ? A.violet : A.faint)
                    Text(fluxUp ? "Flux" : "Flux Bridge")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(A.body)
                }
                .padding(.horizontal, 11)
                .frame(height: 30)
                .background(A.island, in: Capsule())
            }
            .buttonStyle(.plain)
            .help("Flux browser password manager integration")

            // Mac mini <-> MacBook Peer Sync or Remote Thin Client Pill
            Button {
                if model.status?.storageMode == "remote" {
                    Task { await model.refreshAll() }
                } else {
                    Task { await model.triggerSync() }
                }
            } label: {
                let isRemote = model.status?.storageMode == "remote"
                let sync = model.syncStatus
                let dotColor: Color = if model.isSyncing {
                    A.info
                } else if isRemote {
                    model.connection == .connected ? A.ok : A.warn
                } else if sync?.peerOnline == true && sync?.inSync == true {
                    A.ok
                } else if sync?.peerOnline == true {
                    A.accent
                } else if sync?.icloudMirror == true {
                    A.info
                } else {
                    A.faint
                }
                let label: String = if isRemote {
                    "Mac mini · Zero Local"
                } else if model.isSyncing {
                    "Syncing…"
                } else if let peer = sync?.peerName, sync?.peerOnline == true {
                    "Synced · \(peer)"
                } else if let peer = sync?.peerName {
                    "\(peer) offline"
                } else {
                    "Local Vault"
                }
                HStack(spacing: 7) {
                    Dot(color: dotColor, glow: isRemote || sync?.peerOnline == true || model.isSyncing)
                    Text(label)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(A.text)
                }
                .padding(.horizontal, 12)
                .frame(height: 30)
                .background(A.island, in: Capsule())
            }
            .buttonStyle(.plain)
            .help(model.status?.storageMode == "remote" ? "Connected to Mac mini vault server (zero local storage)" : "Click to sync vault now (⌘S)")

            // + New Item Menu
            Menu {
                ForEach(ItemKind.allCases) { kind in
                    Button {
                        model.editorMode = .create(kind)
                    } label: {
                        Label(A.singularLabel(for: kind), systemImage: A.icon(for: kind))
                    }
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "plus")
                        .font(.system(size: 11, weight: .bold))
                    Text("New")
                        .font(.system(size: 12, weight: .semibold))
                }
                .foregroundStyle(A.onAccent)
                .padding(.horizontal, 13)
                .frame(height: 30)
                .background(A.accent, in: Capsule())
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help("Create a new vault item (⌘N)")

            // Lock Button
            Button {
                Task { await model.lockNow() }
            } label: {
                Image(systemName: "lock.fill")
                    .font(.system(size: 11.5, weight: .semibold))
            }
            .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))
            .help("Lock vault (⌘L)")
        }
        .frame(height: 32)
        .contentShape(Rectangle())
        .gesture(WindowDragGesture())
    }
}

// MARK: - Sidebar Island

struct Sidebar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                SectionLabel("Vault")
                    .padding(.horizontal, 10)
                    .padding(.top, 4)
                    .padding(.bottom, 6)

                NavRow(title: "Home", icon: "house.fill", tint: A.accent, count: nil, selected: model.destination == .home) {
                    model.destination = .home
                    Task { await model.loadHomeData() }
                }
                NavRow(title: "All Items", icon: "square.grid.2x2.fill", tint: A.accent, count: model.activeItems.count, selected: model.destination == .all) {
                    model.destination = .all
                }
                NavRow(title: "Favorites", icon: "star.fill", tint: A.warn, count: model.activeItems.filter { $0.favorite || $0.pinned }.count, selected: model.destination == .favorites) {
                    model.destination = .favorites
                }
                NavRow(title: "Recently Used", icon: "clock.fill", tint: A.info, count: nil, selected: model.destination == .recent) {
                    model.destination = .recent
                }

                SectionLabel("Categories")
                    .padding(.horizontal, 10)
                    .padding(.top, 14)
                    .padding(.bottom, 6)

                ForEach(ItemKind.allCases) { kind in
                    NavRow(
                        title: A.label(for: kind),
                        icon: A.icon(for: kind),
                        tint: A.tint(for: kind),
                        count: model.count(for: kind),
                        selected: model.destination == .category(kind)
                    ) {
                        model.destination = .category(kind)
                    }
                }

                SectionLabel("Security & Ecosystem")
                    .padding(.horizontal, 10)
                    .padding(.top, 14)
                    .padding(.bottom, 6)

                NavRow(title: "Health Audit", icon: "checkmark.shield.fill", tint: A.ok, count: nil, selected: model.destination == .health) {
                    model.destination = .health
                    Task { await model.loadHealth() }
                }
                NavRow(title: "Generator", icon: "sparkles", tint: A.accent, count: nil, selected: model.destination == .generator) {
                    model.destination = .generator
                }
                NavRow(title: "Axion AI", icon: "cpu.fill", tint: A.info, count: model.aiPendingActions.isEmpty ? nil : model.aiPendingActions.count, selected: model.destination == .assistant) {
                    model.destination = .assistant
                    Task { await model.loadAi() }
                }
                NavRow(title: "Sync & Flux", icon: "arrow.triangle.2.circlepath", tint: A.violet, count: nil, selected: model.destination == .syncAndFlux) {
                    model.destination = .syncAndFlux
                    Task { await model.refreshAll() }
                }

                if !model.allTags.isEmpty {
                    SectionLabel("Tags")
                        .padding(.horizontal, 10)
                        .padding(.top, 14)
                        .padding(.bottom, 6)
                    ForEach(model.allTags, id: \.self) { tag in
                        NavRow(title: "#\(tag)", icon: "tag.fill", tint: A.muted, count: nil, selected: model.destination == .tag(tag)) {
                            model.destination = .tag(tag)
                        }
                    }
                }

                Divider()
                    .overlay(A.hairline)
                    .padding(.vertical, 10)
                    .padding(.horizontal, 8)

                NavRow(title: "Trash", icon: "trash.fill", tint: A.danger, count: model.trashedItems.count, selected: model.destination == .trash) {
                    model.destination = .trash
                }
            }
            .padding(10)
        }
        .scrollIndicators(.never)
        .island()
    }
}

private struct NavRow: View {
    var title: String
    var icon: String
    var tint: Color
    var count: Int?
    var selected: Bool
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 9) {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(selected ? tint : A.muted)
                    .frame(width: 17)
                Text(title)
                    .font(.system(size: 12.5, weight: selected ? .semibold : .medium))
                    .foregroundStyle(selected ? A.text : A.body)
                    .lineLimit(1)
                Spacer()
                if let count, count > 0 {
                    Text("\(count)")
                        .font(A.mono(10.5, weight: .medium))
                        .foregroundStyle(selected ? A.text : A.faint)
                        .padding(.horizontal, 6)
                        .frame(height: 17)
                        .background(selected ? Color.white.opacity(0.08) : Color.clear, in: Capsule())
                }
            }
            .padding(.horizontal, 10)
            .frame(height: 31)
            .background(selected ? A.selected : Color.clear, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Item List Island

struct ItemListPane: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        let items = model.filteredItems

        VStack(spacing: 0) {
            HStack {
                Text(headerTitle)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(A.text)
                Text("\(items.count)")
                    .font(A.mono(11, weight: .medium))
                    .foregroundStyle(A.faint)
                Spacer()

                if model.destination == .trash && !items.isEmpty {
                    Button("Empty") {
                        Task { await model.emptyTrash() }
                    }
                    .buttonStyle(PillButtonStyle(kind: .danger, height: 24))
                } else {
                    Menu {
                        ForEach(SortOrder.allCases, id: \.self) { order in
                            Button {
                                model.sortOrder = order
                            } label: {
                                if model.sortOrder == order {
                                    Label(order.rawValue, systemImage: "checkmark")
                                } else {
                                    Text(order.rawValue)
                                }
                            }
                        }
                    } label: {
                        Image(systemName: "arrow.up.arrow.down")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(A.muted)
                            .frame(width: 24, height: 24)
                            .background(A.raised, in: Circle())
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 10)

            Divider().overlay(A.hairline)

            if items.isEmpty {
                EmptyStateView(
                    icon: model.destination == .trash ? "trash" : "lock.shield",
                    title: model.destination == .trash ? "Trash is empty" : "No items here",
                    message: model.searchQuery.isEmpty
                        ? "Add your first login, card, API key, identity, or import directly from Flux."
                        : "No vault entries matched \"\(model.searchQuery)\".",
                    actionLabel: model.destination == .trash ? nil : "Create Item"
                ) {
                    let defaultKind: ItemKind = if case .category(let k) = model.destination { k } else { .login }
                    model.editorMode = .create(defaultKind)
                }
            } else {
                ScrollView {
                    LazyVStack(spacing: 3) {
                        ForEach(items) { item in
                            ItemRow(item: item, selected: model.selectedID == item.id) {
                                Task { await model.selectItem(id: item.id) }
                            }
                            .equatable()
                            .contextMenu {
                                Button("Copy Primary Secret") {
                                    Task { await model.quickCopyPrimarySecret(for: item.id) }
                                }
                                Button(item.favorite ? "Remove Favorite" : "Favorite") {
                                    Task { await model.toggleFavorite(item.id) }
                                }
                                Button(item.pinned ? "Unpin" : "Pin to Top") {
                                    Task { await model.togglePinned(item.id) }
                                }
                                Divider()
                                if item.isTrashed {
                                    Button("Restore") { Task { await model.restoreItem(item.id) } }
                                    Button("Delete Permanently", role: .destructive) { Task { await model.purgeItem(item.id) } }
                                } else {
                                    Button("Move to Trash", role: .destructive) { Task { await model.trashItem(item.id) } }
                                }
                            }
                        }
                    }
                    .padding(8)
                }
                .scrollIndicators(.never)
            }
        }
        .island()
    }

    private var headerTitle: String {
        switch model.destination {
        case .all: "All Items"
        case .favorites: "Favorites"
        case .recent: "Recent"
        case .category(let k): A.label(for: k)
        case .tag(let t): "#\(t)"
        case .trash: "Trash"
        default: "Vault"
        }
    }
}

private struct ItemRow: View, @preconcurrency Equatable {
    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.item == rhs.item && lhs.selected == rhs.selected
    }

    var item: ItemSummary
    var selected: Bool
    var onSelect: () -> Void

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 10) {
                ItemBadgeIcon(kind: item.kind, title: item.title, size: 34)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(item.title.isEmpty ? "Untitled" : item.title)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(selected ? A.text : A.body)
                            .lineLimit(1)
                        if item.pinned {
                            Image(systemName: "pin.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(A.accent)
                        }
                        if item.favorite {
                            Image(systemName: "star.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(A.warn)
                        }
                    }
                    Text(item.subtitle.isEmpty ? A.singularLabel(for: item.kind) : item.subtitle)
                        .font(.system(size: 11.5))
                        .foregroundStyle(A.muted)
                        .lineLimit(1)
                }

                Spacer(minLength: 4)

                VStack(alignment: .trailing, spacing: 4) {
                    if item.hasTotp {
                        Text("2FA")
                            .font(A.mono(9, weight: .semibold))
                            .foregroundStyle(A.accent)
                            .padding(.horizontal, 5)
                            .frame(height: 15)
                            .background(A.accent.opacity(0.14), in: Capsule())
                    }
                    if item.fluxSynced {
                        Image(systemName: "bolt.fill")
                            .font(.system(size: 9))
                            .foregroundStyle(A.violet.opacity(0.85))
                            .help("Synced with Flux browser")
                    }
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(
                selected ? A.selected : Color.clear,
                in: RoundedRectangle(cornerRadius: 11, style: .continuous)
            )
            .overlay(alignment: .leading) {
                if selected {
                    RoundedRectangle(cornerRadius: 2)
                        .fill(A.tint(for: item.kind))
                        .frame(width: 2.5, height: 22)
                        .padding(.leading, 2)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Command Palette (⌘K)

struct CommandPaletteView: View {
    @Environment(AppModel.self) private var model
    @State private var query = ""
    @FocusState private var focused: Bool

    var body: some View {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        let matches = model.activeItems.filter { item in
            q.isEmpty
                || item.title.lowercased().contains(q)
                || item.subtitle.lowercased().contains(q)
                || (item.primaryHost?.lowercased().contains(q) ?? false)
                || item.tags.contains(where: { $0.lowercased().contains(q) })
        }.prefix(9)

        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(A.accent)
                TextField("Jump to any secret, login, card, or API key…", text: $query)
                    .textFieldStyle(.plain)
                    .font(.system(size: 14))
                    .foregroundStyle(A.text)
                    .focused($focused)
                Button("ESC") { model.paletteOpen = false }
                    .font(A.mono(10, weight: .medium))
                    .foregroundStyle(A.faint)
                    .padding(.horizontal, 6)
                    .frame(height: 20)
                    .background(Color.white.opacity(0.06), in: Capsule())
                    .buttonStyle(.plain)
            }
            .padding(.horizontal, 16)
            .frame(height: 48)

            Divider().overlay(A.hairline)

            ScrollView {
                VStack(spacing: 3) {
                    if q.isEmpty || "axion ai gemma assistant security audit".contains(q) {
                        HStack(spacing: 10) {
                            Image(systemName: "cpu.fill")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(A.info)
                                .frame(width: 28, height: 28)
                                .background(A.info.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
                            VStack(alignment: .leading, spacing: 1) {
                                Text("Open Axion AI Assistant")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(A.text)
                                Text("Gemma 4 over Tailscale · Zero-secret tools & playbooks (⌘I)")
                                    .font(.system(size: 11))
                                    .foregroundStyle(A.muted)
                            }
                            Spacer()
                            Button("Open") {
                                model.paletteOpen = false
                                model.destination = .assistant
                                Task { await model.loadAi() }
                            }
                            .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(A.info.opacity(0.08), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                    }

                    ForEach(Array(matches)) { item in
                        HStack(spacing: 10) {
                            ItemBadgeIcon(kind: item.kind, title: item.title, size: 28)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.title)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(A.text)
                                Text(item.subtitle.isEmpty ? A.singularLabel(for: item.kind) : item.subtitle)
                                    .font(.system(size: 11))
                                    .foregroundStyle(A.muted)
                            }
                            Spacer()
                            Button("Copy") {
                                model.paletteOpen = false
                                Task { await model.quickCopyPrimarySecret(for: item.id) }
                            }
                            .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))

                            Button("Open") {
                                model.paletteOpen = false
                                Task { await model.jumpToItem(id: item.id) }
                            }
                            .buttonStyle(PillButtonStyle(kind: .primary, height: 24))
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(A.raised.opacity(0.6), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                    }

                    if matches.isEmpty {
                        Text("No matching secrets.")
                            .font(.system(size: 12.5))
                            .foregroundStyle(A.faint)
                            .padding(.vertical, 24)
                    }
                }
                .padding(10)
            }
            .frame(maxHeight: 340)
        }
        .frame(width: 540)
        .island(radius: 16)
        .onAppear { focused = true }
    }
}
