import AxionKit
import SwiftUI

@main
struct AxionMacApp: App {
    static let mainWindow = "main"

    @State private var model: AppModel
    @AppStorage("showMenuBarIcon") private var showMenuBarIcon = true

    init() {
        let model = AppModel()
        _model = State(initialValue: model)
        model.start()
    }

    var body: some Scene {
        WindowGroup("Axion", id: Self.mainWindow) {
            RootView()
                .environment(model)
                .frame(minWidth: 1060, minHeight: 680)
                .preferredColorScheme(.dark)
                .tint(A.accent)
                .onOpenURL { url in
                    model.handleDeepLink(url)
                }
        }
        .windowStyle(.hiddenTitleBar)
        .windowBackgroundDragBehavior(.enabled)
        .defaultSize(width: 1280, height: 820)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Login") { model.editorMode = .create(.login) }
                    .keyboardShortcut("n")
                Menu("New Sensitive Item") {
                    ForEach(ItemKind.allCases) { kind in
                        Button(A.singularLabel(for: kind)) {
                            model.editorMode = .create(kind)
                        }
                    }
                }
            }
            CommandGroup(after: .toolbar) {
                Toggle("Show in Menu Bar", isOn: $showMenuBarIcon)
            }
            CommandMenu("Vault") {
                Button("Home") { model.destination = .home }
                    .keyboardShortcut("1")
                Button("All Items") { model.destination = .all }
                    .keyboardShortcut("2")
                Button("Quick Jump…") { model.paletteOpen.toggle() }
                    .keyboardShortcut("k")
                Button("Sync Now") { Task { await model.triggerSync() } }
                    .keyboardShortcut("s")
                Button("Reload") { Task { await model.refreshAll() } }
                    .keyboardShortcut("r")
                Divider()
                Button("Copy Primary Secret") {
                    if let id = model.selectedID {
                        Task { await model.quickCopyPrimarySecret(for: id) }
                    }
                }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(model.selectedID == nil || model.isLocked)
                Button("Edit Selected") {
                    if let item = model.selectedItem {
                        model.editorMode = .edit(item)
                    }
                }
                .keyboardShortcut("e")
                .disabled(model.selectedItem == nil || model.isLocked)
                Divider()
                Button("Health Audit") {
                    model.destination = .health
                    Task { await model.loadHealth() }
                }
                .keyboardShortcut("h", modifiers: [.command, .shift])
                Button("Secret Generator") {
                    model.destination = .generator
                }
                .keyboardShortcut("g", modifiers: [.command, .shift])
                Button("Axion AI Assistant") {
                    model.destination = .assistant
                    Task { await model.loadAi() }
                }
                .keyboardShortcut("i")
                Button("Sync & Flux Bridge") {
                    model.destination = .syncAndFlux
                }
                .keyboardShortcut(",", modifiers: [.command])
                Divider()
                Button("Lock Vault") { Task { await model.lockNow() } }
                    .keyboardShortcut("l")
            }
        }

        MenuBarExtra(isInserted: $showMenuBarIcon) {
            MenuBarPanel().environment(model)
        } label: {
            MenuBarLabel().environment(model)
        }
        .menuBarExtraStyle(.window)
    }
}
