import AppKit
import AxionKit
import SwiftUI

struct MenuBarLabel: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Image(nsImage: makeMenuBarGlyph(locked: model.isLocked))
            .accessibilityLabel(model.isLocked ? "Axion Vault (Locked)" : "Axion Vault")
    }
}

struct MenuBarPanel: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @State private var query = ""

    var body: some View {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        let matches = model.activeItems.filter { item in
            q.isEmpty
                ? (item.favorite || item.pinned || item.lastUsedMs > 0)
                : (item.title.lowercased().contains(q)
                    || item.subtitle.lowercased().contains(q)
                    || (item.primaryHost?.lowercased().contains(q) ?? false))
        }
        let shown = matches.isEmpty && q.isEmpty ? Array(model.activeItems.prefix(8)) : Array(matches.prefix(8))

        VStack(spacing: 0) {
            HStack(spacing: 8) {
                AxionEmblem(size: 20)
                Text("Axion")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(A.text)
                Spacer()
                if let sync = model.syncStatus {
                    HStack(spacing: 5) {
                        Dot(color: sync.peerOnline ? A.ok : A.faint, glow: sync.peerOnline, size: 6)
                        Text(sync.peerOnline ? (sync.peerName ?? "Synced") : "Local")
                            .font(.system(size: 11))
                            .foregroundStyle(A.muted)
                    }
                }
                Button {
                    showMainWindow(openWindow)
                } label: {
                    Image(systemName: "macwindow")
                        .font(.system(size: 12))
                        .foregroundStyle(A.body)
                }
                .buttonStyle(.plain)
                .help("Open Axion window")
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)

            Divider().overlay(A.hairline)

            if model.isLocked {
                VStack(spacing: 10) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 20))
                        .foregroundStyle(A.accent)
                    Text("Vault is locked")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(A.text)
                    Button("Open Axion to Unlock") {
                        showMainWindow(openWindow)
                    }
                    .buttonStyle(PillButtonStyle(kind: .primary, height: 28))
                }
                .padding(24)
            } else {
                HStack(spacing: 7) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11))
                        .foregroundStyle(A.faint)
                    TextField("Quick search secrets…", text: $query)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.text)
                }
                .padding(.horizontal, 10)
                .frame(height: 30)
                .background(A.well, in: RoundedRectangle(cornerRadius: 8))
                .padding(10)

                ScrollView {
                    VStack(spacing: 3) {
                        ForEach(shown) { item in
                            HStack(spacing: 9) {
                                ItemBadgeIcon(kind: item.kind, title: item.title, size: 26)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.title)
                                        .font(.system(size: 12.5, weight: .semibold))
                                        .foregroundStyle(A.text)
                                        .lineLimit(1)
                                    Text(item.subtitle.isEmpty ? A.singularLabel(for: item.kind) : item.subtitle)
                                        .font(.system(size: 11))
                                        .foregroundStyle(A.muted)
                                        .lineLimit(1)
                                }
                                Spacer()
                                if item.hasTotp {
                                    Button("2FA") {
                                        Task {
                                            if let c = try? await model.client.getTotp(id: item.id) {
                                                model.copySecret(c.code, label: "2FA code", sensitive: true, itemID: item.id)
                                            }
                                        }
                                    }
                                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 22))
                                }
                                Button("Copy") {
                                    Task { await model.quickCopyPrimarySecret(for: item.id) }
                                }
                                .buttonStyle(PillButtonStyle(kind: .primary, height: 22))
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .background(A.raised.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
                        }
                        if shown.isEmpty {
                            Text("No items yet.")
                                .font(.system(size: 12))
                                .foregroundStyle(A.faint)
                                .padding(18)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.bottom, 8)
                }
                .frame(maxHeight: 280)

                Divider().overlay(A.hairline)

                HStack {
                    Button {
                        Task { await model.triggerSync() }
                    } label: {
                        Label("Sync", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .buttonStyle(PillButtonStyle(kind: .quiet, height: 26))

                    Spacer()

                    Button {
                        Task { await model.lockNow() }
                    } label: {
                        Label("Lock", systemImage: "lock.fill")
                    }
                    .buttonStyle(PillButtonStyle(kind: .quiet, height: 26))

                    Button("Open Vault") {
                        showMainWindow(openWindow)
                    }
                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 26))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
            }
        }
        .frame(width: 340)
        .background(A.island)
        .foregroundStyle(A.body)
        .preferredColorScheme(.dark)
    }
}

@MainActor
func showMainWindow(_ openWindow: OpenWindowAction) {
    NSApp.activate()
    if let window = NSApp.windows.first(where: { $0.identifier?.rawValue.hasPrefix(AxionMacApp.mainWindow) == true }) {
        window.makeKeyAndOrderFront(nil)
    } else {
        openWindow(id: AxionMacApp.mainWindow)
    }
}

/// Crisp vector template glyph drawn natively for Retina menu bars.
private func makeMenuBarGlyph(locked: Bool) -> NSImage {
    let size = NSSize(width: 18, height: 18)
    let img = NSImage(size: size, flipped: false) { rect in
        let cx = rect.midX
        let cy = rect.midY
        let r: CGFloat = 7.0
        let hex = NSBezierPath()
        for i in 0..<6 {
            let angle = CGFloat(i) * (.pi / 3) + (.pi / 2)
            let pt = NSPoint(x: cx + r * cos(angle), y: cy + r * sin(angle))
            if i == 0 { hex.move(to: pt) } else { hex.line(to: pt) }
        }
        hex.close()
        hex.lineWidth = 1.5
        hex.lineJoinStyle = .round
        NSColor.black.setStroke()
        hex.stroke()

        NSColor.black.setFill()
        if locked {
            let dot = NSBezierPath(ovalIn: NSRect(x: cx - 1.8, y: cy + 0.3, width: 3.6, height: 3.6))
            dot.fill()
            let stem = NSBezierPath(roundedRect: NSRect(x: cx - 1.1, y: cy - 3.6, width: 2.2, height: 4.3), xRadius: 0.7, yRadius: 0.7)
            stem.fill()
        } else {
            let dot = NSBezierPath(ovalIn: NSRect(x: cx - 2.0, y: cy - 2.0, width: 4.0, height: 4.0))
            dot.fill()
        }
        return true
    }
    img.isTemplate = true
    return img
}
