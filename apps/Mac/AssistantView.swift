import AxionKit
import SwiftUI

struct AssistantView: View {
    @Environment(AppModel.self) private var model

    @State private var draft = ""
    @State private var showCapabilitiesDrawer = true
    @State private var inspectorTab: InspectorTab = .tools
    @State private var endpointInput = "http://100.109.107.16:11434"
    @State private var includeNotes = false
    @State private var expandedTraces: Set<UUID> = []
    @State private var expandedThinking: Set<UUID> = []

    enum InspectorTab: String, CaseIterable {
        case tools = "Tools"
        case resources = "Resources"
        case prompts = "Prompts"
        case server = "Server"
    }

    private var availableModels: [String] {
        let listed = model.aiStatus?.availableModels ?? []
        if !listed.isEmpty {
            return listed
        }
        return ["gemma4:12b-it-qat", "gemma4:26b"]
    }

    private func endpointHostLabel(_ url: String?) -> String {
        guard let raw = url, !raw.isEmpty else { return "100.109.107.16" }
        return raw
            .replacingOccurrences(of: "http://", with: "")
            .replacingOccurrences(of: "https://", with: "")
            .split(separator: ":")
            .first
            .map(String.init) ?? raw
    }

    var body: some View {
        HStack(spacing: 10) {
            // ── Primary Obsidian Chat Island ──
            VStack(spacing: 0) {
                headerBar
                Divider().overlay(A.hairline)

                if model.aiMessages.isEmpty {
                    emptyStateView
                } else {
                    conversationTimeline
                }

                Divider().overlay(A.hairline)
                composerBar
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .island()

            // ── Toggleable Capabilities & Server Drawer ──
            if showCapabilitiesDrawer {
                capabilitiesDrawer
                    .frame(width: 330)
                    .frame(maxHeight: .infinity)
                    .island()
            }
        }
        .task {
            await model.loadAi()
            syncConfigInputs()
        }
        .onChange(of: model.aiStatus?.endpoint) { _, _ in syncConfigInputs() }
        .onChange(of: model.aiStatus?.boundary.includeNotes) { _, _ in syncConfigInputs() }
    }

    private func syncConfigInputs() {
        if let ep = model.aiStatus?.endpoint, !ep.isEmpty {
            endpointInput = ep
        }
        includeNotes = model.aiStatus?.boundary.includeNotes ?? false
    }

    // MARK: - Header Bar

    private var headerBar: some View {
        let online = model.aiStatus?.online ?? false
        let latency = model.aiStatus?.latencyMs

        return HStack(spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "cpu.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(A.info)
                    .frame(width: 28, height: 28)
                    .background(A.info.opacity(0.14), in: RoundedRectangle(cornerRadius: 8))
                VStack(alignment: .leading, spacing: 1) {
                    Text("Axion AI")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(A.text)
                    HStack(spacing: 6) {
                        Dot(color: online ? A.ok : A.warn, glow: online, size: 6)
                        Text("Amaterasu · \(endpointHostLabel(model.aiStatus?.endpoint))")
                            .font(.system(size: 11))
                            .foregroundStyle(A.muted)
                        if online, let ms = latency {
                            Text("· \(ms)ms")
                                .font(A.mono(10.5))
                                .foregroundStyle(A.ok)
                        }
                    }
                }
            }

            Spacer(minLength: 8)

            // Dynamic Model Picker
            Menu {
                ForEach(availableModels, id: \.self) { modName in
                    Button {
                        model.aiSelectedModel = modName
                        Task { await model.updateAiConfig(model: modName) }
                    } label: {
                        HStack {
                            Text(modName)
                            if modName == model.aiSelectedModel {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "sparkles")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(A.accent)
                    Text(model.aiSelectedModel)
                        .font(A.mono(11.5, weight: .medium))
                        .foregroundStyle(A.text)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(A.faint)
                }
                .padding(.horizontal, 10)
                .frame(height: 27)
                .background(A.control, in: Capsule())
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help("Select local Gemma 4 model on Amaterasu RTX 4090")

            // Zero-Secret Shield Pill
            HStack(spacing: 5) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 10.5))
                    .foregroundStyle(A.ok)
                Text("Zero-Secret Boundary")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(A.ok)
            }
            .padding(.horizontal, 9)
            .frame(height: 26)
            .background(A.ok.opacity(0.12), in: Capsule())
            .help("Raw passwords, TOTP seeds, private keys, CVVs, API secrets & notes are stripped inside axiond before any model call. Tailscale-only + human approval required for all mutations.")

            if !model.aiMessages.isEmpty {
                Button {
                    model.clearAiChat()
                } label: {
                    Label("Clear", systemImage: "trash")
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 27))
                .disabled(model.aiIsGenerating)
            }

            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    showCapabilitiesDrawer.toggle()
                }
            } label: {
                Image(systemName: "sidebar.right")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(showCapabilitiesDrawer ? A.accent : A.muted)
            }
            .buttonStyle(PillButtonStyle(kind: .secondary, height: 27))
            .help("Toggle Tools, Resources, Prompts & Server Inspector")
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    // MARK: - Empty State (Playbooks Bento Grid + Quick Resources)

    private var emptyStateView: some View {
        let prompts = model.aiCapabilities?.prompts ?? []
        let resources = model.aiCapabilities?.resources ?? []
        let columns = [
            GridItem(.flexible(), spacing: 10),
            GridItem(.flexible(), spacing: 10),
        ]

        return ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                // Hero card
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Text("Axion AI · Local Gemma 4")
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("TAILSCALE ONLY")
                            .font(A.mono(10, weight: .semibold))
                            .foregroundStyle(A.info)
                            .padding(.horizontal, 8)
                            .frame(height: 20)
                            .background(A.info.opacity(0.14), in: Capsule())
                    }
                    Text("Run security triages, duplicate scans, tag organization, SSH inventory reviews, and audit checks powered directly by Gemma 4 on your Windows RTX 4090. All secrets stay redacted inside Mac mini's AXIONDB2 RAM.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.muted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    LinearGradient(
                        colors: [Color(hex: 0x131A26), Color(hex: 0x0D121A)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(A.info.opacity(0.22), lineWidth: 1)
                )

                // Quick-Attach Resources
                if !resources.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        SectionLabel("Attach Vault Context Resources")
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                ForEach(resources) { res in
                                    let attached = model.aiAttachedResources.contains(res.uri)
                                    Button {
                                        model.toggleAiResourceAttachment(res.uri)
                                    } label: {
                                        HStack(spacing: 5) {
                                            Image(systemName: attached ? "checkmark.circle.fill" : "plus.circle")
                                                .font(.system(size: 10.5))
                                                .foregroundStyle(attached ? A.accent : A.muted)
                                            Text(res.uri)
                                                .font(A.mono(11))
                                                .foregroundStyle(attached ? A.text : A.body)
                                        }
                                        .padding(.horizontal, 10)
                                        .frame(height: 26)
                                        .background(
                                            attached ? A.accent.opacity(0.14) : A.well,
                                            in: Capsule()
                                        )
                                        .overlay(
                                            Capsule().strokeBorder(
                                                attached ? A.accent.opacity(0.45) : A.hairline,
                                                lineWidth: 1
                                            )
                                        )
                                    }
                                    .buttonStyle(.plain)
                                    .help(res.description)
                                }
                            }
                        }
                    }
                }

                // 2-Column Playbooks Bento Grid
                VStack(alignment: .leading, spacing: 10) {
                    SectionLabel("Prompt Playbooks (\(prompts.count))")
                    LazyVGrid(columns: columns, spacing: 10) {
                        ForEach(prompts) { prompt in
                            Button {
                                Task { await model.runAiPrompt(prompt) }
                            } label: {
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack(spacing: 8) {
                                        Image(systemName: prompt.icon)
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundStyle(A.accent)
                                            .frame(width: 26, height: 26)
                                            .background(A.accent.opacity(0.12), in: RoundedRectangle(cornerRadius: 7))
                                        Text(prompt.title)
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundStyle(A.text)
                                            .lineLimit(1)
                                        Spacer()
                                        Image(systemName: "play.fill")
                                            .font(.system(size: 9))
                                            .foregroundStyle(A.faint)
                                    }
                                    Text(prompt.description)
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(A.muted)
                                        .lineLimit(2)
                                        .multilineTextAlignment(.leading)

                                    if !prompt.suggestedResources.isEmpty {
                                        HStack(spacing: 5) {
                                            ForEach(prompt.suggestedResources, id: \.self) { uri in
                                                Text(uri.replacingOccurrences(of: "axion://", with: ""))
                                                    .font(A.mono(9.5))
                                                    .foregroundStyle(A.info)
                                                    .padding(.horizontal, 6)
                                                    .frame(height: 17)
                                                    .background(A.info.opacity(0.10), in: Capsule())
                                            }
                                        }
                                    }
                                }
                                .padding(13)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .well(radius: 12)
                            }
                            .buttonStyle(.plain)
                            .disabled(model.aiIsGenerating)
                        }
                    }
                }
            }
            .padding(20)
        }
        .scrollIndicators(.never)
    }

    // MARK: - Conversation Timeline

    private var conversationTimeline: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 14) {
                    ForEach(model.aiMessages) { turn in
                        turnView(turn)
                            .id(turn.id)
                    }

                    if model.aiIsGenerating {
                        HStack(spacing: 10) {
                            ProgressView()
                                .controlSize(.small)
                                .tint(A.accent)
                            Text("Gemma 4 (\(model.aiSelectedModel)) is inspecting redacted vault metadata…")
                                .font(.system(size: 12.5))
                                .foregroundStyle(A.muted)
                        }
                        .padding(14)
                        .well(radius: 12)
                        .id("generating-indicator")
                    }
                }
                .padding(20)
            }
            .onChange(of: model.aiMessages.count) { _, _ in
                if let last = model.aiMessages.last {
                    withAnimation { proxy.scrollTo(last.id, anchor: .bottom) }
                }
            }
            .onChange(of: model.aiIsGenerating) { _, isGen in
                if isGen {
                    withAnimation { proxy.scrollTo("generating-indicator", anchor: .bottom) }
                }
            }
        }
    }

    @ViewBuilder
    private func turnView(_ turn: AssistantChatTurn) -> some View {
        if turn.role == "user" {
            VStack(alignment: .trailing, spacing: 6) {
                HStack {
                    Spacer(minLength: 80)
                    VStack(alignment: .trailing, spacing: 6) {
                        Text(turn.content)
                            .font(.system(size: 13))
                            .foregroundStyle(A.text)
                            .textSelection(.enabled)
                        if !turn.attachedResources.isEmpty {
                            HStack(spacing: 5) {
                                ForEach(turn.attachedResources, id: \.self) { uri in
                                    Text(uri)
                                        .font(A.mono(10))
                                        .foregroundStyle(A.accent)
                                        .padding(.horizontal, 7)
                                        .frame(height: 18)
                                        .background(A.accent.opacity(0.14), in: Capsule())
                                }
                            }
                        }
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(A.accent.opacity(0.11), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 13, style: .continuous)
                            .strokeBorder(A.accent.opacity(0.25), lineWidth: 1)
                    )
                }
            }
            .frame(maxWidth: .infinity, alignment: .trailing)
        } else {
            VStack(alignment: .leading, spacing: 10) {
                // Header strip for assistant turn
                HStack(spacing: 8) {
                    Dot(color: turn.isError ? A.danger : A.info, glow: !turn.isError, size: 6)
                    Text(turn.model ?? model.aiSelectedModel)
                        .font(A.mono(11, weight: .semibold))
                        .foregroundStyle(turn.isError ? A.danger : A.info)
                    if let ms = turn.latencyMs {
                        Text("· \(ms)ms")
                            .font(A.mono(10.5))
                            .foregroundStyle(A.faint)
                    }
                    if !turn.toolTrace.isEmpty {
                        Text("· \(turn.toolTrace.count) tool call\(turn.toolTrace.count == 1 ? "" : "s")")
                            .font(A.mono(10.5))
                            .foregroundStyle(A.accent)
                    }
                    Spacer()
                }

                // Collapsible Thinking block
                if let thinking = turn.thinking, !thinking.isEmpty {
                    let isOpen = expandedThinking.contains(turn.id)
                    VStack(alignment: .leading, spacing: 6) {
                        Button {
                            if isOpen { expandedThinking.remove(turn.id) } else { expandedThinking.insert(turn.id) }
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: isOpen ? "chevron.down" : "chevron.right")
                                    .font(.system(size: 9, weight: .semibold))
                                Image(systemName: "brain")
                                    .font(.system(size: 10.5))
                                Text("Model Reasoning")
                                    .font(.system(size: 11, weight: .medium))
                            }
                            .foregroundStyle(A.violet)
                        }
                        .buttonStyle(.plain)

                        if isOpen {
                            Text(thinking)
                                .font(A.mono(11))
                                .foregroundStyle(A.muted)
                                .textSelection(.enabled)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(A.ground, in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }

                // Collapsible Tool Call Trace
                if !turn.toolTrace.isEmpty {
                    let isOpen = expandedTraces.contains(turn.id)
                    VStack(alignment: .leading, spacing: 6) {
                        Button {
                            if isOpen { expandedTraces.remove(turn.id) } else { expandedTraces.insert(turn.id) }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: isOpen ? "chevron.down" : "chevron.right")
                                    .font(.system(size: 9, weight: .semibold))
                                Image(systemName: "wrench.and.screwdriver.fill")
                                    .font(.system(size: 10.5))
                                Text("Tool Execution Trace (\(turn.toolTrace.count))")
                                    .font(.system(size: 11, weight: .medium))
                            }
                            .foregroundStyle(A.accent)
                        }
                        .buttonStyle(.plain)

                        if isOpen {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(turn.toolTrace) { entry in
                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 6) {
                                            Dot(color: entry.ok ? A.ok : A.danger, glow: false, size: 5.5)
                                            Text(entry.tool)
                                                .font(A.mono(11, weight: .semibold))
                                                .foregroundStyle(A.text)
                                            Text("(\(entry.elapsedMs)ms)")
                                                .font(A.mono(10))
                                                .foregroundStyle(A.faint)
                                            Spacer()
                                            Text(entry.summary)
                                                .font(.system(size: 11))
                                                .foregroundStyle(A.muted)
                                                .lineLimit(1)
                                        }
                                        Text(entry.arguments.compactString)
                                            .font(A.mono(10))
                                            .foregroundStyle(A.faint)
                                            .lineLimit(2)
                                    }
                                    .padding(8)
                                    .background(A.ground, in: RoundedRectangle(cornerRadius: 8))
                                }
                            }
                        }
                    }
                }

                // Assistant Markdown Response
                Text(LocalizedStringKey(turn.content))
                    .font(.system(size: 13))
                    .foregroundStyle(turn.isError ? A.danger : A.body)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)

                // Human-in-the-Loop Action Approval Cards
                if !turn.proposedActions.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(turn.proposedActions) { action in
                            actionApprovalCard(action)
                        }
                    }
                }
            }
            .padding(14)
            .well(radius: 13)
        }
    }

    private func actionApprovalCard(_ action: AiProposedAction) -> some View {
        let isPending = action.status == "pending"
        let isApplied = action.status == "applied"
        let tint: Color = isPending ? A.warn : (isApplied ? A.ok : A.muted)

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: isApplied ? "checkmark.circle.fill" : "exclamationmark.shield.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(tint)
                VStack(alignment: .leading, spacing: 1) {
                    Text(action.title)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(A.text)
                    Text(action.summary)
                        .font(.system(size: 11))
                        .foregroundStyle(A.muted)
                }
                Spacer()
                Text(action.status.uppercased())
                    .font(A.mono(9.5, weight: .bold))
                    .foregroundStyle(tint)
                    .padding(.horizontal, 7)
                    .frame(height: 18)
                    .background(tint.opacity(0.14), in: Capsule())
            }

            if !action.changes.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(action.changes, id: \.self) { ch in
                        Text("• \(ch)")
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.body)
                    }
                }
            }

            Text("Reason: \(action.reason)")
                .font(.system(size: 11))
                .foregroundStyle(A.faint)

            if isPending {
                HStack(spacing: 8) {
                    Button {
                        Task { await model.resolveAiAction(id: action.id, approve: true) }
                    } label: {
                        Label("Approve & Apply", systemImage: "checkmark")
                    }
                    .buttonStyle(PillButtonStyle(kind: .primary, height: 27))

                    Button {
                        Task { await model.resolveAiAction(id: action.id, approve: false) }
                    } label: {
                        Text("Dismiss")
                    }
                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 27))
                    Spacer()
                    Text(action.id)
                        .font(A.mono(10))
                        .foregroundStyle(A.faint)
                }
            }
        }
        .padding(12)
        .background(tint.opacity(0.07), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(tint.opacity(0.28), lineWidth: 1)
        )
    }

    // MARK: - Composer Bar

    private var composerBar: some View {
        let resources = model.aiCapabilities?.resources ?? []
        let prompts = model.aiCapabilities?.prompts ?? []

        return VStack(alignment: .leading, spacing: 8) {
            if !model.aiAttachedResources.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(model.aiAttachedResources, id: \.self) { uri in
                            HStack(spacing: 5) {
                                Text(uri)
                                    .font(A.mono(10.5))
                                    .foregroundStyle(A.accent)
                                Button {
                                    model.toggleAiResourceAttachment(uri)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 8.5, weight: .bold))
                                        .foregroundStyle(A.muted)
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 8)
                            .frame(height: 22)
                            .background(A.accent.opacity(0.12), in: Capsule())
                        }
                    }
                }
            }

            HStack(alignment: .bottom, spacing: 8) {
                TextField("Ask Gemma 4 about vault hygiene, duplicates, SSH posture, or tags…", text: $draft, axis: .vertical)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                    .foregroundStyle(A.text)
                    .lineLimit(1...5)
                    .onSubmit {
                        submitDraft()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(A.well, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                            .strokeBorder(A.hairline, lineWidth: 1)
                    )

                // + Resource Menu
                Menu {
                    ForEach(resources) { res in
                        Button {
                            model.toggleAiResourceAttachment(res.uri)
                        } label: {
                            HStack {
                                Text(res.uri)
                                if model.aiAttachedResources.contains(res.uri) {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                } label: {
                    Label("Resource", systemImage: "paperclip")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(A.body)
                        .padding(.horizontal, 9)
                        .frame(height: 32)
                        .background(A.control, in: Capsule())
                }
                .menuStyle(.borderlessButton)
                .fixedSize()

                // / Playbooks Menu
                Menu {
                    ForEach(prompts) { prompt in
                        Button {
                            Task { await model.runAiPrompt(prompt) }
                        } label: {
                            Label(prompt.title, systemImage: prompt.icon)
                        }
                    }
                } label: {
                    Label("Playbooks", systemImage: "text.badge.star")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(A.body)
                        .padding(.horizontal, 9)
                        .frame(height: 32)
                        .background(A.control, in: Capsule())
                }
                .menuStyle(.borderlessButton)
                .fixedSize()

                // Thinking Toggle
                Button {
                    model.aiThinkEnabled.toggle()
                    Task { await model.updateAiConfig(thinkEnabled: model.aiThinkEnabled) }
                } label: {
                    Image(systemName: "brain")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(model.aiThinkEnabled ? A.violet : A.faint)
                }
                .buttonStyle(PillButtonStyle(kind: .secondary, height: 32))
                .help("Toggle deep model reasoning (think mode)")

                Button {
                    submitDraft()
                } label: {
                    Image(systemName: "arrow.up")
                        .font(.system(size: 12, weight: .bold))
                }
                .buttonStyle(PillButtonStyle(kind: .primary, height: 32))
                .keyboardShortcut(.return, modifiers: [.command])
                .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.aiIsGenerating)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private func submitDraft() {
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !model.aiIsGenerating else { return }
        draft = ""
        Task { await model.sendAiMessage(text) }
    }

    // MARK: - Right Capabilities & Server Drawer

    private var capabilitiesDrawer: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    SectionLabel("Capabilities & Server")
                    Spacer()
                    Button {
                        Task { await model.loadAi() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11))
                            .foregroundStyle(A.muted)
                    }
                    .buttonStyle(.plain)
                }

                Picker("", selection: $inspectorTab) {
                    ForEach(InspectorTab.allCases, id: \.self) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
            }
            .padding(14)

            Divider().overlay(A.hairline)

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    switch inspectorTab {
                    case .tools:
                        toolsInspector
                    case .resources:
                        resourcesInspector
                    case .prompts:
                        promptsInspector
                    case .server:
                        serverInspector
                    }
                }
                .padding(14)
            }
            .scrollIndicators(.never)
        }
    }

    private var toolsInspector: some View {
        let tools = model.aiCapabilities?.tools ?? []
        return VStack(alignment: .leading, spacing: 8) {
            ForEach(tools) { tool in
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        Text(tool.name)
                            .font(A.mono(11.5, weight: .semibold))
                            .foregroundStyle(A.text)
                        Spacer()
                        Text(tool.requiresApproval ? "APPROVAL" : "READ-ONLY")
                            .font(A.mono(9, weight: .bold))
                            .foregroundStyle(tool.requiresApproval ? A.warn : A.ok)
                            .padding(.horizontal, 6)
                            .frame(height: 16)
                            .background((tool.requiresApproval ? A.warn : A.ok).opacity(0.14), in: Capsule())
                    }
                    Text(tool.description)
                        .font(.system(size: 11))
                        .foregroundStyle(A.muted)
                    Text(tool.parametersSchema.compactString)
                        .font(A.mono(9.5))
                        .foregroundStyle(A.faint)
                        .lineLimit(2)
                }
                .padding(10)
                .well(radius: 10)
            }
        }
    }

    private var resourcesInspector: some View {
        let resources = model.aiCapabilities?.resources ?? []
        return VStack(alignment: .leading, spacing: 8) {
            ForEach(resources) { res in
                let attached = model.aiAttachedResources.contains(res.uri)
                VStack(alignment: .leading, spacing: 6) {
                    Text(res.uri)
                        .font(A.mono(11.5, weight: .semibold))
                        .foregroundStyle(A.info)
                    Text(res.description)
                        .font(.system(size: 11))
                        .foregroundStyle(A.muted)
                    HStack(spacing: 6) {
                        Button(attached ? "Attached" : "Attach") {
                            model.toggleAiResourceAttachment(res.uri)
                        }
                        .buttonStyle(PillButtonStyle(kind: attached ? .primary : .secondary, height: 24))

                        Button("Preview") {
                            Task { await model.previewAiResource(uri: res.uri) }
                        }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                    }
                }
                .padding(10)
                .well(radius: 10)
            }

            if let preview = model.aiResourcePreview {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Preview · \(preview.uri)")
                            .font(A.mono(10.5, weight: .semibold))
                            .foregroundStyle(A.accent)
                        Spacer()
                        Button {
                            model.aiResourcePreview = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 10))
                                .foregroundStyle(A.muted)
                        }
                        .buttonStyle(.plain)
                    }
                    ScrollView {
                        Text(preview.text)
                            .font(A.mono(10))
                            .foregroundStyle(A.body)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(maxHeight: 220)
                }
                .padding(10)
                .background(A.ground, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(A.accent.opacity(0.25), lineWidth: 1))
            }
        }
    }

    private var promptsInspector: some View {
        let prompts = model.aiCapabilities?.prompts ?? []
        return VStack(alignment: .leading, spacing: 8) {
            ForEach(prompts) { p in
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Image(systemName: p.icon)
                            .font(.system(size: 11.5))
                            .foregroundStyle(A.accent)
                        Text(p.title)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(A.text)
                        Spacer()
                        Button("Run") {
                            Task { await model.runAiPrompt(p) }
                        }
                        .buttonStyle(PillButtonStyle(kind: .primary, height: 23))
                        .disabled(model.aiIsGenerating)
                    }
                    Text(p.description)
                        .font(.system(size: 11))
                        .foregroundStyle(A.muted)
                }
                .padding(10)
                .well(radius: 10)
            }
        }
    }

    private var serverInspector: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                SectionLabel("Tailscale Ollama Endpoint")
                TextField("http://100.109.107.16:11434", text: $endpointInput)
                    .textFieldStyle(.plain)
                    .font(A.mono(11.5))
                    .padding(.horizontal, 10)
                    .frame(height: 32)
                    .background(A.ground, in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(A.hairline, lineWidth: 1))
                Text("Enforces Tailscale CGNAT (100.64.0.0/10) or loopback only.")
                    .font(.system(size: 10.5))
                    .foregroundStyle(A.faint)
            }

            VStack(alignment: .leading, spacing: 6) {
                SectionLabel("Default Model")
                Picker("Model", selection: Bindable(model).aiSelectedModel) {
                    ForEach(availableModels, id: \.self) { m in
                        Text(m).tag(m)
                    }
                }
                .labelsHidden()
            }

            Toggle("Allow redacted item notes in AI context", isOn: $includeNotes)
                .toggleStyle(.switch)
                .font(.system(size: 11.5))

            Toggle("Show model reasoning (think)", isOn: Bindable(model).aiThinkEnabled)
                .toggleStyle(.switch)
                .font(.system(size: 11.5))

            Button("Save & Test Connection") {
                Task {
                    await model.updateAiConfig(
                        endpoint: endpointInput,
                        model: model.aiSelectedModel,
                        includeNotes: includeNotes,
                        thinkEnabled: model.aiThinkEnabled
                    )
                }
            }
            .buttonStyle(PillButtonStyle(kind: .primary, height: 30))

            if let err = model.aiStatus?.error, !err.isEmpty {
                Text(err)
                    .font(.system(size: 11))
                    .foregroundStyle(A.danger)
            }
        }
        .padding(12)
        .well(radius: 12)
    }
}
