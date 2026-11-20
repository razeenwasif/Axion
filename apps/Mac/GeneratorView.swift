import AxionKit
import SwiftUI

struct GeneratorView: View {
    @Environment(AppModel.self) private var model

    enum Mode: Hashable { case password, passphrase }

    @State private var mode: Mode = .password
    @State private var pwOpts = PasswordOptions()
    @State private var phraseOpts = PassphraseOptions()
    @State private var current: GeneratedSecret?
    @State private var history: [GeneratedSecret] = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Secret Generator")
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("OS-CSPRNG rejection-sampled passwords and memorable Diceware passphrases.")
                            .font(.system(size: 12.5))
                            .foregroundStyle(A.muted)
                    }
                    Spacer()
                    Segmented(options: [(Mode.password, "Password"), (Mode.passphrase, "Passphrase")], selection: $mode)
                }

                // Live Preview Well
                VStack(alignment: .leading, spacing: 14) {
                    HStack(alignment: .center, spacing: 12) {
                        if let current {
                            PasswordColorText(password: current.value, size: 22)
                                .lineLimit(2)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        } else {
                            Text("Generating…").font(A.mono(20)).foregroundStyle(A.faint)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        Button {
                            Task { await regenerate() }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 13, weight: .semibold))
                        }
                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 34))
                        .help("Regenerate")

                        Button {
                            if let val = current?.value {
                                model.copySecret(val, label: mode == .password ? "generated password" : "passphrase", sensitive: true)
                            }
                        } label: {
                            Label("Copy", systemImage: "doc.on.doc")
                        }
                        .buttonStyle(PillButtonStyle(kind: .primary, height: 34))
                    }

                    if let s = current?.strength {
                        let color = A.strengthColor(s.tier)
                        VStack(alignment: .leading, spacing: 6) {
                            GeometryReader { geo in
                                ZStack(alignment: .leading) {
                                    Capsule().fill(Color.white.opacity(0.07))
                                    Capsule()
                                        .fill(color)
                                        .frame(width: max(12, geo.size.width * CGFloat(s.score) / 100.0))
                                        .animation(.easeOut(duration: 0.25), value: s.score)
                                }
                            }
                            .frame(height: 5)

                            HStack {
                                Text(A.strengthLabel(s.tier))
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(color)
                                Spacer()
                                Text("\(String(format: "%.1f", s.entropyBits)) bits of entropy")
                                    .font(A.mono(11.5))
                                    .foregroundStyle(A.muted)
                            }
                        }
                    }
                }
                .padding(18)
                .well(radius: 14)

                // Controls Card
                VStack(alignment: .leading, spacing: 14) {
                    if mode == .password {
                        HStack {
                            Text("Length")
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(A.text)
                            Spacer()
                            Text("\(pwOpts.length) characters")
                                .font(A.mono(12.5, weight: .semibold))
                                .foregroundStyle(A.accent)
                        }
                        Slider(
                            value: Binding(
                                get: { Double(pwOpts.length) },
                                set: { pwOpts.length = Int($0) }
                            ),
                            in: 8...64,
                            step: 1
                        )
                        .tint(A.accent)

                        HStack(spacing: 10) {
                            toggleChip("A–Z Uppercase", isOn: $pwOpts.uppercase)
                            toggleChip("a–z Lowercase", isOn: $pwOpts.lowercase)
                            toggleChip("0–9 Digits", isOn: $pwOpts.digits)
                            toggleChip("!@# Symbols", isOn: $pwOpts.symbols)
                            toggleChip("Avoid Ambiguous", isOn: $pwOpts.excludeAmbiguous)
                        }
                    } else {
                        HStack {
                            Text("Words")
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(A.text)
                            Spacer()
                            Text("\(phraseOpts.words) words")
                                .font(A.mono(12.5, weight: .semibold))
                                .foregroundStyle(A.accent)
                        }
                        Slider(
                            value: Binding(
                                get: { Double(phraseOpts.words) },
                                set: { phraseOpts.words = Int($0) }
                            ),
                            in: 3...10,
                            step: 1
                        )
                        .tint(A.accent)

                        HStack(spacing: 10) {
                            toggleChip("Capitalize", isOn: $phraseOpts.capitalize)
                            toggleChip("Include Number", isOn: $phraseOpts.includeNumber)
                            Spacer()
                            Segmented(
                                options: [("-", "Hyphen"), (".", "Dot"), (" ", "Space"), ("_", "Underscore")],
                                selection: $phraseOpts.separator
                            )
                        }
                    }
                }
                .padding(18)
                .well(radius: 14)

                if !history.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        SectionLabel("Recent Session History")
                        VStack(spacing: 4) {
                            ForEach(Array(history.prefix(6).enumerated()), id: \.offset) { _, entry in
                                HStack {
                                    Text(entry.value)
                                        .font(A.mono(12.5))
                                        .foregroundStyle(A.body)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer()
                                    Text("\(Int(entry.strength.entropyBits))b")
                                        .font(A.mono(11))
                                        .foregroundStyle(A.faint)
                                    Button("Copy") {
                                        model.copySecret(entry.value, label: "password", sensitive: true)
                                    }
                                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 24))
                                }
                                .padding(.horizontal, 12)
                                .frame(height: 36)
                                .background(A.raised.opacity(0.6), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                            }
                        }
                    }
                }
            }
            .padding(24)
        }
        .island()
        .task { await regenerate() }
        .onChange(of: mode) { _, _ in Task { await regenerate() } }
        .onChange(of: pwOpts.length) { _, _ in Task { await regenerate() } }
        .onChange(of: pwOpts.uppercase) { _, _ in Task { await regenerate() } }
        .onChange(of: pwOpts.lowercase) { _, _ in Task { await regenerate() } }
        .onChange(of: pwOpts.digits) { _, _ in Task { await regenerate() } }
        .onChange(of: pwOpts.symbols) { _, _ in Task { await regenerate() } }
        .onChange(of: pwOpts.excludeAmbiguous) { _, _ in Task { await regenerate() } }
        .onChange(of: phraseOpts.words) { _, _ in Task { await regenerate() } }
        .onChange(of: phraseOpts.separator) { _, _ in Task { await regenerate() } }
        .onChange(of: phraseOpts.capitalize) { _, _ in Task { await regenerate() } }
        .onChange(of: phraseOpts.includeNumber) { _, _ in Task { await regenerate() } }
    }

    private func toggleChip(_ label: String, isOn: Binding<Bool>) -> some View {
        Button {
            isOn.wrappedValue.toggle()
        } label: {
            Text(label)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(isOn.wrappedValue ? A.onAccent : A.muted)
                .padding(.horizontal, 11)
                .frame(height: 28)
                .background(isOn.wrappedValue ? A.accent : A.control, in: Capsule())
        }
        .buttonStyle(.plain)
    }

    private func regenerate() async {
        let next: GeneratedSecret? = switch mode {
        case .password: try? await model.client.generatePassword(pwOpts)
        case .passphrase: try? await model.client.generatePassphrase(phraseOpts)
        }
        if let next {
            if let prev = current, prev.value != next.value {
                history.insert(prev, at: 0)
                if history.count > 10 { history.removeLast() }
            }
            current = next
        }
    }
}
