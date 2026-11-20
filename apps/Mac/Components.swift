import AxionKit
import SwiftUI

// MARK: - Floating Obsidian Surfaces

struct IslandModifier: ViewModifier {
    var radius: CGFloat = 16

    func body(content: Content) -> some View {
        content
            .background(A.island, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(
                        LinearGradient(colors: [A.sheen, .clear], startPoint: .top, endPoint: .center),
                        lineWidth: 1
                    )
                    .allowsHitTesting(false)
            }
            .clipShape(RoundedRectangle(cornerRadius: radius, style: .continuous))
            .shadow(color: .black.opacity(0.45), radius: 18, y: 12)
    }
}

struct WellModifier: ViewModifier {
    var radius: CGFloat = 12

    func body(content: Content) -> some View {
        content
            .background(A.well, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.045), lineWidth: 1)
                    .allowsHitTesting(false)
            }
    }
}

extension View {
    func island(radius: CGFloat = 16) -> some View { modifier(IslandModifier(radius: radius)) }
    func well(radius: CGFloat = 12) -> some View { modifier(WellModifier(radius: radius)) }
}

// MARK: - Typography & Labels

struct SectionLabel: View {
    var text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text.uppercased())
            .font(.system(size: 10.5, weight: .semibold))
            .tracking(0.85)
            .foregroundStyle(A.faint)
    }
}

struct Dot: View {
    var color: Color
    var glow = true
    var size: CGFloat = 7

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: size, height: size)
            .shadow(color: glow ? color.opacity(0.85) : .clear, radius: 4)
    }
}

// MARK: - Pill Button Style

struct PillButtonStyle: ButtonStyle {
    enum Kind { case primary, secondary, danger, quiet }
    var kind: Kind = .secondary
    var height: CGFloat = 29

    func makeBody(configuration: Configuration) -> some View {
        let (bg, fg): (Color, Color) = switch kind {
        case .primary: (A.accent, A.onAccent)
        case .secondary: (A.control, A.body)
        case .danger: (A.danger.opacity(0.14), A.danger)
        case .quiet: (.clear, A.muted)
        }
        return Pill(label: configuration.label, bg: bg, fg: fg, height: height, pressed: configuration.isPressed, primary: kind == .primary)
    }

    private struct Pill<Label: View>: View {
        var label: Label
        var bg: Color
        var fg: Color
        var height: CGFloat
        var pressed: Bool
        var primary: Bool
        @Environment(\.isEnabled) private var enabled

        var body: some View {
            label
                .font(.system(size: 12, weight: primary ? .semibold : .medium))
                .foregroundStyle(fg)
                .padding(.horizontal, 12)
                .frame(height: height)
                .background(bg, in: Capsule())
                .brightness(pressed ? 0.08 : 0)
                .opacity(enabled ? 1 : 0.42)
                .contentShape(Capsule())
        }
    }
}

// MARK: - Segmented Control

struct Segmented<Value: Hashable>: View {
    var options: [(Value, String)]
    @Binding var selection: Value

    var body: some View {
        HStack(spacing: 2) {
            ForEach(options, id: \.0) { value, label in
                Button {
                    selection = value
                } label: {
                    Text(label)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(selection == value ? A.text : A.muted)
                        .padding(.horizontal, 12)
                        .frame(height: 25)
                        .background(selection == value ? A.selected : .clear, in: Capsule())
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(A.well, in: Capsule())
    }
}

// MARK: - Item Icon Tile

struct ItemBadgeIcon: View {
    var kind: ItemKind
    var title: String
    var size: CGFloat = 34

    var body: some View {
        let tint = A.tint(for: kind)
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [tint.opacity(0.24), tint.opacity(0.08)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .overlay {
                    RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                        .strokeBorder(tint.opacity(0.26), lineWidth: 1)
                }
            if kind == .login, let first = title.trimmingCharacters(in: .whitespaces).first {
                Text(String(first).uppercased())
                    .font(.system(size: size * 0.44, weight: .semibold, design: .rounded))
                    .foregroundStyle(tint)
            } else {
                Image(systemName: A.icon(for: kind))
                    .font(.system(size: size * 0.42, weight: .semibold))
                    .foregroundStyle(tint)
            }
        }
        .frame(width: size, height: size)
    }
}

// MARK: - Syntax-Colored Password View

struct PasswordColorText: View {
    var password: String
    var size: CGFloat = 14

    var body: some View {
        let attributed = makeAttributed()
        Text(attributed)
            .font(A.mono(size, weight: .medium))
            .textSelection(.enabled)
    }

    private func makeAttributed() -> AttributedString {
        var result = AttributedString()
        for ch in password {
            var part = AttributedString(String(ch))
            if ch.isNumber {
                part.foregroundColor = A.pwDigit
            } else if ch.isLetter {
                part.foregroundColor = A.pwLetter
            } else {
                part.foregroundColor = A.pwSymbol
            }
            result.append(part)
        }
        return result
    }
}

// MARK: - Live TOTP Countdown Card

struct TotpRingCard: View {
    var totp: TotpCode
    var onCopy: () -> Void

    var body: some View {
        let progress = Double(totp.remaining) / Double(max(1, totp.period))
        let urgent = totp.remaining <= 5
        let ringColor = urgent ? A.danger : A.accent

        HStack(spacing: 14) {
            ZStack {
                Circle()
                    .stroke(Color.white.opacity(0.08), lineWidth: 3)
                Circle()
                    .trim(from: 0, to: progress)
                    .stroke(ringColor, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(.linear(duration: 0.9), value: totp.remaining)
                Text("\(totp.remaining)")
                    .font(A.mono(11, weight: .semibold))
                    .foregroundStyle(urgent ? A.danger : A.muted)
                    .monospacedDigit()
            }
            .frame(width: 38, height: 38)

            VStack(alignment: .leading, spacing: 2) {
                Text("ONE-TIME PASSCODE (2FA)")
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(0.8)
                    .foregroundStyle(A.faint)
                Text(AFormat.formatTotp(totp.code))
                    .font(A.mono(22, weight: .semibold))
                    .foregroundStyle(urgent ? A.danger : A.text)
                    .monospacedDigit()
            }

            Spacer()

            Button(action: onCopy) {
                Label("Copy Code", systemImage: "doc.on.doc")
            }
            .buttonStyle(PillButtonStyle(kind: .secondary, height: 28))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .well(radius: 12)
    }
}

// MARK: - Virtual Brushed Titanium Payment Card Preview

struct TitaniumCardView: View {
    var title: String
    var card: CardData
    var revealed: Bool
    var onToggleReveal: () -> Void
    var onCopyNumber: () -> Void

    var body: some View {
        let brand = card.brand.isEmpty ? detectBrand(card.number) : card.brand
        ZStack {
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [Color(hex: 0x1E2634), Color(hex: 0x111620), Color(hex: 0x0A0D13)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            // Soft orbital metallic sheen
            Circle()
                .fill(
                    RadialGradient(
                        colors: [A.accent.opacity(0.16), .clear],
                        center: .center,
                        startRadius: 10,
                        endRadius: 180
                    )
                )
                .frame(width: 280, height: 280)
                .offset(x: 110, y: -70)

            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(
                    LinearGradient(
                        colors: [Color.white.opacity(0.18), A.accent.opacity(0.22), Color.white.opacity(0.04)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1
                )

            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    // Minimal EMV chip glyph
                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Color(hex: 0xD8C79F).opacity(0.85), Color(hex: 0x8F7E56).opacity(0.75)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .frame(width: 36, height: 26)
                        .overlay {
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .strokeBorder(Color.black.opacity(0.25), lineWidth: 0.8)
                        }

                    Spacer()

                    Text(brand.isEmpty ? title.uppercased() : brand.uppercased())
                        .font(.system(size: 12, weight: .bold))
                        .tracking(1.6)
                        .foregroundStyle(A.text.opacity(0.85))
                }

                Spacer(minLength: 4)

                HStack(spacing: 10) {
                    Text(AFormat.formatCardNumber(card.number, masked: !revealed))
                        .font(A.mono(18, weight: .medium))
                        .foregroundStyle(A.text)
                        .tracking(1.2)
                        .onTapGesture(perform: onCopyNumber)
                    Spacer()
                    Button(action: onToggleReveal) {
                        Image(systemName: revealed ? "eye.slash" : "eye")
                            .font(.system(size: 13))
                            .foregroundStyle(A.muted)
                    }
                    .buttonStyle(.plain)
                    .help(revealed ? "Hide card number" : "Reveal card number")
                }

                HStack(alignment: .bottom) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("CARDHOLDER")
                            .font(.system(size: 9, weight: .semibold))
                            .tracking(0.9)
                            .foregroundStyle(A.faint)
                        Text(card.cardholder.isEmpty ? "—" : card.cardholder.uppercased())
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundStyle(A.body)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("EXPIRES")
                            .font(.system(size: 9, weight: .semibold))
                            .tracking(0.9)
                            .foregroundStyle(A.faint)
                        let exp = (!card.expMonth.isEmpty || !card.expYear.isEmpty)
                            ? "\(card.expMonth.padding(toLength: 2, withPad: "0", startingAt: 0))/\(card.expYear.suffix(2))"
                            : "••/••"
                        Text(exp)
                            .font(A.mono(12.5, weight: .medium))
                            .foregroundStyle(A.body)
                    }
                }
            }
            .padding(20)
        }
        .frame(maxWidth: 420, minHeight: 204, maxHeight: 214)
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        .shadow(color: .black.opacity(0.45), radius: 20, y: 10)
    }

    private func detectBrand(_ raw: String) -> String {
        let d = raw.filter(\.isNumber)
        if d.hasPrefix("4") { return "Visa" }
        if d.hasPrefix("34") || d.hasPrefix("37") { return "Amex" }
        if d.hasPrefix("5") || d.hasPrefix("2") { return "Mastercard" }
        return ""
    }
}

// MARK: - Axion Vector Emblem

struct AxionEmblem: View {
    var size: CGFloat = 52

    var body: some View {
        ZStack {
            Circle()
                .fill(RadialGradient(colors: [A.accent.opacity(0.28), .clear], center: .center, startRadius: 2, endRadius: size * 0.85))
                .frame(width: size * 1.6, height: size * 1.6)
            HexagonShape()
                .fill(LinearGradient(colors: [Color(hex: 0x1E2936), Color(hex: 0x0C1017)], startPoint: .topLeading, endPoint: .bottomTrailing))
                .overlay {
                    HexagonShape()
                        .strokeBorder(LinearGradient(colors: [A.accent.opacity(0.85), A.accent.opacity(0.2)], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: max(1.2, size * 0.032))
                }
                .frame(width: size, height: size)
            VStack(spacing: -size * 0.04) {
                Circle()
                    .fill(LinearGradient(colors: [.white, A.accent], startPoint: .top, endPoint: .bottom))
                    .frame(width: size * 0.22, height: size * 0.22)
                RoundedRectangle(cornerRadius: size * 0.04, style: .continuous)
                    .fill(LinearGradient(colors: [A.accent, A.accent.opacity(0.65)], startPoint: .top, endPoint: .bottom))
                    .frame(width: size * 0.13, height: size * 0.22)
            }
        }
        .frame(width: size, height: size)
    }
}

struct HexagonShape: InsettableShape {
    var insetAmount: CGFloat = 0

    func inset(by amount: CGFloat) -> Self {
        var copy = self
        copy.insetAmount += amount
        return copy
    }

    func path(in rect: CGRect) -> Path {
        let r = min(rect.width, rect.height) / 2 - insetAmount
        let c = CGPoint(x: rect.midX, y: rect.midY)
        var p = Path()
        for i in 0..<6 {
            let angle = CGFloat(i) * (.pi / 3) - (.pi / 2)
            let pt = CGPoint(x: c.x + r * cos(angle), y: c.y + r * sin(angle))
            if i == 0 { p.move(to: pt) } else { p.addLine(to: pt) }
        }
        p.closeSubpath()
        return p
    }
}

// MARK: - Empty State & Toast

struct EmptyStateView: View {
    var icon: String
    var title: String
    var message: String
    var actionLabel: String?
    var action: (() -> Void)?

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 28, weight: .light))
                .foregroundStyle(A.faint)
                .padding(.bottom, 2)
            Text(title)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(A.text)
            Text(message)
                .font(.system(size: 12.5))
                .foregroundStyle(A.muted)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)
            if let actionLabel, let action {
                Button(actionLabel, action: action)
                    .buttonStyle(PillButtonStyle(kind: .primary, height: 30))
                    .padding(.top, 6)
            }
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
