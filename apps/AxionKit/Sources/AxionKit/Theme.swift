import SwiftUI

/// Axion visual design tokens: deep obsidian floating islands with soft top
/// specular sheen, glacial mint-cyan primary accent, and restrained pastel
/// category & status tints.
public enum A {
    // Surfaces, back to front.
    public static let ground = Color(hex: 0x07090D)
    public static let island = Color(hex: 0x10141C)
    public static let well = Color(hex: 0x0B0E14)
    public static let raised = Color(hex: 0x161B25)
    public static let control = Color(hex: 0x1C222F)
    public static let selected = Color(hex: 0x202A39)
    public static let sheen = Color.white.opacity(0.065)
    public static let hairline = Color.white.opacity(0.06)

    // Typography colours.
    public static let text = Color(hex: 0xF0F4F9)
    public static let body = Color(hex: 0xCBD3DF)
    public static let muted = Color(hex: 0x8A95A6)
    public static let faint = Color(hex: 0x606B7C)

    // Primary & status colours.
    public static let accent = Color(hex: 0x5CE1CA)
    public static let onAccent = Color(hex: 0x061916)
    public static let info = Color(hex: 0x7EB6FF)
    public static let ok = Color(hex: 0x6FE3B5)
    public static let warn = Color(hex: 0xEBC278)
    public static let danger = Color(hex: 0xF08B8B)
    public static let violet = Color(hex: 0xBDA4FA)

    // Password character-class syntax colours (legible distinction for O/0, l/1).
    public static let pwLetter = Color(hex: 0xEFF4FA)
    public static let pwDigit = Color(hex: 0x7EB6FF)
    public static let pwSymbol = Color(hex: 0x5CE1CA)

    public static func mono(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }

    public static func tint(for kind: ItemKind) -> Color {
        switch kind {
        case .login: accent
        case .card: Color(hex: 0x7FB3FF)
        case .identity: Color(hex: 0xBDA4FA)
        case .apiKey: Color(hex: 0xEFC072)
        case .sshKey: Color(hex: 0x7AE0A9)
        case .cryptoRecovery: Color(hex: 0xF09BB7)
        case .bankAccount: Color(hex: 0x7FD9E8)
        case .secureNote: Color(hex: 0xB3C2D6)
        }
    }

    public static func icon(for kind: ItemKind) -> String {
        switch kind {
        case .login: "key.fill"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        case .apiKey: "terminal.fill"
        case .sshKey: "lock.laptopcomputer"
        case .cryptoRecovery: "shield.lefthalf.filled"
        case .bankAccount: "building.columns.fill"
        case .secureNote: "doc.text.fill"
        }
    }

    public static func label(for kind: ItemKind) -> String {
        switch kind {
        case .login: "Logins"
        case .card: "Payment Cards"
        case .identity: "Identities"
        case .apiKey: "API Keys"
        case .sshKey: "SSH Keys"
        case .cryptoRecovery: "Crypto & Recovery"
        case .bankAccount: "Bank Accounts"
        case .secureNote: "Secure Notes"
        }
    }

    public static func singularLabel(for kind: ItemKind) -> String {
        switch kind {
        case .login: "Login"
        case .card: "Payment Card"
        case .identity: "Identity"
        case .apiKey: "API Key"
        case .sshKey: "SSH Key"
        case .cryptoRecovery: "Crypto & Recovery"
        case .bankAccount: "Bank Account"
        case .secureNote: "Secure Note"
        }
    }

    public static func strengthColor(_ tier: StrengthTier) -> Color {
        switch tier {
        case .weak: danger
        case .fair: warn
        case .good: info
        case .strong: ok
        case .vaultGrade: accent
        }
    }

    public static func strengthLabel(_ tier: StrengthTier) -> String {
        switch tier {
        case .weak: "Weak"
        case .fair: "Fair"
        case .good: "Good"
        case .strong: "Strong"
        case .vaultGrade: "Vault-Grade"
        }
    }
}

public extension Color {
    init(hex: UInt32, opacity: Double = 1) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255,
            opacity: opacity
        )
    }
}

public enum AFormat {
    public static func ago(ms: UInt64, now: Date = Date()) -> String {
        guard ms > 0 else { return "—" }
        let s = max(0, Int64(now.timeIntervalSince1970) - Int64(ms / 1000))
        switch s {
        case ..<45: return "just now"
        case ..<3600: return "\(s / 60)m ago"
        case ..<86_400: return "\(s / 3600)h ago"
        case ..<172_800: return "yesterday"
        case ..<(30 * 86_400): return "\(s / 86_400)d ago"
        default:
            return Date(timeIntervalSince1970: TimeInterval(ms / 1000))
                .formatted(.dateTime.day().month(.abbreviated).year())
        }
    }

    public static func full(ms: UInt64) -> String {
        guard ms > 0 else { return "—" }
        return Date(timeIntervalSince1970: TimeInterval(ms / 1000))
            .formatted(.dateTime.day().month(.abbreviated).year().hour().minute())
    }

    public static func formatCardNumber(_ raw: String, masked: Bool) -> String {
        let digits = raw.filter(\.isNumber)
        if digits.isEmpty { return "••••  ••••  ••••  ••••" }
        let isAmex = digits.hasPrefix("34") || digits.hasPrefix("37")
        let chars = Array(digits)
        let shown: [Character] = chars.enumerated().map { idx, ch in
            if masked && idx < max(0, chars.count - 4) { return "•" }
            return ch
        }
        if isAmex && shown.count == 15 {
            return "\(String(shown[0..<4]))  \(String(shown[4..<10]))  \(String(shown[10..<15]))"
        }
        var groups: [String] = []
        var i = 0
        while i < shown.count {
            let end = min(i + 4, shown.count)
            groups.append(String(shown[i..<end]))
            i = end
        }
        return groups.joined(separator: "  ")
    }

    public static func formatTotp(_ code: String) -> String {
        if code.count == 6 {
            let idx = code.index(code.startIndex, offsetBy: 3)
            return "\(code[..<idx]) \(code[idx...])"
        }
        if code.count == 8 {
            let idx = code.index(code.startIndex, offsetBy: 4)
            return "\(code[..<idx]) \(code[idx...])"
        }
        return code
    }
}
