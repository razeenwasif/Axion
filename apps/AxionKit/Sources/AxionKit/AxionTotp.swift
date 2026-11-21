import CryptoKit
import Foundation

/// Pure-Swift RFC 6238 TOTP generator supporting `otpauth://totp/...` URIs and bare Base32 secrets.
public enum AxionTotp {
    public static func compute(uri: String, now: Date = Date()) -> TotpCode? {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        var secretB32 = trimmed
        var digits = 6
        var period: UInt64 = 30
        var algo = "SHA1"

        if trimmed.lowercased().hasPrefix("otpauth://"), let comps = URLComponents(string: trimmed) {
            for q in comps.queryItems ?? [] {
                switch q.name.lowercased() {
                case "secret":
                    secretB32 = q.value ?? ""
                case "digits":
                    if let d = Int(q.value ?? ""), d == 6 || d == 8 { digits = d }
                case "period":
                    if let p = UInt64(q.value ?? ""), p > 0 { period = p }
                case "algorithm":
                    algo = (q.value ?? "SHA1").uppercased()
                default:
                    break
                }
            }
        }

        guard let secret = decodeBase32(secretB32), !secret.isEmpty else { return nil }
        let nowSecs = UInt64(max(0, now.timeIntervalSince1970))
        let counter = nowSecs / period
        let remaining = period - (nowSecs % period)

        var counterBE = counter.bigEndian
        let msg = Data(bytes: &counterBE, count: 8)
        let key = SymmetricKey(data: secret)

        let digestBytes: [UInt8]
        switch algo {
        case "SHA256":
            digestBytes = Array(HMAC<SHA256>.authenticationCode(for: msg, using: key))
        case "SHA512":
            digestBytes = Array(HMAC<SHA512>.authenticationCode(for: msg, using: key))
        default:
            digestBytes = Array(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: key))
        }

        let offset = Int(digestBytes[digestBytes.count - 1] & 0x0F)
        guard offset + 3 < digestBytes.count else { return nil }
        let binCode =
            (UInt32(digestBytes[offset] & 0x7F) << 24) |
            (UInt32(digestBytes[offset + 1]) << 16) |
            (UInt32(digestBytes[offset + 2]) << 8) |
            UInt32(digestBytes[offset + 3])

        let mod: UInt32 = digits == 8 ? 100_000_000 : 1_000_000
        let otp = binCode % mod
        let formatted = String(format: "%0*u", digits, otp)
        return TotpCode(code: formatted, period: period, remaining: remaining)
    }

    public static func decodeBase32(_ input: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var lookup = [UInt8: UInt8]()
        for (i, ch) in alphabet.enumerated() {
            lookup[UInt8(ch.asciiValue!)] = UInt8(i)
        }

        var buffer: UInt32 = 0
        var bitsLeft = 0
        var out = Data()

        for scalar in input.uppercased().utf8 {
            if scalar == UInt8(ascii: "=") || scalar == UInt8(ascii: " ") || scalar == UInt8(ascii: "-") {
                continue
            }
            guard let val = lookup[scalar] else { return nil }
            buffer = (buffer << 5) | UInt32(val)
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                out.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }
        return out
    }
}
