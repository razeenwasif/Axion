import AxionKit
import SwiftUI

struct HealthView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Vault Health Audit")
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(A.text)
                        Text("Local cryptographic analysis of password entropy, reuse, 2FA coverage, and expirations.")
                            .font(.system(size: 12.5))
                            .foregroundStyle(A.muted)
                    }
                    Spacer()
                    Button {
                        Task { await model.loadHealth() }
                    } label: {
                        Label("Re-scan", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(PillButtonStyle(kind: .secondary, height: 30))
                }

                if let rep = model.healthReport {
                    HStack(spacing: 14) {
                        scoreCard(rep.score)
                        VStack(spacing: 10) {
                            HStack(spacing: 10) {
                                metricCard("Weak Passwords", value: rep.weakCount, color: rep.weakCount > 0 ? A.danger : A.ok, icon: "exclamationmark.triangle.fill")
                                metricCard("Reused Passwords", value: rep.reusedCount, color: rep.reusedCount > 0 ? A.danger : A.ok, icon: "doc.on.doc.fill")
                            }
                            HStack(spacing: 10) {
                                metricCard("Missing 2FA", value: rep.missing2faCount, color: rep.missing2faCount > 0 ? A.warn : A.ok, icon: "lock.rotation")
                                metricCard("Expiring / Expired", value: rep.expiringCount, color: rep.expiringCount > 0 ? A.warn : A.ok, icon: "calendar.badge.exclamationmark")
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        SectionLabel("Findings (\(rep.findings.count))")
                        if rep.findings.isEmpty {
                            HStack(spacing: 12) {
                                Image(systemName: "checkmark.seal.fill")
                                    .font(.system(size: 20))
                                    .foregroundStyle(A.ok)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Vault is in pristine condition")
                                        .font(.system(size: 13.5, weight: .semibold))
                                        .foregroundStyle(A.text)
                                    Text("No weak passwords, reused credentials, or expiring cards/keys detected.")
                                        .font(.system(size: 12))
                                        .foregroundStyle(A.muted)
                                }
                                Spacer()
                            }
                            .padding(16)
                            .well(radius: 13)
                        } else {
                            VStack(spacing: 6) {
                                ForEach(rep.findings) { finding in
                                    let sevColor: Color = switch finding.severity {
                                    case .critical: A.danger
                                    case .warning: A.warn
                                    case .info: A.info
                                    }
                                    HStack(spacing: 12) {
                                        Dot(color: sevColor, glow: finding.severity == .critical, size: 8)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(finding.itemTitle)
                                                .font(.system(size: 13, weight: .semibold))
                                                .foregroundStyle(A.text)
                                            Text(finding.message)
                                                .font(.system(size: 12))
                                                .foregroundStyle(A.muted)
                                        }
                                        Spacer()
                                        Button("Inspect") {
                                            Task { await model.jumpToItem(id: finding.itemId) }
                                        }
                                        .buttonStyle(PillButtonStyle(kind: .secondary, height: 26))
                                    }
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 10)
                                    .background(A.raised.opacity(0.65), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                                }
                            }
                        }
                    }
                } else {
                    EmptyStateView(icon: "checkmark.shield", title: "Analyzing vault…", message: "Running local audit.")
                }
            }
            .padding(24)
        }
        .island()
        .task { await model.loadHealth() }
    }

    private func scoreCard(_ score: UInt8) -> some View {
        let color: Color = score >= 85 ? A.ok : (score >= 60 ? A.warn : A.danger)
        return VStack(spacing: 10) {
            ZStack {
                Circle()
                    .stroke(Color.white.opacity(0.07), lineWidth: 10)
                Circle()
                    .trim(from: 0, to: CGFloat(score) / 100.0)
                    .stroke(color, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(.easeOut(duration: 0.4), value: score)
                VStack(spacing: 1) {
                    Text("\(score)")
                        .font(A.mono(30, weight: .bold))
                        .foregroundStyle(A.text)
                    Text("/ 100")
                        .font(A.mono(11))
                        .foregroundStyle(A.faint)
                }
            }
            .frame(width: 112, height: 112)
            Text(score >= 85 ? "Vault-Grade" : (score >= 60 ? "Needs Attention" : "At Risk"))
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(color)
        }
        .padding(20)
        .frame(width: 190, height: 184)
        .well(radius: 14)
    }

    private func metricCard(_ title: String, value: Int, color: Color, icon: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 16))
                .foregroundStyle(color)
                .frame(width: 34, height: 34)
                .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                Text("\(value)")
                    .font(A.mono(20, weight: .bold))
                    .foregroundStyle(A.text)
                Text(title)
                    .font(.system(size: 11.5))
                    .foregroundStyle(A.muted)
            }
            Spacer()
        }
        .padding(14)
        .frame(maxWidth: .infinity)
        .frame(height: 87)
        .well(radius: 14)
    }
}
