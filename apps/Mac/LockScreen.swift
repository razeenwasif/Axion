import AxionKit
import SwiftUI

struct LockScreenView: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var error: String?
    @State private var working = false
    @FocusState private var fieldFocused: Bool

    var body: some View {
        let needsPassword = model.status?.locked == true

        ZStack {
            A.ground.opacity(0.86)
                .ignoresSafeArea()

            VStack(spacing: 18) {
                AxionEmblem(size: 72)

                VStack(spacing: 4) {
                    Text("Axion Vault Locked")
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(A.text)
                    Text(needsPassword
                         ? "Enter your master password to decrypt the vault."
                         : "Authenticate with Touch ID or click Unlock to resume.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(A.muted)
                        .multilineTextAlignment(.center)
                }

                if needsPassword {
                    VStack(spacing: 10) {
                        SecureField("Master password", text: $password)
                            .textFieldStyle(.plain)
                            .font(A.mono(13.5))
                            .padding(.horizontal, 14)
                            .frame(height: 38)
                            .background(A.well, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(A.accent.opacity(0.28), lineWidth: 1)
                            }
                            .focused($fieldFocused)
                            .onSubmit { Task { await unlockPassword() } }

                        Button(working ? "Decrypting…" : "Unlock Vault") {
                            Task { await unlockPassword() }
                        }
                        .buttonStyle(PillButtonStyle(kind: .primary, height: 34))
                        .disabled(password.isEmpty || working)
                    }
                    .frame(width: 280)
                } else {
                    HStack(spacing: 10) {
                        if BiometricGate.canUseTouchID() {
                            Button {
                                Task { _ = await model.unlockWithTouchID() }
                            } label: {
                                Label("Unlock with Touch ID", systemImage: "touchid")
                            }
                            .buttonStyle(PillButtonStyle(kind: .primary, height: 34))
                        } else {
                            Button("Unlock Vault") {
                                model.softLocked = false
                                Task { await model.refreshAll() }
                            }
                            .buttonStyle(PillButtonStyle(kind: .primary, height: 34))
                        }
                    }
                }

                if let error {
                    Text(error)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(A.danger)
                }
            }
            .padding(32)
            .frame(width: 370)
            .island(radius: 20)
        }
        .onAppear {
            if needsPassword { fieldFocused = true }
        }
    }

    private func unlockPassword() async {
        working = true
        error = nil
        defer { working = false }
        do {
            try await model.unlock(password: password)
            password = ""
        } catch {
            self.error = error.localizedDescription
        }
    }
}
