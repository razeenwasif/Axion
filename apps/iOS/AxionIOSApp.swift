import AxionKit
import SwiftUI

@main
struct AxionIOSApp: App {
    @State private var model = IOSVaultModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ZStack {
                A.ground.ignoresSafeArea()

                if model.isLocked && model.pairing != nil {
                    IOSLockView()
                } else {
                    TabView(selection: Bindable(model).selectedTab) {
                        IOSHomeView()
                            .tabItem { Label("Home", systemImage: "house.fill") }
                            .tag(IOSTab.home)

                        IOSVaultListView()
                            .tabItem { Label("Vault", systemImage: "hexagon.fill") }
                            .tag(IOSTab.vault)

                        IOSGeneratorView()
                            .tabItem { Label("Gen", systemImage: "wand.and.stars") }
                            .tag(IOSTab.generator)

                        IOSSyncPairView()
                            .tabItem { Label("Sync", systemImage: "arrow.triangle.2.circlepath") }
                            .tag(IOSTab.sync)
                    }
                    .tint(A.accent)
                }

                if let msg = model.toastMessage {
                    VStack {
                        Spacer()
                        HStack(spacing: 8) {
                            Image(systemName: model.toastIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                                .foregroundStyle(model.toastIsError ? A.danger : A.accent)
                            Text(msg)
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(A.text)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                        .background(A.raised, in: Capsule())
                        .overlay(Capsule().strokeBorder(A.sheen, lineWidth: 1))
                        .padding(.bottom, 70)
                    }
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .environment(model)
            .preferredColorScheme(.dark)
            .onOpenURL { url in
                model.handleDeepLink(url)
            }
            .onChange(of: scenePhase) { _, phase in
                if phase == .background {
                    model.lockNow()
                }
            }
            .task {
                if model.isLocked && model.pairing != nil {
                    await model.unlockWithBiometrics()
                }
            }
        }
    }
}

private struct IOSLockView: View {
    @Environment(IOSVaultModel.self) private var model

    var body: some View {
        VStack(spacing: 22) {
            Spacer()
            ZStack {
                Circle()
                    .fill(A.accent.opacity(0.14))
                    .frame(width: 96, height: 96)
                Image(systemName: "hexagon.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(A.accent)
            }
            VStack(spacing: 6) {
                Text("Axion Vault")
                    .font(.system(size: 24, weight: .bold))
                    .foregroundStyle(A.text)
                Text("Locked · Face ID required")
                    .font(.system(size: 13.5))
                    .foregroundStyle(A.muted)
            }
            Button {
                Task { await model.unlockWithBiometrics() }
            } label: {
                Label("Unlock with Face ID", systemImage: "faceid")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(A.onAccent)
                    .padding(.horizontal, 26)
                    .frame(height: 48)
                    .background(A.accent, in: Capsule())
            }
            Spacer()
        }
        .padding()
    }
}
