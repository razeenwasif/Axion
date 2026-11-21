import AuthenticationServices
import AxionKit
import SwiftUI
import UIKit

/// iOS AutoFill Credential Provider Extension (`ASCredentialProviderViewController`).
/// Reads the shared App Group encrypted `AXIONSY2` vault via `AxionSharedStore`,
/// enforces Face ID / Touch ID before disclosing any credential, and auto-copies
/// live RFC 6238 TOTP codes to the expiring local pasteboard on fill.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var hosting: UIHostingController<AutoFillPickerView>?

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = serviceIdentifiers.map { AxionHost.hostOf($0.identifier) }.filter { !$0.isEmpty }
        let vault = try? AxionSharedStore.loadDecryptedVault()
        let logins = (vault?.activeLogins ?? []).sorted { a, b in
            let aMatch = matchesDomains(a, domains: domains)
            let bMatch = matchesDomains(b, domains: domains)
            if aMatch != bMatch { return aMatch }
            return a.title.localizedCaseInsensitiveCompare(b.title) == .orderedAscending
        }

        let picker = AutoFillPickerView(
            requestedDomain: domains.first,
            logins: logins,
            onSelect: { [weak self] item in
                self?.authenticateAndComplete(item: item)
            },
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
            }
        )
        embedSwiftUI(picker)
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        // Always require explicit Face ID / user interaction before releasing secrets.
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        let vault = try? AxionSharedStore.loadDecryptedVault()
        if let recID = credentialIdentity.recordIdentifier,
           let item = vault?.activeLogins.first(where: { $0.id == recID }) {
            authenticateAndComplete(item: item)
        } else {
            prepareCredentialList(for: [credentialIdentity.serviceIdentifier])
        }
    }

    private func authenticateAndComplete(item: VaultItem) {
        guard case .login(let login) = item.payload else {
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.failed.rawValue))
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            let ok = await BiometricGate.authenticate(reason: "AutoFill password for \(item.title)")
            guard ok else {
                self.extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
                return
            }
            if let uri = item.primaryTotpUri, let totp = AxionTotp.compute(uri: uri) {
                UIPasteboard.general.setItems(
                    [[UIPasteboard.typeAutomatic: totp.code]],
                    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(30)]
                )
            }
            let cred = ASPasswordCredential(user: login.username, password: login.password)
            self.extensionContext.completeRequest(withSelectedCredential: cred, completionHandler: nil)
        }
    }

    private func matchesDomains(_ item: VaultItem, domains: [String]) -> Bool {
        guard case .login(let l) = item.payload, !domains.isEmpty else { return false }
        let hosts = l.urls.map(AxionHost.hostOf)
        for d in domains {
            for h in hosts where h == d || d.hasSuffix(".\(h)") || h.hasSuffix(".\(d)") {
                return true
            }
        }
        return false
    }

    private func embedSwiftUI(_ rootView: AutoFillPickerView) {
        hosting?.willMove(toParent: nil)
        hosting?.view.removeFromSuperview()
        hosting?.removeFromParent()

        let vc = UIHostingController(rootView: rootView)
        addChild(vc)
        vc.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(vc.view)
        NSLayoutConstraint.activate([
            vc.view.topAnchor.constraint(equalTo: view.topAnchor),
            vc.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            vc.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            vc.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        vc.didMove(toParent: self)
        hosting = vc
    }
}

private struct AutoFillPickerView: View {
    let requestedDomain: String?
    let logins: [VaultItem]
    let onSelect: (VaultItem) -> Void
    let onCancel: () -> Void

    @State private var query = ""

    private var filtered: [VaultItem] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return logins }
        return logins.filter {
            $0.title.lowercased().contains(q)
                || $0.computedSubtitle.lowercased().contains(q)
                || ($0.primaryHost?.lowercased().contains(q) ?? false)
        }
    }

    var body: some View {
        NavigationStack {
            ZStack {
                A.ground.ignoresSafeArea()
                if filtered.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "key.slash")
                            .font(.system(size: 36))
                            .foregroundStyle(A.muted)
                        Text(logins.isEmpty ? "Open Axion to sync your vault first" : "No matching logins")
                            .font(.system(size: 14))
                            .foregroundStyle(A.muted)
                    }
                } else {
                    List(filtered) { item in
                        Button {
                            onSelect(item)
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "key.fill")
                                    .foregroundStyle(A.accent)
                                    .frame(width: 32, height: 32)
                                    .background(A.accent.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.title)
                                        .font(.system(size: 15, weight: .semibold))
                                        .foregroundStyle(A.text)
                                    Text(item.computedSubtitle)
                                        .font(.system(size: 12.5))
                                        .foregroundStyle(A.muted)
                                }
                                Spacer()
                                if item.primaryTotpUri != nil {
                                    Text("2FA")
                                        .font(A.mono(10, weight: .semibold))
                                        .foregroundStyle(A.accent)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(A.accent.opacity(0.14), in: Capsule())
                                }
                            }
                        }
                        .listRowBackground(A.island)
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                }
            }
            .navigationTitle(requestedDomain.map { "Axion · \($0)" } ?? "Axion Passwords")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $query, prompt: "Search Axion logins…")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                        .foregroundStyle(A.accent)
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}
