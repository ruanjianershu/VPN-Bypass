import SwiftUI

struct OpenConnectSettingsTab: View {
    @EnvironmentObject private var openConnectController: OpenConnectController
    @StateObject private var viewModel = OpenConnectSettingsViewModel()
    @State private var saveError: String?

    private var presentation: OpenConnectPresentation {
        OpenConnectPresentation.make(
            state: openConnectController.state,
            credentialPresent: viewModel.credentialPresent || openConnectController.credentialPresent,
            lastSanitizedMessage: openConnectController.lastSanitizedMessage
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 20))
                        .foregroundStyle(Theme.blueGradient)
                    Text("OpenConnect")
                        .font(.system(size: 18, weight: .bold, design: .rounded))
                        .foregroundColor(.white)
                }

                Text("Use the bundled OpenConnect runtime instead of Cisco Secure Client, while VPN Bypass manages Direct routes.")
                    .font(.system(size: 13))
                    .foregroundColor(Theme.textSecondary)
            }

            statusCard
            profileCard
            passwordCard
            behaviorCard
            notesCard
        }
        .onAppear {
            viewModel.reload()
            openConnectController.refreshConfigurationStatus()
        }
    }

    private var statusCard: some View {
        SettingsCard(title: "Connection", icon: "network.badge.shield.half.filled", iconColor: toneColor) {
            HStack(spacing: 12) {
                Image(systemName: toneIcon)
                    .font(.system(size: 18))
                    .foregroundColor(toneColor)
                    .frame(width: 24)

                VStack(alignment: .leading, spacing: 3) {
                    Text(LocalizedStringKey(presentation.titleKey))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(.white)
                    Text(presentation.detail)
                        .font(.system(size: 11))
                        .foregroundColor(Theme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer()

                if presentation.showsProgress {
                    ProgressView()
                        .scaleEffect(0.7)
                        .progressViewStyle(CircularProgressViewStyle(tint: toneColor))
                } else if presentation.primaryAction == .connect {
                    Button("Connect") {
                        Task { await openConnectController.connect() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Theme.success)
                } else if presentation.primaryAction == .disconnect {
                    Button("Disconnect") {
                        Task { await openConnectController.disconnect() }
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
    }

    private var profileCard: some View {
        SettingsCard(title: "Profile", icon: "person.crop.circle.badge.checkmark", iconColor: Theme.success) {
            SettingsToggleRow(
                icon: "power.circle.fill",
                title: "Enable Managed OpenConnect",
                subtitle: "VPN Bypass will own the OpenConnect tunnel lifecycle",
                isOn: Binding(
                    get: { viewModel.profile.enabled },
                    set: {
                        viewModel.setEnabled($0)
                        openConnectController.refreshConfigurationStatus()
                    }
                )
            )

            Divider().background(Theme.divider)

            VStack(alignment: .leading, spacing: 8) {
                labeledTextField("Display Name", text: Binding(
                    get: { viewModel.profile.displayName },
                    set: { viewModel.profile.displayName = $0; persistProfile() }
                ))
                labeledTextField("Server URL", text: Binding(
                    get: { viewModel.profile.serverURL },
                    set: { viewModel.profile.serverURL = $0; persistProfile() }
                ), monospaced: true)
                labeledTextField("Username", text: Binding(
                    get: { viewModel.profile.username },
                    set: { viewModel.profile.username = $0; persistProfile() }
                ))
            }

            Divider().background(Theme.divider)

            VStack(alignment: .leading, spacing: 8) {
                Text("Compatibility Preset")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(Theme.textSecondary)

                Picker("Compatibility Preset", selection: Binding(
                    get: { viewModel.profile.compatibilityPreset },
                    set: { viewModel.profile.compatibilityPreset = $0; persistProfile() }
                )) {
                    Text("Cisco Secure Client 5 / macOS").tag(OpenConnectCompatibilityPreset.ciscoSecureClient5Mac)
                }
                .pickerStyle(.menu)
                .labelsHidden()
            }

            labeledTextField("Server Certificate Pin (optional)", text: Binding(
                get: { viewModel.profile.serverCertificatePin ?? "" },
                set: {
                    viewModel.profile.serverCertificatePin = $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0
                    viewModel.profile.confirmedServerCertificatePin = nil
                    persistProfile()
                }
            ), monospaced: true)

            if viewModel.profile.serverCertificatePin != nil,
               viewModel.profile.serverCertificatePin != viewModel.profile.confirmedServerCertificatePin {
                Button("Confirm exact certificate pin") {
                    viewModel.confirmCertificatePin()
                    openConnectController.refreshConfigurationStatus()
                }
                .buttonStyle(.bordered)
            }

            if let validation = viewModel.validationMessage ?? saveError {
                Text(validation)
                    .font(.system(size: 11))
                    .foregroundColor(Theme.warning)
            }
        }
    }

    private var passwordCard: some View {
        SettingsCard(title: "Password", icon: "key.fill", iconColor: Theme.warning) {
            HStack {
                StatusRow(
                    label: "Keychain Password",
                    value: viewModel.credentialPresent ? "Saved" : "Missing",
                    valueColor: viewModel.credentialPresent ? Theme.success : Theme.error,
                    showDot: true
                )
            }

            SecureField("VPN password", text: $viewModel.passwordDraft)
                .textFieldStyle(.plain)
                .font(.system(size: 12))
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(Theme.bgInputAlt)
                .cornerRadius(6)

            HStack(spacing: 8) {
                Button(viewModel.credentialPresent ? "Replace Password" : "Save Password") {
                    do {
                        try viewModel.savePasswordDraft()
                        saveError = nil
                        openConnectController.refreshConfigurationStatus()
                    } catch {
                        saveError = String(describing: error)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(Theme.success)
                .disabled(viewModel.passwordDraft.isEmpty)

                Button("Remove Password") {
                    do {
                        try viewModel.removePassword()
                        saveError = nil
                        openConnectController.refreshConfigurationStatus()
                    } catch {
                        saveError = String(describing: error)
                    }
                }
                .buttonStyle(.bordered)
                .disabled(!viewModel.credentialPresent)
            }

            Text("The password stays in Keychain. It is never exported or shown in diagnostics.")
                .font(.system(size: 11))
                .foregroundColor(Theme.textSecondary)
        }
    }

    private var behaviorCard: some View {
        SettingsCard(title: "Behavior", icon: "bolt.fill", iconColor: Theme.cyan) {
            SettingsToggleRow(
                icon: "login",
                title: "Auto-connect at Login",
                subtitle: "Also keeps VPN Bypass registered as a macOS login item",
                isOn: Binding(
                    get: { viewModel.profile.autoConnectAtLogin },
                    set: { enabled in
                        Task { await viewModel.setAutoConnectAtLogin(enabled) }
                    }
                )
            )

            if let message = viewModel.prerequisiteMessage {
                Text(message)
                    .font(.system(size: 11))
                    .foregroundColor(Theme.warning)
            }

            Divider().background(Theme.divider)

            SettingsToggleRow(
                icon: "arrow.clockwise.circle.fill",
                title: "Auto-reconnect",
                subtitle: "Retry transient tunnel loss with backoff",
                isOn: Binding(
                    get: { viewModel.profile.autoReconnect },
                    set: { viewModel.setAutoReconnect($0) }
                )
            )
        }
    }

    private var notesCard: some View {
        SettingsCard(title: "Routing Notes", icon: "info.circle.fill", iconColor: Theme.purple) {
            Text("Direct suffix routing is IPv4-only; disable browser/application Secure DNS or DoH for these rules.")
                .font(.system(size: 11))
                .foregroundColor(Theme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var toneColor: Color {
        switch presentation.tone {
        case .neutral: return Theme.textSecondary
        case .progress: return Theme.cyan
        case .success: return Theme.success
        case .warning: return Theme.warning
        case .error: return Theme.error
        }
    }

    private var toneIcon: String {
        switch presentation.tone {
        case .neutral: return "shield"
        case .progress: return "arrow.triangle.2.circlepath"
        case .success: return "checkmark.shield.fill"
        case .warning: return "exclamationmark.shield.fill"
        case .error: return "xmark.shield.fill"
        }
    }

    private func labeledTextField(
        _ title: LocalizedStringKey,
        text: Binding<String>,
        monospaced: Bool = false
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(Theme.textSecondary)
            TextField(title, text: text)
                .textFieldStyle(.plain)
                .font(monospaced ? .system(size: 12, design: .monospaced) : .system(size: 12))
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(Theme.bgInputAlt)
                .cornerRadius(6)
        }
    }

    private func persistProfile() {
        do {
            try viewModel.saveProfile()
            saveError = nil
            openConnectController.refreshConfigurationStatus()
        } catch {
            saveError = String(describing: error)
        }
    }
}

struct ManagedOpenConnectMenuCard: View {
    @EnvironmentObject private var openConnectController: OpenConnectController

    private var presentation: OpenConnectPresentation {
        OpenConnectPresentation.make(
            state: openConnectController.state,
            credentialPresent: openConnectController.credentialPresent,
            lastSanitizedMessage: openConnectController.lastSanitizedMessage
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: iconName)
                    .foregroundColor(toneColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text(LocalizedStringKey(presentation.titleKey))
                        .font(.system(size: 12, weight: .semibold))
                    Text(presentation.detail)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()

                if presentation.showsProgress {
                    ProgressView()
                        .scaleEffect(0.55)
                } else if presentation.primaryAction == .connect {
                    Button("Connect") {
                        Task { await openConnectController.connect() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .tint(Theme.success)
                } else if presentation.primaryAction == .disconnect {
                    Button("Disconnect") {
                        Task { await openConnectController.disconnect() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.08))
        .cornerRadius(8)
    }

    private var toneColor: Color {
        switch presentation.tone {
        case .neutral: return Theme.textSecondary
        case .progress: return Theme.cyan
        case .success: return Theme.success
        case .warning: return Theme.warning
        case .error: return Theme.error
        }
    }

    private var iconName: String {
        switch presentation.tone {
        case .neutral: return "lock.shield"
        case .progress: return "arrow.triangle.2.circlepath"
        case .success: return "checkmark.shield.fill"
        case .warning: return "exclamationmark.shield.fill"
        case .error: return "xmark.shield.fill"
        }
    }
}
