import Combine
import Foundation

enum OpenConnectPresentationTone: Equatable, Sendable {
    case neutral
    case progress
    case success
    case warning
    case error
}

enum OpenConnectPrimaryAction: Equatable, Sendable {
    case none
    case connect
    case disconnect
}

struct OpenConnectPresentation: Equatable, Sendable {
    let titleKey: String
    let detail: String
    let tone: OpenConnectPresentationTone
    let primaryAction: OpenConnectPrimaryAction
    let showsProgress: Bool

    static func make(
        state: OpenConnectConnectionState,
        credentialPresent: Bool,
        lastSanitizedMessage: String?
    ) -> OpenConnectPresentation {
        let sanitizedMessage = lastSanitizedMessage?.trimmingCharacters(in: .whitespacesAndNewlines)
        let messageSuffix = sanitizedMessage.map { " \($0)" } ?? ""

        switch state {
        case .disabled:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Disabled",
                detail: "Managed OpenConnect is off. Enable it after saving a server, username, and password.",
                tone: .neutral,
                primaryAction: .none,
                showsProgress: false
            )
        case .needsConfiguration:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Needs Setup",
                detail: "Add the VPN server and username before connecting.",
                tone: .error,
                primaryAction: .connect,
                showsProgress: false
            )
        case .needsCredential:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Needs Password",
                detail: "Save the VPN password in Keychain before connecting.",
                tone: .error,
                primaryAction: .connect,
                showsProgress: false
            )
        case .disconnected(let manualSuppression):
            let detail = manualSuppression
                ? "Disconnected manually. Auto-reconnect is suppressed until you connect again."
                : credentialPresent
                    ? "Ready to connect with the saved Keychain password."
                    : "Disconnected. Save a password before connecting."
            return OpenConnectPresentation(
                titleKey: "OpenConnect Disconnected",
                detail: detail,
                tone: .neutral,
                primaryAction: .connect,
                showsProgress: false
            )
        case .waitingForNetwork:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Waiting",
                detail: "Waiting for a physical network before starting the tunnel.",
                tone: .progress,
                primaryAction: .none,
                showsProgress: true
            )
        case .disconnectingConflictingVPN:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Preparing",
                detail: "Disconnecting Cisco Secure Client before starting managed OpenConnect.",
                tone: .progress,
                primaryAction: .none,
                showsProgress: true
            )
        case .connecting(let attempt):
            return OpenConnectPresentation(
                titleKey: "OpenConnect Connecting",
                detail: "Starting managed tunnel, attempt \(attempt).",
                tone: .progress,
                primaryAction: .none,
                showsProgress: true
            )
        case .connected:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Connected",
                detail: "Tunnel is up and Direct routes are healthy.\(messageSuffix)",
                tone: .success,
                primaryAction: .disconnect,
                showsProgress: false
            )
        case .connectedDegraded(_, let failedDestinations):
            let noun = failedDestinations.count == 1 ? "route" : "routes"
            return OpenConnectPresentation(
                titleKey: "OpenConnect Connected",
                detail: "Tunnel is up, but \(failedDestinations.count) Direct \(noun) need repair.\(messageSuffix)",
                tone: .warning,
                primaryAction: .disconnect,
                showsProgress: false
            )
        case .reconnecting(_, let delay):
            return OpenConnectPresentation(
                titleKey: "OpenConnect Reconnecting",
                detail: "Tunnel was lost. Retrying in \(Int(delay)) seconds.",
                tone: .progress,
                primaryAction: .none,
                showsProgress: true
            )
        case .stopping:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Stopping",
                detail: "Removing Direct routes before stopping the managed tunnel.",
                tone: .progress,
                primaryAction: .none,
                showsProgress: true
            )
        case .authenticationFailed:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Action Required",
                detail: "Authentication failed. Check the saved password and connect again.\(messageSuffix)",
                tone: .error,
                primaryAction: .connect,
                showsProgress: false
            )
        case .configurationFailed:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Action Required",
                detail: "Profile validation failed. Correct the server, username, or certificate pin.\(messageSuffix)",
                tone: .error,
                primaryAction: .connect,
                showsProgress: false
            )
        case .conflictFailed:
            return OpenConnectPresentation(
                titleKey: "OpenConnect Action Required",
                detail: "Cisco Secure Client did not fully disconnect. Disconnect it and try again.\(messageSuffix)",
                tone: .error,
                primaryAction: .connect,
                showsProgress: false
            )
        case .runtimeFailed(let failure):
            return OpenConnectPresentation(
                titleKey: "OpenConnect Action Required",
                detail: runtimeFailureDetail(failure) + messageSuffix,
                tone: .error,
                primaryAction: .connect,
                showsProgress: false
            )
        }
    }

    private static func runtimeFailureDetail(_ failure: OpenConnectFailure) -> String {
        switch failure {
        case .prerequisite:
            return "The OpenConnect runtime or helper is not ready."
        case .missingCredential:
            return "The Keychain password is missing."
        case .authenticationRejected:
            return "The VPN server rejected authentication."
        case .conflictingVPN:
            return "Another VPN client still owns the tunnel."
        case .transientNetwork:
            return "The physical network changed before the tunnel was ready."
        case .tunnelReadiness:
            return "The tunnel did not publish a usable interface and default route."
        case .routingDegraded:
            return "The tunnel is up, but one or more Direct routes failed."
        }
    }
}

enum OpenConnectLoginItemRegistrationResult: Equatable, Sendable {
    case success
    case failure(String)
}

@MainActor
protocol OpenConnectLoginItemRegistering: AnyObject {
    func registerLoginItemForOpenConnect() async -> OpenConnectLoginItemRegistrationResult
}

@MainActor
protocol OpenConnectProfileStoring: AnyObject {
    var profile: OpenConnectProfile? { get }
    func saveOpenConnectProfile(_ profile: OpenConnectProfile?)
}

@MainActor
final class OpenConnectSettingsViewModel: ObservableObject {
    let profileStore: OpenConnectProfileStoring

    @Published var profile: OpenConnectProfile
    @Published var passwordDraft: String
    @Published private(set) var credentialPresent: Bool
    @Published private(set) var prerequisiteMessage: String?
    @Published private(set) var validationMessage: String?

    private let credentialStore: OpenConnectCredentialStoring
    private weak var loginItem: OpenConnectLoginItemRegistering?

    convenience init() {
        self.init(
            profileStore: RouteManager.shared,
            credentialStore: OpenConnectCredentialStore(securityMode: .localClassicKeychain),
            loginItem: LaunchAtLoginManager.shared
        )
    }

    init(
        profileStore: OpenConnectProfileStoring,
        credentialStore: OpenConnectCredentialStoring,
        loginItem: OpenConnectLoginItemRegistering,
        passwordDraft: String = ""
    ) {
        self.profileStore = profileStore
        self.credentialStore = credentialStore
        self.loginItem = loginItem
        let initialProfile = profileStore.profile ?? OpenConnectProfile()
        self.profile = initialProfile
        self.passwordDraft = passwordDraft
        self.credentialPresent = (try? credentialStore.contains(for: initialProfile.id)) ?? false
    }

    var diagnosticsText: String {
        [
            "Managed OpenConnect diagnostics",
            "enabled=\(profile.enabled)",
            "server=\(profile.serverURL)",
            "username=\(profile.username)",
            "credentialPresent=\(credentialPresent)",
            prerequisiteMessage.map { "prerequisite=\($0)" }
        ]
        .compactMap { $0 }
        .joined(separator: "\n")
    }

    func exportedProfileJSON() throws -> String {
        var exportProfile = profile
        exportProfile.confirmedServerCertificatePin = nil
        let data = try JSONEncoder().encode(exportProfile)
        return String(data: data, encoding: .utf8) ?? ""
    }

    func reload() {
        profile = profileStore.profile ?? OpenConnectProfile()
        passwordDraft = ""
        credentialPresent = (try? credentialStore.contains(for: profile.id)) ?? false
    }

    func saveProfile() throws {
        validationMessage = nil
        if profile.enabled {
            do {
                _ = try profile.validated()
            } catch {
                validationMessage = "OpenConnect profile is incomplete or invalid."
                throw error
            }
        }
        profileStore.saveOpenConnectProfile(profile)
    }

    func setEnabled(_ enabled: Bool) {
        profile.enabled = enabled
        try? saveProfile()
    }

    func setAutoReconnect(_ enabled: Bool) {
        profile.autoReconnect = enabled
        try? saveProfile()
    }

    func setAutoConnectAtLogin(_ enabled: Bool) async {
        prerequisiteMessage = nil
        guard enabled else {
            profile.autoConnectAtLogin = false
            try? saveProfile()
            return
        }

        switch await loginItem?.registerLoginItemForOpenConnect() ?? .failure("Launch at Login is unavailable") {
        case .success:
            profile.autoConnectAtLogin = true
            try? saveProfile()
        case .failure(let message):
            profile.autoConnectAtLogin = false
            prerequisiteMessage = message
            try? saveProfile()
        }
    }

    func savePasswordDraft() throws {
        let data = Data(passwordDraft.utf8)
        try credentialStore.save(data, for: profile.id)
        passwordDraft = ""
        credentialPresent = true
    }

    func removePassword() throws {
        try credentialStore.delete(for: profile.id)
        passwordDraft = ""
        credentialPresent = false
    }

    func importProfile(_ imported: OpenConnectProfile) async throws {
        var localProfile = imported
        localProfile.id = UUID()
        localProfile.confirmedServerCertificatePin = nil
        profile = localProfile
        passwordDraft = ""
        credentialPresent = false
        profileStore.saveOpenConnectProfile(localProfile)
    }

    func deleteProfile() async throws {
        try credentialStore.delete(for: profile.id)
        profileStore.saveOpenConnectProfile(nil)
        profile = OpenConnectProfile()
        passwordDraft = ""
        credentialPresent = false
    }

    func confirmCertificatePin() {
        profile.confirmCurrentCertificatePin()
        try? saveProfile()
    }
}

extension RouteManager: OpenConnectProfileStoring {
    var profile: OpenConnectProfile? {
        config.openConnectProfile
    }

    func saveOpenConnectProfile(_ profile: OpenConnectProfile?) {
        config.openConnectProfile = profile
        saveConfig()
    }
}

extension LaunchAtLoginManager: OpenConnectLoginItemRegistering {
    func registerLoginItemForOpenConnect() async -> OpenConnectLoginItemRegistrationResult {
        enable()
        checkStatus()
        return isEnabled
            ? .success
            : .failure("macOS did not allow Launch at Login registration.")
    }
}
