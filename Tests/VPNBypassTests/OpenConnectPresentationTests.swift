import Foundation
import XCTest
@testable import VPNBypassCore

@MainActor
final class OpenConnectPresentationTests: XCTestCase {
    func testConnectedDegradedPresentationKeepsVPNUpAndExplainsRouting() {
        let presentation = OpenConnectPresentation.make(
            state: .connectedDegraded(
                sessionID: "session-1",
                failedDestinations: ["22.50.0.0/16"]
            ),
            credentialPresent: true,
            lastSanitizedMessage: "One Direct route needs repair"
        )

        XCTAssertEqual(presentation.titleKey, "OpenConnect Connected")
        XCTAssertEqual(presentation.tone, .warning)
        XCTAssertEqual(presentation.primaryAction, .disconnect)
        XCTAssertTrue(presentation.detail.contains("1"))
        XCTAssertTrue(presentation.detail.contains("One Direct route needs repair"))
    }

    func testActionRequiredPresentationOffersConnectAfterCorrection() {
        let presentation = OpenConnectPresentation.make(
            state: .authenticationFailed,
            credentialPresent: true,
            lastSanitizedMessage: "Authentication rejected"
        )

        XCTAssertEqual(presentation.tone, .error)
        XCTAssertEqual(presentation.primaryAction, .connect)
        XCTAssertTrue(presentation.detail.contains("Authentication rejected"))
    }

    func testPresentationCoversPrimaryStates() {
        XCTAssertEqual(
            OpenConnectPresentation.make(
                state: .disabled,
                credentialPresent: false,
                lastSanitizedMessage: nil
            ).primaryAction,
            .none
        )
        XCTAssertEqual(
            OpenConnectPresentation.make(
                state: .needsConfiguration,
                credentialPresent: false,
                lastSanitizedMessage: nil
            ).primaryAction,
            .connect
        )
        XCTAssertEqual(
            OpenConnectPresentation.make(
                state: .needsCredential,
                credentialPresent: false,
                lastSanitizedMessage: nil
            ).tone,
            .error
        )
        XCTAssertTrue(
            OpenConnectPresentation.make(
                state: .waitingForNetwork,
                credentialPresent: true,
                lastSanitizedMessage: nil
            ).showsProgress
        )
        XCTAssertTrue(
            OpenConnectPresentation.make(
                state: .disconnectingConflictingVPN,
                credentialPresent: true,
                lastSanitizedMessage: nil
            ).showsProgress
        )
        XCTAssertTrue(
            OpenConnectPresentation.make(
                state: .connecting(attempt: 4),
                credentialPresent: true,
                lastSanitizedMessage: nil
            ).showsProgress
        )
        XCTAssertEqual(
            OpenConnectPresentation.make(
                state: .connected(sessionID: "session-1"),
                credentialPresent: true,
                lastSanitizedMessage: nil
            ).tone,
            .success
        )
        XCTAssertTrue(
            OpenConnectPresentation.make(
                state: .reconnecting(attempt: 2, delay: 5),
                credentialPresent: true,
                lastSanitizedMessage: nil
            ).detail.contains("5")
        )
        XCTAssertEqual(
            OpenConnectPresentation.make(
                state: .stopping(manual: true),
                credentialPresent: true,
                lastSanitizedMessage: nil
            ).primaryAction,
            .none
        )
        XCTAssertEqual(
            OpenConnectPresentation.make(
                state: .runtimeFailed(.conflictingVPN),
                credentialPresent: true,
                lastSanitizedMessage: "Cisco did not disconnect"
            ).primaryAction,
            .connect
        )
        XCTAssertEqual(
            OpenConnectPresentation.make(
                state: .disconnected(manualSuppression: true),
                credentialPresent: true,
                lastSanitizedMessage: nil
            ).primaryAction,
            .connect
        )
    }

    func testConfigExportAndDiagnosticsNeverContainPasswordDraft() throws {
        let draft = "ui-only-password-marker"
        let viewModel = OpenConnectSettingsViewModel.fixture(passwordDraft: draft)

        XCTAssertFalse(try viewModel.exportedProfileJSON().contains(draft))
        XCTAssertFalse(viewModel.diagnosticsText.contains(draft))
    }

    func testEnablingAutoConnectRequiresLoginItemRegistration() async {
        let loginItem = FakeLoginItemRegistration(result: .success)
        let viewModel = OpenConnectSettingsViewModel.fixture(loginItem: loginItem)

        await viewModel.setAutoConnectAtLogin(true)

        XCTAssertEqual(loginItem.enableCallCount, 1)
        XCTAssertTrue(viewModel.profile.autoConnectAtLogin)
    }

    func testRejectedLoginItemRegistrationLeavesAutoConnectOff() async {
        let loginItem = FakeLoginItemRegistration(result: .failure("blocked"))
        let viewModel = OpenConnectSettingsViewModel.fixture(loginItem: loginItem)

        await viewModel.setAutoConnectAtLogin(true)

        XCTAssertFalse(viewModel.profile.autoConnectAtLogin)
        XCTAssertEqual(viewModel.prerequisiteMessage, "blocked")
    }

    func testImportedProfileGetsNewIdentityAndNeedsCredentialAndPinConfirmation() async throws {
        let pin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        let imported = OpenConnectProfile.fixture(
            id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
            serverCertificatePin: pin,
            confirmedServerCertificatePin: pin
        )
        let viewModel = OpenConnectSettingsViewModel.fixture()

        try await viewModel.importProfile(imported)

        XCTAssertNotEqual(viewModel.profile.id, imported.id)
        XCTAssertNil(viewModel.profile.confirmedServerCertificatePin)
        XCTAssertFalse(viewModel.credentialPresent)
    }

    func testDeletingProfileDeletesItsKeychainItem() async throws {
        let credentials = InMemoryOpenConnectCredentialStore.seededFixture
        let viewModel = OpenConnectSettingsViewModel.fixture(credentials: credentials)
        let deletedID = viewModel.profile.id

        try await viewModel.deleteProfile()

        XCTAssertFalse(try credentials.contains(for: deletedID))
        XCTAssertNil(viewModel.profileStore.profile)
    }
}

private extension OpenConnectProfile {
    static func fixture(
        id: UUID = UUID(uuidString: "11111111-1111-1111-1111-111111111111")!,
        serverCertificatePin: String? = nil,
        confirmedServerCertificatePin: String? = nil
    ) -> OpenConnectProfile {
        OpenConnectProfile(
            id: id,
            displayName: "Work VPN",
            serverURL: "https://vpn.example.com",
            username: "andy",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: serverCertificatePin,
            confirmedServerCertificatePin: confirmedServerCertificatePin,
            autoConnectAtLogin: false,
            autoReconnect: true,
            enabled: true
        )
    }
}

@MainActor
private extension OpenConnectSettingsViewModel {
    static func fixture(
        passwordDraft: String = "",
        credentials: InMemoryOpenConnectCredentialStore = InMemoryOpenConnectCredentialStore(),
        loginItem: FakeLoginItemRegistration? = nil
    ) -> OpenConnectSettingsViewModel {
        let profile = OpenConnectProfile.fixture()
        credentials.seed(Data("existing-password".utf8), for: profile.id)
        let store = InMemoryOpenConnectProfileStore(profile: profile)
        return OpenConnectSettingsViewModel(
            profileStore: store,
            credentialStore: credentials,
            loginItem: loginItem ?? FakeLoginItemRegistration(result: .success),
            passwordDraft: passwordDraft
        )
    }
}

@MainActor
private final class InMemoryOpenConnectProfileStore: OpenConnectProfileStoring {
    var profile: OpenConnectProfile?
    private(set) var saveCount = 0

    init(profile: OpenConnectProfile?) {
        self.profile = profile
    }

    func saveOpenConnectProfile(_ profile: OpenConnectProfile?) {
        self.profile = profile
        saveCount += 1
    }
}

private final class InMemoryOpenConnectCredentialStore: OpenConnectCredentialStoring {
    static var seededFixture: InMemoryOpenConnectCredentialStore {
        InMemoryOpenConnectCredentialStore()
    }

    private var storage: [UUID: Data] = [:]

    func seed(_ data: Data, for profileID: UUID) {
        storage[profileID] = data
    }

    func save(_ credential: Data, for profileID: UUID) throws {
        storage[profileID] = credential
    }

    func read(for profileID: UUID) throws -> Data? {
        storage[profileID]
    }

    func contains(for profileID: UUID) throws -> Bool {
        storage[profileID] != nil
    }

    func delete(for profileID: UUID) throws {
        storage.removeValue(forKey: profileID)
    }
}

@MainActor
private final class FakeLoginItemRegistration: OpenConnectLoginItemRegistering {
    private let result: OpenConnectLoginItemRegistrationResult
    private(set) var enableCallCount = 0

    init(result: OpenConnectLoginItemRegistrationResult) {
        self.result = result
    }

    func registerLoginItemForOpenConnect() async -> OpenConnectLoginItemRegistrationResult {
        enableCallCount += 1
        return result
    }
}
