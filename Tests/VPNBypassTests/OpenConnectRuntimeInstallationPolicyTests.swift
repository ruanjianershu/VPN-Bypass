import XCTest
@testable import VPNBypassCore

final class OpenConnectRuntimeInstallationPolicyTests: XCTestCase {
    func testOnlyIdleSessionAuthorizesReplacement() {
        XCTAssertNoThrow(try OpenConnectRuntimeInstallationPolicy(sessionState: .idle).authorizeReplacement())
        for state in [
            OpenConnectRuntimeInstallationPolicy.SessionState.liveSession,
            .stoppingSession,
            .recoverableJournalPresent
        ] {
            XCTAssertThrowsError(try OpenConnectRuntimeInstallationPolicy(sessionState: state).authorizeReplacement())
        }
    }
}
