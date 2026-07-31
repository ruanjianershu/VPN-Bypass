import XCTest
@testable import VPNBypassCore

final class OpenConnectRetryPolicyTests: XCTestCase {
    func testRetryScheduleCapsAtSixtySeconds() {
        XCTAssertEqual(
            (0..<8).map { OpenConnectRetryPolicy.delay(forAttempt: $0) },
            [2, 5, 10, 30, 60, 60, 60, 60]
        )
    }

    func testNegativeRetryAttemptUsesFirstDelay() {
        XCTAssertEqual(OpenConnectRetryPolicy.delay(forAttempt: -1), 2)
        XCTAssertEqual(OpenConnectRetryPolicy.delay(forAttempt: Int.min), 2)
    }

    func testOnlyTransientAndTunnelReadinessFailuresAreRetryable() {
        let retryable: [OpenConnectFailure] = [
            .transientNetwork,
            .tunnelReadiness
        ]
        let permanent: [OpenConnectFailure] = [
            .prerequisite,
            .missingCredential,
            .authenticationRejected,
            .conflictingVPN,
            .routingDegraded
        ]

        XCTAssertTrue(retryable.allSatisfy(\.isRetryable))
        XCTAssertTrue(permanent.allSatisfy { !$0.isRetryable })
    }
}
