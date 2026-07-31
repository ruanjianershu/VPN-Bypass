import XCTest
@testable import VPNBypassCore

final class SensitiveCallerPolicyTests: XCTestCase {
    func testSensitiveRuntimeOperationRequiresAuditTokenAndPinnedHash() {
        XCTAssertFalse(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
            auditTokenPresent: false,
            cdhashMatched: true
        ))
        XCTAssertFalse(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
            auditTokenPresent: true,
            cdhashMatched: false
        ))
        XCTAssertTrue(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
            auditTokenPresent: true,
            cdhashMatched: true
        ))
    }

    func testPIDFallbackContextCannotBeSensitive() {
        let context = HelperAuthPolicy.VerifiedCallerContext(
            authorization: .pinnedPIDFallback,
            signingIdentifier: HelperConstants.appSigningIdentifier,
            cdhash: Data(repeating: 0, count: 20),
            appBundleURL: nil
        )
        XCTAssertNotEqual(context.authorization, .pinnedAuditToken)
        XCTAssertNil(context.appBundleURL)
    }
}
