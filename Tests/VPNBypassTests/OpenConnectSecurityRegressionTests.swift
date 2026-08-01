import XCTest
@testable import VPNBypassCore

final class OpenConnectSecurityRegressionTests: XCTestCase {
    func testSensitiveRPCRejectsMissingAuditTokenEvenWithMatchingCDHash() {
        XCTAssertFalse(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
            auditTokenPresent: false,
            cdhashMatched: true
        ))
    }

    func testStalePIDIdentityNeverReceivesSignal() {
        XCTAssertFalse(
            ManagedProcessStopPolicy.maySignal(
                journaled: .fixture(pid: 4321),
                observed: .differentProcess
            )
        )
    }
}

private extension ManagedOpenConnectProcessIdentity {
    static func fixture(pid: Int32) -> Self {
        Self(
            pid: pid,
            processGroupID: 9876,
            startTimeMicroseconds: 12_345,
            executableDevice: 10,
            executableInode: 20,
            executableSHA256: String(repeating: "a", count: 64)
        )
    }
}

private extension ObservedOpenConnectProcessIdentity {
    static var differentProcess: Self {
        Self(
            pid: 4321,
            processGroupID: 9876,
            startTimeMicroseconds: 99_999,
            executableDevice: 10,
            executableInode: 20,
            executableSHA256: String(repeating: "a", count: 64)
        )
    }
}
