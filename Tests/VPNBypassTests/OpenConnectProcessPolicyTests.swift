import XCTest
@testable import VPNBypassCore

final class OpenConnectProcessPolicyTests: XCTestCase {
    func testStopPolicyAllowsSignalsOnlyForExactManagedIdentity() {
        let expected = ManagedOpenConnectProcessIdentity.fixture
        XCTAssertTrue(ManagedProcessStopPolicy.maySignal(
            journaled: expected,
            observed: expected.observed()
        ))

        for observed in [
            expected.observed(pid: 9_999),
            expected.observed(processGroupID: 9_999),
            expected.observed(startTimeMicroseconds: 9_999),
            expected.observed(executableDevice: 9_999),
            expected.observed(executableInode: 9_999),
            expected.observed(executableSHA256: String(repeating: "f", count: 64))
        ] {
            XCTAssertFalse(
                ManagedProcessStopPolicy.maySignal(journaled: expected, observed: observed),
                "mismatched process identity must not be signalled: \(observed)"
            )
        }
    }

    func testStopEscalationTargetsOnlyTheManagedProcessGroup() {
        let plan = ManagedProcessStopPolicy.escalationPlan(processGroupID: 456)
        XCTAssertEqual(plan.map(\.signal), [.interrupt, .terminate, .kill])
        XCTAssertEqual(plan.map(\.waitSecondsAfterSignal), [3, 2, 0])
        XCTAssertTrue(plan.allSatisfy { $0.target == .processGroup(456) })
    }
}

private extension ManagedOpenConnectProcessIdentity {
    static var fixture: Self {
        Self(
            pid: 123,
            processGroupID: 456,
            startTimeMicroseconds: 1_234_567,
            executableDevice: 10,
            executableInode: 20,
            executableSHA256: String(repeating: "a", count: 64)
        )
    }

    func observed(
        pid: Int32? = nil,
        processGroupID: Int32? = nil,
        startTimeMicroseconds: UInt64? = nil,
        executableDevice: UInt64? = nil,
        executableInode: UInt64? = nil,
        executableSHA256: String? = nil
    ) -> ObservedOpenConnectProcessIdentity {
        ObservedOpenConnectProcessIdentity(
            pid: pid ?? self.pid,
            processGroupID: processGroupID ?? self.processGroupID,
            startTimeMicroseconds: startTimeMicroseconds ?? self.startTimeMicroseconds,
            executableDevice: executableDevice ?? self.executableDevice,
            executableInode: executableInode ?? self.executableInode,
            executableSHA256: executableSHA256 ?? self.executableSHA256
        )
    }
}
