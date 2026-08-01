import XCTest
@testable import VPNBypassCore

final class OpenConnectLeaseRecoveryTests: XCTestCase {
    func testLeaseExpiryPlansOwnedButNotBorrowedRouteCleanup() {
        let journal = ManagedSessionJournalModel.fixture(
            owned: [.route("22.50.0.0/16")],
            borrowed: [.route("172.16.40.0/21")]
        )

        let plan = ManagedSessionCleanupPlanner.makePlan(
            journal: journal,
            observedSystemState: .exactFixture
        )

        XCTAssertEqual(plan.routesToDelete, [.route("22.50.0.0/16")])
        XCTAssertFalse(plan.routesToDelete.contains(.route("172.16.40.0/21")))
    }

    func testResolverCleanupAlsoSkipsBorrowedResources() {
        let journal = ManagedSessionJournalModel.fixture(
            owned: [.resolver("vpn-bypass-example.test")],
            borrowed: [.resolver("vpn-bypass-shared.test")]
        )

        let plan = ManagedSessionCleanupPlanner.makePlan(
            journal: journal,
            observedSystemState: .exactFixture
        )

        XCTAssertEqual(plan.resolversToDelete, [.resolver("vpn-bypass-example.test")])
        XCTAssertFalse(plan.resolversToDelete.contains(.resolver("vpn-bypass-shared.test")))
    }

    func testCleanupPlannerIsIdempotentWhenOwnedResourcesAreAlreadyGone() {
        let journal = ManagedSessionJournalModel.fixture(
            owned: [.route("22.50.0.0/16"), .resolver("vpn-bypass-example.test")],
            borrowed: []
        )

        let plan = ManagedSessionCleanupPlanner.makePlan(
            journal: journal,
            observedSystemState: .empty
        )

        XCTAssertTrue(plan.routesToDelete.isEmpty)
        XCTAssertTrue(plan.resolversToDelete.isEmpty)
    }
}

private extension ManagedSessionJournalModel {
    static func fixture(
        owned: Set<ManagedSessionResource>,
        borrowed: Set<ManagedSessionResource>
    ) -> ManagedSessionJournalModel {
        ManagedSessionJournalModel(ownedResources: owned, borrowedResources: borrowed)
    }
}

private extension ManagedSessionObservedSystemState {
    static var exactFixture: Self {
        Self(resources: [
            .route("22.50.0.0/16"),
            .route("172.16.40.0/21"),
            .resolver("vpn-bypass-example.test"),
            .resolver("vpn-bypass-shared.test")
        ])
    }
}
