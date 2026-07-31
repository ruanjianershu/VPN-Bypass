import XCTest
@testable import VPNBypassCore

final class SuffixRouteOwnershipTests: XCTestCase {
    private let directGateway = "192.168.1.1"
    private let vpnGateway = "10.0.0.1"
    private let ownerToken = "12345678-1234-1234-1234-123456789abc"

    func testExactDestinationWithSameGatewayIsBorrowed() {
        XCTAssertEqual(
            SuffixRouteOwnership.disposition(
                existingGateway: "192.168.1.1",
                desiredGateway: "192.168.1.1"
            ),
            .borrowed
        )
    }

    func testExactDestinationWithDifferentGatewayConflictsWithoutReplacement() {
        XCTAssertEqual(
            SuffixRouteOwnership.disposition(
                existingGateway: "10.0.0.1",
                desiredGateway: "192.168.1.1"
            ),
            .conflict
        )
    }

    func testExactInterfaceRouteWithSameInterfaceIsBorrowed() {
        XCTAssertEqual(
            SuffixRouteOwnership.disposition(
                existingGateway: "iface:utun4",
                desiredGateway: "iface:utun4"
            ),
            .borrowed
        )
    }

    func testNoExactDestinationCanBeInstalledAndOwned() {
        XCTAssertNil(
            SuffixRouteOwnership.disposition(
                existingGateway: nil,
                desiredGateway: "192.168.1.1"
            )
        )
    }

    func testAddRaceOnlyBorrowsWhenTheNewExactRouteUsesTheDesiredGateway() {
        XCTAssertEqual(
            SuffixRouteOwnership.afterAddFailure(
                existingGateway: "192.168.1.1",
                desiredGateway: "192.168.1.1"
            ),
            .borrowed
        )
        XCTAssertEqual(
            SuffixRouteOwnership.afterAddFailure(
                existingGateway: "10.0.0.1",
                desiredGateway: "192.168.1.1"
            ),
            .conflict
        )
        XCTAssertEqual(
            SuffixRouteOwnership.afterAddFailure(
                existingGateway: nil,
                desiredGateway: "192.168.1.1"
            ),
            .conflict
        )
    }

    func testReleaseRequiresSessionOwnershipAndAnUnchangedGateway() {
        XCTAssertTrue(SuffixRouteOwnership.canRelease(
            ownedGateway: "192.168.1.1",
            expectedGateway: "192.168.1.1",
            currentGateway: "192.168.1.1"
        ))
        XCTAssertFalse(SuffixRouteOwnership.canRelease(
            ownedGateway: "192.168.1.1",
            expectedGateway: "192.168.1.1",
            currentGateway: "10.0.0.1"
        ))
    }

    func testGenericAddSameGatewayInvalidatesSuffixOwnershipAndMakesOldReleaseANoOp() {
        let original = SuffixRouteOwner(gateway: directGateway, ownerToken: ownerToken)
        let afterGenericAdd = SuffixRouteOwnership.ownerAfterGenericMutation(original)

        XCTAssertNil(afterGenericAdd)
        XCTAssertFalse(SuffixRouteOwnership.canRelease(
            owner: afterGenericAdd,
            expectedGateway: directGateway,
            expectedOwnerToken: ownerToken,
            currentGateway: directGateway
        ))
    }

    func testGenericAddDifferentGatewayMakesNextSuffixPrepareConflict() {
        let original = SuffixRouteOwner(gateway: directGateway, ownerToken: ownerToken)
        let afterGenericAdd = SuffixRouteOwnership.ownerAfterGenericMutation(original)

        XCTAssertEqual(
            SuffixRouteOwnership.prepareDisposition(
                owner: afterGenericAdd,
                currentGateway: vpnGateway,
                desiredGateway: directGateway,
                ownerToken: ownerToken
            ),
            .conflict
        )
    }

    func testGenericRemoveRequiresSuffixPrepareToInstallAgain() {
        let original = SuffixRouteOwner(gateway: directGateway, ownerToken: ownerToken)
        let afterGenericRemove = SuffixRouteOwnership.ownerAfterGenericMutation(original)

        XCTAssertNil(SuffixRouteOwnership.prepareDisposition(
            owner: afterGenericRemove,
            currentGateway: nil,
            desiredGateway: directGateway,
            ownerToken: ownerToken
        ))
    }

    func testBatchGenericMutationsUseTheSameInvalidationPolicy() {
        let original = SuffixRouteOwner(gateway: directGateway, ownerToken: ownerToken)
        let afterBatchAdd = SuffixRouteOwnership.ownerAfterGenericMutation(original)
        let afterBatchRemove = SuffixRouteOwnership.ownerAfterGenericMutation(original)

        XCTAssertNil(afterBatchAdd)
        XCTAssertNil(afterBatchRemove)
    }

    func testExactHostRouteParserRejectsDefaultAndWiderRoutes() {
        XCTAssertEqual(
            SuffixRouteOwnership.exactGateway(
                destination: "198.51.100.9",
                desiredGateway: "192.168.1.1",
                routeGetOutput: "destination: 198.51.100.9\ngateway: 192.168.1.1\ninterface: en0\n"
            ),
            "192.168.1.1"
        )
        XCTAssertNil(SuffixRouteOwnership.exactGateway(
            destination: "198.51.100.9",
            desiredGateway: "192.168.1.1",
            routeGetOutput: "destination: default\ngateway: 192.168.1.1\n"
        ))
        XCTAssertNil(SuffixRouteOwnership.exactGateway(
            destination: "198.51.100.9",
            desiredGateway: "192.168.1.1",
            routeGetOutput: "destination: 198.51.100.0/24\ngateway: 192.168.1.1\n"
        ))
    }
}
