import XCTest
@testable import VPNBypassCore

final class ResolverFilePlannerTests: XCTestCase {
    func testPlansNormalizedWritesAndSkipsUnchangedFiles() {
        let content = ResolverFilePlanner.content(port: 53_535)
        let existing = [
            "example.com": content,
            "unrelated": "nameserver 10.0.0.1\n"
        ]

        let plan = ResolverFilePlanner.plan(
            suffixes: ["*.Example.COM", "*.cn"],
            port: 53_535,
            existingFiles: existing
        )

        XCTAssertEqual(plan.writes, ["cn": ResolverFilePlanner.content(port: 53_535)])
        XCTAssertTrue(plan.removals.isEmpty)
    }

    func testRemovesOnlyStaleMarkerOwnedFiles() {
        let owned = ResolverFilePlanner.content(port: 53_535)
        let existing = [
            "stale.example": owned,
            "foreign.example": "nameserver 10.0.0.1\n",
            "marker-in-body.example": "nameserver 10.0.0.1\n\(HelperConstants.resolverMarker)\n"
        ]

        let plan = ResolverFilePlanner.plan(
            suffixes: [],
            port: 53_535,
            existingFiles: existing
        )

        XCTAssertEqual(plan.removals, ["stale.example"])
        XCTAssertTrue(plan.writes.isEmpty)
    }

    func testRejectsUnsafeSuffixesAndPorts() {
        XCTAssertNil(ResolverFilePlanner.planIfValid(
            suffixes: ["../resolver"],
            port: 53_535,
            existingFiles: [:]
        ))
        XCTAssertNil(ResolverFilePlanner.planIfValid(
            suffixes: ["example.com"],
            port: 53,
            existingFiles: [:]
        ))
    }

    func testHelperPolicyMatchesPlannerValidation() {
        XCTAssertTrue(ResolverFilePolicy.isValidSuffix("example.com"))
        XCTAssertTrue(ResolverFilePolicy.isValidSuffix("cn"))
        XCTAssertFalse(ResolverFilePolicy.isValidSuffix("../example.com"))
        XCTAssertFalse(ResolverFilePolicy.isValidSuffix("*.example.com"))
        XCTAssertFalse(ResolverFilePolicy.isValidSuffix("192.168.1.1"))
        XCTAssertTrue(ResolverFilePolicy.isAllowedPort(53_535))
        XCTAssertFalse(ResolverFilePolicy.isAllowedPort(53))
    }
}
