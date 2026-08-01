import XCTest
@testable import VPNBypassCore

@MainActor
final class SplitRouteSessionControllerTests: XCTestCase {
    func testPartialRouteFailureReturnsDegradedWithoutStoppingTunnel() async {
        let routes = FakeManagedSplitRouteApplier(
            applyResult: SplitRouteApplyReport(
                installedDestinations: ["22.50.0.0/16"],
                failedDestinations: ["203.0.113.8"],
                scopedDNSSuffixes: ["example.cn"],
                scopedDNSError: nil,
                serverRouteRecursive: false
            )
        )
        let controller = SplitRouteSessionController(routes: routes)

        let result = await controller.activate(
            sessionID: "s1",
            expectedVPNInterface: "utun9",
            serverIPs: ["198.51.100.10"]
        )

        XCTAssertEqual(result.health, .degraded)
        XCTAssertEqual(result.failedDestinations, ["203.0.113.8"])
        XCTAssertEqual(result.installedDestinations, ["22.50.0.0/16"])
        XCTAssertTrue(routes.deactivateCalls.isEmpty)
    }

    func testRecursiveVPNServerRouteIsFatal() async {
        let routes = FakeManagedSplitRouteApplier(
            applyResult: SplitRouteApplyReport(
                installedDestinations: [],
                failedDestinations: [],
                scopedDNSSuffixes: [],
                scopedDNSError: nil,
                serverRouteRecursive: true
            )
        )
        let controller = SplitRouteSessionController(routes: routes)

        let result = await controller.activate(
            sessionID: "s1",
            expectedVPNInterface: "utun9",
            serverIPs: ["198.51.100.10"]
        )

        XCTAssertEqual(result.health, .fatal)
        XCTAssertTrue(result.serverRouteRecursive)
    }

    func testScopedDNSErrorIsDegraded() async {
        let routes = FakeManagedSplitRouteApplier(
            applyResult: SplitRouteApplyReport(
                installedDestinations: ["172.16.40.0/21"],
                failedDestinations: [],
                scopedDNSSuffixes: [],
                scopedDNSError: "resolver sync failed",
                serverRouteRecursive: false
            )
        )
        let controller = SplitRouteSessionController(routes: routes)

        let result = await controller.activate(
            sessionID: "s1",
            expectedVPNInterface: "utun9",
            serverIPs: ["198.51.100.10"]
        )

        XCTAssertEqual(result.health, .degraded)
        XCTAssertEqual(result.scopedDNSError, "resolver sync failed")
    }

    func testRouteErrorIsDegraded() async {
        let routes = FakeManagedSplitRouteApplier(
            applyResult: SplitRouteApplyReport(
                installedDestinations: [],
                failedDestinations: [],
                routeError: "helper not ready",
                scopedDNSSuffixes: [],
                scopedDNSError: nil,
                serverRouteRecursive: false
            )
        )
        let controller = SplitRouteSessionController(routes: routes)

        let result = await controller.activate(
            sessionID: "s1",
            expectedVPNInterface: "utun9",
            serverIPs: ["198.51.100.10"]
        )

        XCTAssertEqual(result.health, .degraded)
        XCTAssertEqual(result.routeError, "helper not ready")
    }

    func testRetryDelegatesApplyAgainAndDeactivateDelegatesRemove() async {
        let routes = FakeManagedSplitRouteApplier(applyResults: [
            SplitRouteApplyReport(
                installedDestinations: [],
                failedDestinations: ["22.50.0.0/16"],
                scopedDNSSuffixes: [],
                scopedDNSError: nil,
                serverRouteRecursive: false
            ),
            SplitRouteApplyReport(
                installedDestinations: ["22.50.0.0/16"],
                failedDestinations: [],
                scopedDNSSuffixes: [],
                scopedDNSError: nil,
                serverRouteRecursive: false
            )
        ])
        let controller = SplitRouteSessionController(routes: routes)

        _ = await controller.activate(
            sessionID: "s1",
            expectedVPNInterface: "utun9",
            serverIPs: ["198.51.100.10"]
        )
        let retry = await controller.retry(
            sessionID: "s1",
            expectedVPNInterface: "utun9",
            serverIPs: ["198.51.100.10"]
        )
        await controller.deactivate(sessionID: "s1")

        XCTAssertEqual(retry.health, .healthy)
        XCTAssertEqual(routes.applyCalls, [
            .init(sessionID: "s1", expectedVPNInterface: "utun9", serverIPs: ["198.51.100.10"]),
            .init(sessionID: "s1", expectedVPNInterface: "utun9", serverIPs: ["198.51.100.10"])
        ])
        XCTAssertEqual(routes.deactivateCalls, ["s1"])
    }
}

@MainActor
private final class FakeManagedSplitRouteApplier: ManagedSplitRouteApplying {
    struct ApplyCall: Equatable {
        let sessionID: String
        let expectedVPNInterface: String
        let serverIPs: [String]
    }

    private var applyResults: [SplitRouteApplyReport]
    private(set) var applyCalls: [ApplyCall] = []
    private(set) var deactivateCalls: [String] = []

    init(applyResult: SplitRouteApplyReport) {
        self.applyResults = [applyResult]
    }

    init(applyResults: [SplitRouteApplyReport]) {
        self.applyResults = applyResults
    }

    func applyConfiguredDirectState(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport {
        applyCalls.append(.init(
            sessionID: sessionID,
            expectedVPNInterface: expectedVPNInterface,
            serverIPs: serverIPs
        ))
        if applyResults.count > 1 {
            return applyResults.removeFirst()
        }
        return applyResults[0]
    }

    func removeConfiguredDirectState(sessionID: String) async {
        deactivateCalls.append(sessionID)
    }
}
