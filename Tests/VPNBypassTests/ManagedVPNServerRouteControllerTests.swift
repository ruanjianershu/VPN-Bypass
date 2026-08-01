import Foundation
import XCTest
@testable import VPNBypassCore

final class ManagedVPNServerRouteControllerTests: XCTestCase {
    func testSnapshotsEveryResolvedIPv4BeforeOpenConnectStarts() async throws {
        let resolver = FakeManagedServerResolver(["198.51.100.10", "198.51.100.11"])
        let routes = FakeManagedRouteQuery([
            "198.51.100.10": .init(gateway: "192.168.1.1", interface: "en0"),
            "198.51.100.11": .init(gateway: "192.168.1.1", interface: "en0")
        ])
        let controller = ManagedVPNServerRouteController(resolver: resolver, routeQuery: routes)

        let snapshots = try await controller.resolveAndSnapshot(
            endpoint: URL(string: "https://vpn.example.com")!
        )

        XCTAssertEqual(Set(snapshots.map(\.address)), ["198.51.100.10", "198.51.100.11"])
        XCTAssertEqual(snapshots.map(\.interface), ["en0", "en0"])
    }

    func testRejectsServerRouteAlreadyOnTunnelInterface() async {
        let resolver = FakeManagedServerResolver(["198.51.100.10"])
        let routes = FakeManagedRouteQuery([
            "198.51.100.10": .init(gateway: "link#16", interface: "utun9")
        ])
        let controller = ManagedVPNServerRouteController(resolver: resolver, routeQuery: routes)

        await XCTAssertThrowsErrorAsync(
            try await controller.resolveAndSnapshot(endpoint: URL(string: "https://vpn.example.com")!)
        ) { error in
            XCTAssertEqual(error as? ManagedVPNServerRouteError, .recursiveVPNRoute("198.51.100.10"))
        }
    }

    func testVerifyStillPhysicalRejectsGatewayChange() async {
        let resolver = FakeManagedServerResolver(["198.51.100.10"])
        let routes = FakeManagedRouteQuery([
            "198.51.100.10": .init(gateway: "192.168.1.254", interface: "en0")
        ])
        let controller = ManagedVPNServerRouteController(resolver: resolver, routeQuery: routes)
        let snapshot = ManagedServerRouteSnapshot(
            address: "198.51.100.10",
            interface: "en0",
            gateway: "192.168.1.1"
        )

        await XCTAssertThrowsErrorAsync(
            try await controller.verifyStillPhysical([snapshot], expectedVPNInterface: "utun9")
        ) { error in
            XCTAssertEqual(error as? ManagedVPNServerRouteError, .routeChanged("198.51.100.10"))
        }
    }
}

private struct FakeManagedServerResolver: ManagedVPNServerResolving {
    let addresses: [String]

    init(_ addresses: [String]) {
        self.addresses = addresses
    }

    func resolveIPv4(host: String) async throws -> [String] {
        addresses
    }
}

private final class FakeManagedRouteQuery: ManagedRouteQuerying, @unchecked Sendable {
    private let routes: [String: ManagedRouteInfo]

    init(_ routes: [String: ManagedRouteInfo]) {
        self.routes = routes
    }

    func routeInfo(for destination: String) async throws -> ManagedRouteInfo {
        guard let route = routes[destination] else {
            throw ManagedVPNServerRouteError.routeUnavailable(destination)
        }
        return route
    }
}

private func XCTAssertThrowsErrorAsync<T>(
    _ expression: @autoclosure () async throws -> T,
    _ verify: (Error) -> Void,
    file: StaticString = #filePath,
    line: UInt = #line
) async {
    do {
        _ = try await expression()
        XCTFail("Expected async expression to throw", file: file, line: line)
    } catch {
        verify(error)
    }
}
