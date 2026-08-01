import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectTunnelProbeTests: XCTestCase {
    func testReadyRequiresCSTPAddressAndDefaultRouteOnSameTunnel() async throws {
        let helper = ProbeHelper(statuses: [
            ManagedOpenConnectStatus(
                sessionID: "session-1",
                phase: .cstpConnected,
                pid: 123,
                tunnelAddress: "172.16.40.2"
            )
        ])
        let detector = FakeTunnelDetector(
            interfaceForAddress: ["172.16.40.2": "utun9"],
            defaultRouteInterface: "utun9"
        )
        let probe = OpenConnectTunnelProbe(
            helper: helper,
            detector: detector,
            sleeper: NoopManagedTunnelSleeper()
        )

        let ready = try await probe.waitUntilReady(
            sessionID: "session-1",
            serverIPs: ["198.51.100.10"],
            timeout: 1
        )

        XCTAssertEqual(ready.interface, "utun9")
        XCTAssertEqual(ready.assignedIPv4, "172.16.40.2")
        XCTAssertEqual(ready.serverIPs, ["198.51.100.10"])
    }

    func testDefaultRouteMismatchTimesOut() async {
        let helper = ProbeHelper(statuses: [
            ManagedOpenConnectStatus(
                sessionID: "session-1",
                phase: .cstpConnected,
                pid: 123,
                tunnelAddress: "172.16.40.2"
            )
        ])
        let detector = FakeTunnelDetector(
            interfaceForAddress: ["172.16.40.2": "utun9"],
            defaultRouteInterface: "en0"
        )
        let probe = OpenConnectTunnelProbe(
            helper: helper,
            detector: detector,
            sleeper: NoopManagedTunnelSleeper(),
            maxPolls: 1
        )

        await XCTAssertThrowsErrorAsync(
            try await probe.waitUntilReady(
                sessionID: "session-1",
                serverIPs: ["198.51.100.10"],
                timeout: 1
            )
        ) { error in
            XCTAssertEqual(error as? OpenConnectTunnelProbeError, .timedOut)
        }
    }
}

private final class ProbeHelper: OpenConnectHelperServing, @unchecked Sendable {
    private var statuses: [ManagedOpenConnectStatus]

    init(statuses: [ManagedOpenConnectStatus]) {
        self.statuses = statuses
    }

    func ensureRuntimeReady() async throws {}

    func start(request: OpenConnectStartRequest, password: Data) async throws -> ManagedOpenConnectStatus {
        statuses[0]
    }

    func renewLease(_ request: OpenConnectLeaseRequest) async throws {}

    func status(sessionID: String?) async throws -> ManagedOpenConnectStatus {
        if statuses.count > 1 {
            return statuses.removeFirst()
        }
        return statuses[0]
    }

    func stop(sessionID: String, reason: OpenConnectStopReason) async throws -> ManagedOpenConnectStatus {
        ManagedOpenConnectStatus(sessionID: sessionID, phase: .stopped)
    }
}

private struct FakeTunnelDetector: ManagedTunnelDetecting {
    let interfaceForAddress: [String: String]
    let defaultRouteInterface: String?

    func tunnelInterface(containing address: String) async -> String? {
        interfaceForAddress[address]
    }

    func defaultRouteInterface() async -> String? {
        defaultRouteInterface
    }
}

private struct NoopManagedTunnelSleeper: ManagedTunnelSleeping {
    func sleep(seconds: TimeInterval) async {}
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
