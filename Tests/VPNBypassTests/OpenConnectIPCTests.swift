import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectIPCTests: XCTestCase {
    private let pin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    func testStartRequestRoundTripsAndCanonicalizesEndpoint() throws {
        let request = OpenConnectStartRequest(
            sessionID: "session_01",
            endpoint: "HTTPS://VPN.Example.com:443/group",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: pin,
            serverPhysicalRoutes: [
                ManagedServerRouteSnapshot(
                    address: "198.51.100.10",
                    interface: "en0",
                    gateway: "192.0.2.1"
                )
            ]
        )

        let validated = try request.validated()
        XCTAssertEqual(validated.endpoint, "https://vpn.example.com:443/group")
        let decoded = try OpenConnectStartRequest.decode(try validated.encoded())
        XCTAssertEqual(decoded, validated)
    }

    func testStartRequestRejectsOversizeAndControlCharacters() {
        XCTAssertThrowsError(try OpenConnectStartRequest(
            sessionID: String(repeating: "a", count: 129),
            endpoint: "https://vpn.example.com",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: nil,
            serverPhysicalRoutes: [.fixture]
        ).validated())

        XCTAssertThrowsError(try OpenConnectStartRequest(
            sessionID: "session",
            endpoint: "https://vpn.example.com/%0A",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: nil,
            serverPhysicalRoutes: [.fixture]
        ).validated())
    }

    func testStartRequestRejectsDuplicateNonCanonicalRoutesAndUnsafeInterface() {
        let route = ManagedServerRouteSnapshot.fixture
        let duplicate = OpenConnectStartRequest(
            sessionID: "session",
            endpoint: "https://vpn.example.com",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: nil,
            serverPhysicalRoutes: [route, route]
        )
        XCTAssertThrowsError(try duplicate.validated())

        for address in ["01.2.3.4", "198.51.100.999", "198.51.100.1/24"] {
            var unsafe = route
            unsafe = ManagedServerRouteSnapshot(
                address: address,
                interface: "en0",
                gateway: "192.0.2.1"
            )
            let request = OpenConnectStartRequest(
                sessionID: "session",
                endpoint: "https://vpn.example.com",
                username: "alice",
                compatibilityPreset: .ciscoSecureClient5Mac,
                serverCertificatePin: nil,
                serverPhysicalRoutes: [unsafe]
            )
            XCTAssertThrowsError(try request.validated())
        }

        for interface in ["", "en 0", "en/0", "utun7", "UTUN7", String(repeating: "e", count: 16)] {
            let unsafe = ManagedServerRouteSnapshot(
                address: "198.51.100.10",
                interface: interface,
                gateway: "link#4"
            )
            let request = OpenConnectStartRequest(
                sessionID: "session",
                endpoint: "https://vpn.example.com",
                username: "alice",
                compatibilityPreset: .ciscoSecureClient5Mac,
                serverCertificatePin: nil,
                serverPhysicalRoutes: [unsafe]
            )
            XCTAssertThrowsError(try request.validated())
        }
    }

    func testWireLimitsCheckDataBeforeJSONAndRejectOversizedPayload() throws {
        let payload = Data(repeating: 0x20, count: 8_193)
        XCTAssertThrowsError(try OpenConnectStartRequest.decode(payload))

        var request = OpenConnectStartRequest(
            sessionID: "session",
            endpoint: "https://vpn.example.com",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: nil,
            serverPhysicalRoutes: [.fixture]
        )
        request = OpenConnectStartRequest(
            sessionID: request.sessionID,
            endpoint: request.endpoint,
            username: String(repeating: "a", count: 256),
            compatibilityPreset: request.compatibilityPreset,
            serverCertificatePin: request.serverCertificatePin,
            serverPhysicalRoutes: request.serverPhysicalRoutes
        )
        XCTAssertThrowsError(try request.encoded(maxBytes: 1))
        XCTAssertThrowsError(try request.encoded(maxBytes: OpenConnectIPC.maximumStartBytes + 1))
    }

    func testStatusRequiresFailureOnlyInFailedPhaseAndValidTunnelData() throws {
        let status = ManagedOpenConnectStatus(
            sessionID: "session",
            phase: .cstpConnected,
            pid: 123,
            tunnelAddress: "172.16.40.2",
            sanitizedMessage: "connected",
            failure: nil
        )
        XCTAssertEqual(try ManagedOpenConnectStatus.decode(try status.encoded()), status)

        let failedWithoutFailure = ManagedOpenConnectStatus(
            sessionID: "session",
            phase: .failed,
            pid: nil,
            tunnelAddress: nil,
            sanitizedMessage: "failed",
            failure: nil
        )
        XCTAssertThrowsError(try failedWithoutFailure.validated())

        let runningWithFailure = ManagedOpenConnectStatus(
            sessionID: "session",
            phase: .starting,
            pid: 123,
            tunnelAddress: nil,
            sanitizedMessage: nil,
            failure: .prerequisite
        )
        XCTAssertThrowsError(try runningWithFailure.validated())

        let invalid = ManagedOpenConnectStatus(
            sessionID: "session",
            phase: .cstpConnected,
            pid: 0,
            tunnelAddress: "172.016.40.2",
            sanitizedMessage: "bad\rmessage",
            failure: nil
        )
        XCTAssertThrowsError(try invalid.validated())
    }

    func testLeaseAndStopRequestsUseBoundedValidatedWirePayloads() throws {
        let lease = OpenConnectLeaseRequest(sessionID: "session", generation: 1)
        XCTAssertEqual(try OpenConnectLeaseRequest.decode(try lease.encoded()), lease)

        let stop = OpenConnectStopRequest(sessionID: "session", reason: .helperRecovery)
        XCTAssertEqual(try OpenConnectStopRequest.decode(try stop.encoded()), stop)

        XCTAssertThrowsError(try OpenConnectLeaseRequest(sessionID: "", generation: 1).validated())
        XCTAssertThrowsError(try OpenConnectLeaseRequest(sessionID: "session", generation: 0).validated())
    }
}

private extension ManagedServerRouteSnapshot {
    static var fixture: Self {
        Self(address: "198.51.100.10", interface: "en0", gateway: "link#4")
    }
}
