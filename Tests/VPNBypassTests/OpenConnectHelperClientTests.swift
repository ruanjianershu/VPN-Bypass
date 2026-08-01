import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectHelperClientTests: XCTestCase {
    func testStartForwardsBoundedDataAndDecodesStatus() async throws {
        let transport = RecordingOpenConnectHelperTransport()
        let client = OpenConnectHelperClient(transport: transport, timeout: 1)
        let request = OpenConnectStartRequest(
            sessionID: "session-01",
            endpoint: "https://vpn.example.com/group",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverPhysicalRoutes: [.fixture]
        )
        let password = Data("correct horse battery staple".utf8)
        let expected = ManagedOpenConnectStatus(
            sessionID: "session-01",
            phase: .cstpConnected,
            pid: 1234,
            tunnelAddress: "172.16.40.2",
            sanitizedMessage: "connected"
        )
        transport.startReply = (try expected.encoded(), nil)

        let status = try await client.start(request: request, password: password)

        XCTAssertEqual(status, expected)
        XCTAssertEqual(
            try OpenConnectStartRequest.decode(XCTUnwrap(transport.startRequestData)),
            try request.validated()
        )
        XCTAssertEqual(transport.startPasswordData, password)
        XCTAssertFalse(transport.invalidated)
    }

    func testTimeoutInvalidatesConnectionAndReturnsPrerequisiteFailure() async {
        let transport = RecordingOpenConnectHelperTransport()
        transport.shouldReplyToStatus = false
        let client = OpenConnectHelperClient(transport: transport, timeout: 0.01)

        do {
            _ = try await client.status(sessionID: "session-01")
            XCTFail("Expected a prerequisite failure")
        } catch let failure as OpenConnectFailure {
            XCTAssertEqual(failure, .prerequisite)
        } catch {
            XCTFail("Expected OpenConnectFailure.prerequisite, got \(error)")
        }

        XCTAssertTrue(transport.invalidated)
    }

    func testTransportInvalidationFailsPendingRPCBeforeHardTimeout() async {
        let transport = RecordingOpenConnectHelperTransport()
        transport.shouldReplyToStatus = false
        let client = OpenConnectHelperClient(transport: transport, timeout: 5)
        let started = Date()
        let task = Task {
            try await client.status(sessionID: "session-01")
        }

        try? await Task.sleep(nanoseconds: 20_000_000)
        transport.simulateConnectionLoss()

        do {
            _ = try await task.value
            XCTFail("Expected a prerequisite failure")
        } catch let failure as OpenConnectFailure {
            XCTAssertEqual(failure, .prerequisite)
        } catch {
            XCTFail("Expected OpenConnectFailure.prerequisite, got \(error)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 1)
    }
}

private final class RecordingOpenConnectHelperTransport: OpenConnectHelperTransport, @unchecked Sendable {
    var invalidated = false
    var startRequestData: Data?
    var startPasswordData: Data?
    var statusRequestData: Data??
    var startReply: (Data?, String?)?
    var statusReply: (Data?, String?)?
    var shouldReplyToStatus = true
    private var invalidationHandlers: [UUID: @Sendable () -> Void] = [:]

    func registerInvalidationHandler(
        _ handler: @escaping @Sendable () -> Void
    ) -> OpenConnectHelperInvalidationRegistration {
        let token = UUID()
        invalidationHandlers[token] = handler
        return OpenConnectHelperInvalidationRegistration { [weak self] in
            self?.invalidationHandlers.removeValue(forKey: token)
        }
    }

    func invalidate() {
        invalidated = true
        simulateConnectionLoss()
    }

    func simulateConnectionLoss() {
        let handlers = Array(invalidationHandlers.values)
        invalidationHandlers.removeAll()
        handlers.forEach { $0() }
    }

    func installBundledOpenConnectRuntime(withReply reply: @escaping @Sendable (Bool, String?) -> Void) {
        reply(true, nil)
    }

    func getOpenConnectRuntimeStatus(withReply reply: @escaping @Sendable (Data?, String?) -> Void) {
        let status = OpenConnectRuntimeStatus(state: .valid)
        reply(status.encodedData(), nil)
    }

    func startOpenConnect(
        requestData: Data,
        passwordData: Data,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        startRequestData = requestData
        startPasswordData = passwordData
        let payload = startReply ?? (ManagedOpenConnectStatus(sessionID: "session-01", phase: .starting).encodedDataForTest(), nil)
        reply(payload.0, payload.1)
    }

    func renewOpenConnectLease(
        requestData: Data,
        withReply reply: @escaping @Sendable (Bool, String?) -> Void
    ) {
        reply(true, nil)
    }

    func getOpenConnectStatus(
        requestData: Data?,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        statusRequestData = requestData
        guard shouldReplyToStatus else { return }
        let payload = statusReply ?? (ManagedOpenConnectStatus(sessionID: "session-01", phase: .cstpConnected).encodedDataForTest(), nil)
        reply(payload.0, payload.1)
    }

    func stopOpenConnect(
        requestData: Data,
        withReply reply: @escaping @Sendable (Data?, String?) -> Void
    ) {
        let payload = ManagedOpenConnectStatus(sessionID: "session-01", phase: .stopped).encodedDataForTest()
        reply(payload, nil)
    }
}

private extension ManagedOpenConnectStatus {
    func encodedDataForTest(file: StaticString = #filePath, line: UInt = #line) -> Data? {
        do {
            return try encoded()
        } catch {
            XCTFail("Unexpected status encoding failure: \(error)", file: file, line: line)
            return nil
        }
    }
}

private extension ManagedServerRouteSnapshot {
    static var fixture: Self {
        ManagedServerRouteSnapshot(
            address: "198.51.100.10",
            interface: "en0",
            gateway: "192.0.2.1"
        )
    }
}
