import Foundation
import XCTest
@testable import VPNBypassCore

@MainActor
final class OpenConnectControllerTests: XCTestCase {
    func testAutoConnectRunsDependenciesInSafeOrder() async {
        let recorder = CallRecorder()
        let controller = OpenConnectController.fixture(recorder: recorder)

        await controller.applicationDidLaunch(networkAvailable: true)

        XCTAssertEqual(recorder.calls, [
            "runtime.ensure",
            "credential.read",
            "cisco.disconnect",
            "server-route.snapshot",
            "helper.start",
            "lease.start",
            "tunnel.wait-ready",
            "server-route.verify",
            "split.activate"
        ])
        XCTAssertEqual(controller.state, .connected(sessionID: "session-1"))
    }

    func testMissingCredentialNeverStartsHelper() async {
        let helper = FakeOpenConnectHelper()
        let controller = OpenConnectController.fixture(credentials: .missing, helper: helper)

        await controller.connect(networkAvailable: true)

        XCTAssertEqual(controller.state, .needsCredential)
        XCTAssertEqual(helper.startCallCount, 0)
    }

    func testTunnelLossCleansRoutesAndHelperBeforeRetry() async {
        let recorder = CallRecorder()
        let helper = FakeOpenConnectHelper()
        let controller = OpenConnectController.fixture(
            recorder: recorder,
            helper: helper,
            initialSessionID: "session-1"
        )

        await controller.handleUnexpectedTunnelLoss(.transientNetwork)

        XCTAssertLessThan(recorder.index(of: "split.deactivate"), recorder.index(of: "helper.stop"))
        XCTAssertLessThan(recorder.index(of: "helper.stop"), recorder.index(of: "retry.schedule"))
        XCTAssertEqual(helper.stopReasons, [.supersededAttempt])
    }

    func testAllResolvedServerAddressesAreSnapshottedBeforeStart() async {
        let routes = FakeManagedVPNServerRoutes(snapshots: [
            ManagedServerRouteSnapshot(address: "198.51.100.10", interface: "en0", gateway: "192.168.1.1"),
            ManagedServerRouteSnapshot(address: "198.51.100.11", interface: "en0", gateway: "192.168.1.1")
        ])
        let helper = FakeOpenConnectHelper()
        let controller = OpenConnectController.fixture(helper: helper, serverRoutes: routes)

        await controller.connect(networkAvailable: true)

        XCTAssertEqual(
            Set(helper.lastStartRequest?.serverPhysicalRoutes.map(\.address) ?? []),
            ["198.51.100.10", "198.51.100.11"]
        )
    }

    func testSlowReadinessKeepsLeaseAlive() async {
        let helper = FakeOpenConnectHelper()
        let lease = FakeOpenConnectLeaseRenewer(renewalCountOnStart: 5)
        let controller = OpenConnectController.fixture(helper: helper, lease: lease)

        await controller.connect(networkAvailable: true)

        XCTAssertGreaterThanOrEqual(helper.leaseRenewalCount, 5)
    }

    func testDisabledAutoConnectAndReconnectFlagsAreHonored() async {
        let disabledAtLoginHelper = FakeOpenConnectHelper()
        let disabledAtLogin = OpenConnectController.fixture(
            helper: disabledAtLoginHelper,
            autoConnectAtLogin: false
        )
        await disabledAtLogin.applicationDidLaunch(networkAvailable: true)
        XCTAssertEqual(disabledAtLoginHelper.startCallCount, 0)
        XCTAssertEqual(disabledAtLogin.state, OpenConnectConnectionState.disconnected(manualSuppression: false))

        let noReconnect = OpenConnectController.fixture(
            autoReconnect: false,
            initialSessionID: "session-1"
        )
        await noReconnect.handleUnexpectedTunnelLoss(.transientNetwork)
        XCTAssertEqual(noReconnect.retryScheduleCount, 0)
        XCTAssertEqual(noReconnect.state, .disconnected(manualSuppression: false))

        let disabledProfileHelper = FakeOpenConnectHelper()
        let disabledProfile = OpenConnectController.fixture(
            helper: disabledProfileHelper,
            profileEnabled: false
        )
        await disabledProfile.applicationDidLaunch(networkAvailable: true)
        XCTAssertEqual(disabledProfile.state, OpenConnectConnectionState.disabled)
        XCTAssertEqual(disabledProfileHelper.startCallCount, 0)
    }

    func testRefreshConfigurationStatusReflectsSavedProfileWithoutStartingTunnel() async {
        let helper = FakeOpenConnectHelper()
        let provider = MutableOpenConnectProfileProvider(profile: .fixture(enabled: false))
        let controller = OpenConnectController.fixture(
            profileProvider: provider,
            helper: helper
        )

        await controller.applicationDidLaunch(networkAvailable: true)
        XCTAssertEqual(controller.state, .disabled)

        provider.profile = .fixture(enabled: true)
        controller.refreshConfigurationStatus()

        XCTAssertEqual(controller.state, .disconnected(manualSuppression: false))
        XCTAssertTrue(controller.credentialPresent)
        XCTAssertEqual(helper.startCallCount, 0)
    }
}

@MainActor
private extension OpenConnectController {
    static func fixture(
        recorder: CallRecorder = CallRecorder(),
        profileProvider: OpenConnectProfileProviding? = nil,
        credentials: FakeCredentialStore.Mode = .present,
        helper: FakeOpenConnectHelper = FakeOpenConnectHelper(),
        serverRoutes: FakeManagedVPNServerRoutes = FakeManagedVPNServerRoutes(),
        lease: FakeOpenConnectLeaseRenewer? = nil,
        autoConnectAtLogin: Bool = true,
        autoReconnect: Bool = true,
        profileEnabled: Bool = true,
        initialSessionID: String? = nil
    ) -> OpenConnectController {
        let profile = OpenConnectProfile.fixture(
            enabled: profileEnabled,
            autoConnectAtLogin: autoConnectAtLogin,
            autoReconnect: autoReconnect
        )
        return OpenConnectController(
            profileProvider: profileProvider ?? StaticOpenConnectProfileProvider(profile: profile),
            credentialStore: FakeCredentialStore(mode: credentials, recorder: recorder),
            helper: helper.recording(to: recorder),
            cisco: FakeCiscoConflictController(recorder: recorder),
            serverRoutes: serverRoutes.recording(to: recorder),
            tunnelProbe: FakeManagedTunnelProbe(recorder: recorder),
            splitRoutes: FakeSplitRouteSessionController(recorder: recorder),
            leaseRenewer: lease ?? FakeOpenConnectLeaseRenewer(recorder: recorder),
            retryScheduler: FakeOpenConnectRetryScheduler(recorder: recorder),
            initialSessionID: initialSessionID
        )
    }
}

private extension OpenConnectProfile {
    static func fixture(
        enabled: Bool = true,
        autoConnectAtLogin: Bool = true,
        autoReconnect: Bool = true
    ) -> OpenConnectProfile {
        var profile = OpenConnectProfile(
            id: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!,
            displayName: "vps000",
            serverURL: "https://vpn.example.com",
            username: "andy",
            autoConnectAtLogin: autoConnectAtLogin,
            autoReconnect: autoReconnect,
            enabled: enabled
        )
        profile.confirmCurrentCertificatePin()
        return profile
    }
}

private final class CallRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String] = []

    var calls: [String] {
        lock.withLock { storage }
    }

    func append(_ call: String) {
        lock.withLock {
            storage.append(call)
        }
    }

    func index(of call: String) -> Int {
        lock.withLock {
            storage.firstIndex(of: call) ?? Int.max
        }
    }
}

@MainActor
private struct StaticOpenConnectProfileProvider: OpenConnectProfileProviding {
    var profile: OpenConnectProfile?
}

@MainActor
private final class MutableOpenConnectProfileProvider: OpenConnectProfileProviding {
    var profile: OpenConnectProfile?

    init(profile: OpenConnectProfile?) {
        self.profile = profile
    }
}

private final class FakeCredentialStore: OpenConnectCredentialStoring {
    enum Mode {
        case present
        case missing
    }

    private let mode: Mode
    private weak var recorder: CallRecorder?

    init(mode: Mode, recorder: CallRecorder?) {
        self.mode = mode
        self.recorder = recorder
    }

    func save(_ credential: Data, for profileID: UUID) throws {}

    func read(for profileID: UUID) throws -> Data? {
        recorder?.append("credential.read")
        switch mode {
        case .present:
            return Data("secret".utf8)
        case .missing:
            return nil
        }
    }

    func contains(for profileID: UUID) throws -> Bool { mode == .present }
    func delete(for profileID: UUID) throws {}
}

private final class FakeOpenConnectHelper: OpenConnectHelperServing, @unchecked Sendable {
    private var recorder: CallRecorder?
    private(set) var startCallCount = 0
    private(set) var leaseRenewalCount = 0
    private(set) var lastStartRequest: OpenConnectStartRequest?
    private(set) var stopReasons: [OpenConnectStopReason] = []

    func recording(to recorder: CallRecorder) -> Self {
        self.recorder = recorder
        return self
    }

    func ensureRuntimeReady() async throws {
        recorder?.append("runtime.ensure")
    }

    func start(request: OpenConnectStartRequest, password: Data) async throws -> ManagedOpenConnectStatus {
        recorder?.append("helper.start")
        startCallCount += 1
        lastStartRequest = request
        return ManagedOpenConnectStatus(
            sessionID: "session-1",
            phase: .cstpConnected,
            pid: 123,
            tunnelAddress: "172.16.40.2"
        )
    }

    func renewLease(_ request: OpenConnectLeaseRequest) async throws {
        leaseRenewalCount += 1
    }

    func status(sessionID: String?) async throws -> ManagedOpenConnectStatus {
        ManagedOpenConnectStatus(sessionID: sessionID, phase: .cstpConnected, pid: 123, tunnelAddress: "172.16.40.2")
    }

    func stop(sessionID: String, reason: OpenConnectStopReason) async throws -> ManagedOpenConnectStatus {
        recorder?.append("helper.stop")
        stopReasons.append(reason)
        return ManagedOpenConnectStatus(sessionID: sessionID, phase: .stopped)
    }
}

private final class FakeCiscoConflictController: CiscoConflictControlling, @unchecked Sendable {
    private weak var recorder: CallRecorder?

    init(recorder: CallRecorder?) {
        self.recorder = recorder
    }

    func state() async -> CiscoConnectionState { .disconnected }

    func disconnectAndWait(timeout: TimeInterval) async -> Bool {
        recorder?.append("cisco.disconnect")
        return true
    }
}

private final class FakeManagedVPNServerRoutes: ManagedVPNServerRouteControlling, @unchecked Sendable {
    private weak var recorder: CallRecorder?
    private let snapshots: [ManagedServerRouteSnapshot]

    init(snapshots: [ManagedServerRouteSnapshot] = [
        ManagedServerRouteSnapshot(address: "198.51.100.10", interface: "en0", gateway: "192.168.1.1")
    ]) {
        self.snapshots = snapshots
    }

    func recording(to recorder: CallRecorder) -> Self {
        self.recorder = recorder
        return self
    }

    func resolveAndSnapshot(endpoint: URL) async throws -> [ManagedServerRouteSnapshot] {
        recorder?.append("server-route.snapshot")
        return snapshots
    }

    func verifyStillPhysical(
        _ routes: [ManagedServerRouteSnapshot],
        expectedVPNInterface: String
    ) async throws {
        recorder?.append("server-route.verify")
    }
}

private final class FakeManagedTunnelProbe: ManagedTunnelProbing, @unchecked Sendable {
    private weak var recorder: CallRecorder?

    init(recorder: CallRecorder?) {
        self.recorder = recorder
    }

    func waitUntilReady(
        sessionID: String,
        serverIPs: [String],
        timeout: TimeInterval
    ) async throws -> ManagedTunnelReady {
        recorder?.append("tunnel.wait-ready")
        return ManagedTunnelReady(
            interface: "utun9",
            assignedIPv4: "172.16.40.2",
            serverIPs: serverIPs
        )
    }
}

private final class FakeSplitRouteSessionController: SplitRouteSessionControlling {
    private weak var recorder: CallRecorder?

    init(recorder: CallRecorder?) {
        self.recorder = recorder
    }

    func activate(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport {
        recorder?.append("split.activate")
        return SplitRouteApplyReport(installedDestinations: ["22.50.0.0/16"])
    }

    func deactivate(sessionID: String) async {
        recorder?.append("split.deactivate")
    }

    func retry(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport {
        await activate(
            sessionID: sessionID,
            expectedVPNInterface: expectedVPNInterface,
            serverIPs: serverIPs
        )
    }
}

private final class FakeOpenConnectLeaseRenewer: OpenConnectLeaseRenewing {
    private weak var recorder: CallRecorder?
    private let renewalCountOnStart: Int

    init(recorder: CallRecorder? = nil, renewalCountOnStart: Int = 0) {
        self.recorder = recorder
        self.renewalCountOnStart = renewalCountOnStart
    }

    func start(
        sessionID: String,
        generation: UInt64,
        helper: OpenConnectHelperServing
    ) async -> OpenConnectLeaseHandle {
        recorder?.append("lease.start")
        for _ in 0..<renewalCountOnStart {
            try? await helper.renewLease(OpenConnectLeaseRequest(sessionID: sessionID, generation: generation))
        }
        return OpenConnectLeaseHandle {}
    }
}

private final class FakeOpenConnectRetryScheduler: OpenConnectRetryScheduling {
    private weak var recorder: CallRecorder?

    init(recorder: CallRecorder?) {
        self.recorder = recorder
    }

    func scheduleRetry(attempt: Int, delay: TimeInterval) async {
        recorder?.append("retry.schedule")
    }
}
