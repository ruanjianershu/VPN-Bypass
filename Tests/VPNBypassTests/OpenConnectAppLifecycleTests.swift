import Network
import XCTest
@testable import VPNBypassCore

@MainActor
final class OpenConnectAppLifecycleTests: XCTestCase {
    func testManagedLaunchWaitsForHelperThenDelegatesToOpenConnect() async {
        let recorder = LifecycleCallRecorder()
        let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)

        await lifecycle.launch(managedEnabled: true, networkAvailable: true)

        XCTAssertEqual(recorder.calls, [
            "helper.ensure-ready",
            "openconnect.application-did-launch"
        ])
        XCTAssertFalse(recorder.calls.contains("legacy.detect-and-apply"))
    }

    func testLegacyLaunchRemainsUnchangedWhenManagedModeDisabled() async {
        let recorder = LifecycleCallRecorder()
        let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)

        await lifecycle.launch(managedEnabled: false, networkAvailable: true)

        XCTAssertEqual(recorder.calls, [
            "helper.ensure-ready",
            "legacy.detect-and-apply",
            "legacy.start-dns-refresh"
        ])
    }

    func testManagedLaunchHelperFailureDoesNotFallThroughToLegacyRouteApply() async {
        let recorder = LifecycleCallRecorder()
        let lifecycle = OpenConnectAppLifecycle.fixture(
            recorder: recorder,
            helperReady: false
        )

        await lifecycle.launch(managedEnabled: true, networkAvailable: true)

        XCTAssertEqual(recorder.calls, [
            "helper.ensure-ready",
            "openconnect.prerequisite-failed"
        ])
        XCTAssertFalse(recorder.calls.contains("legacy.detect-and-apply"))
    }

    func testManagedNetworkChangeDoesNotStartLegacyRouteApply() async {
        let recorder = LifecycleCallRecorder()
        let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)

        await lifecycle.networkChanged(.satisfied, managedEnabled: true)

        XCTAssertEqual(recorder.calls, ["openconnect.network-changed"])
    }

    func testLegacyNetworkChangeStillRefreshesStatus() async {
        let recorder = LifecycleCallRecorder()
        let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)

        await lifecycle.networkChanged(.satisfied, managedEnabled: false)

        XCTAssertEqual(recorder.calls, ["legacy.refresh-status"])
    }

    func testManagedPeriodicRefreshAndWatchdogStayOnOpenConnectBranch() async {
        let recorder = LifecycleCallRecorder()
        let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)

        await lifecycle.periodicRefresh(managedEnabled: true)
        await lifecycle.watchdog(managedEnabled: true)

        XCTAssertEqual(recorder.calls, [
            "openconnect.periodic-refresh",
            "openconnect.watchdog"
        ])
    }

    func testShutdownStopsManagedSessionBeforeReplying() async {
        let recorder = LifecycleCallRecorder()
        let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)

        await lifecycle.shutdown(managedEnabled: true)

        XCTAssertEqual(recorder.calls, [
            "openconnect.shutdown",
            "common.userspace-stop"
        ])
    }
}

@MainActor
private extension OpenConnectAppLifecycle {
    static func fixture(
        recorder: LifecycleCallRecorder,
        helperReady: Bool = true
    ) -> OpenConnectAppLifecycle {
        OpenConnectAppLifecycle(
            helper: FakeLifecycleHelper(recorder: recorder, ready: helperReady),
            openConnect: FakeOpenConnectLifecycle(recorder: recorder),
            legacy: FakeLegacyLifecycle(recorder: recorder),
            common: FakeCommonLifecycle(recorder: recorder)
        )
    }
}

@MainActor
private final class LifecycleCallRecorder {
    private(set) var calls: [String] = []

    func append(_ call: String) {
        calls.append(call)
    }
}

@MainActor
private final class FakeLifecycleHelper: OpenConnectHelperReadying {
    private let recorder: LifecycleCallRecorder
    private let ready: Bool

    init(recorder: LifecycleCallRecorder, ready: Bool) {
        self.recorder = recorder
        self.ready = ready
    }

    func ensureReadyForOpenConnectLifecycle() async -> Bool {
        recorder.append("helper.ensure-ready")
        return ready
    }
}

@MainActor
private final class FakeOpenConnectLifecycle: OpenConnectLifecycleControlling {
    private let recorder: LifecycleCallRecorder

    init(recorder: LifecycleCallRecorder) {
        self.recorder = recorder
    }

    func applicationDidLaunch(networkAvailable: Bool) async {
        recorder.append("openconnect.application-did-launch")
    }

    func networkChanged(available: Bool) async {
        recorder.append("openconnect.network-changed")
    }

    func periodicRefresh() async {
        recorder.append("openconnect.periodic-refresh")
    }

    func watchdog() async {
        recorder.append("openconnect.watchdog")
    }

    func shutdown() async {
        recorder.append("openconnect.shutdown")
    }

    func prerequisiteFailed(_ message: String) {
        recorder.append("openconnect.prerequisite-failed")
    }
}

@MainActor
private final class FakeLegacyLifecycle: LegacyVPNLifecycleControlling {
    private let recorder: LifecycleCallRecorder

    init(recorder: LifecycleCallRecorder) {
        self.recorder = recorder
    }

    func detectAndApplyRoutes() async {
        recorder.append("legacy.detect-and-apply")
    }

    func detectVPNStateOnly() async {
        recorder.append("legacy.detect-state-only")
    }

    func refreshStatus() {
        recorder.append("legacy.refresh-status")
    }

    func checkVPNStatus() async {
        recorder.append("legacy.check-vpn-status")
    }

    func cleanupOnQuit() async {
        recorder.append("legacy.cleanup-on-quit")
    }

    func reconcileProxyListeners() async {
        recorder.append("legacy.reconcile-proxy-listeners")
    }

    func startDNSRefreshTimer() {
        recorder.append("legacy.start-dns-refresh")
    }

    func stopDNSRefreshTimer() {
        recorder.append("legacy.stop-dns-refresh")
    }

    func logLifecycleWarning(_ message: String) {
        recorder.append("legacy.warning")
    }
}

@MainActor
private final class FakeCommonLifecycle: CommonUserspaceLifecycleControlling {
    private let recorder: LifecycleCallRecorder

    init(recorder: LifecycleCallRecorder) {
        self.recorder = recorder
    }

    func stopUserspaceServices() {
        recorder.append("common.userspace-stop")
    }
}
