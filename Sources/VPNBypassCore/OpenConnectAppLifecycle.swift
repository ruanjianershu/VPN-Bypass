import Foundation
import Network

@MainActor
protocol OpenConnectLifecycleControlling: AnyObject {
    func applicationDidLaunch(networkAvailable: Bool) async
    func networkChanged(available: Bool) async
    func periodicRefresh() async
    func watchdog() async
    func shutdown() async
    func prerequisiteFailed(_ message: String)
}

@MainActor
protocol OpenConnectHelperReadying: AnyObject {
    func ensureReadyForOpenConnectLifecycle() async -> Bool
}

@MainActor
protocol LegacyVPNLifecycleControlling: AnyObject {
    func detectAndApplyRoutes() async
    func detectVPNStateOnly() async
    func refreshStatus()
    func checkVPNStatus() async
    func cleanupOnQuit() async
    func reconcileProxyListeners() async
    func startDNSRefreshTimer()
    func stopDNSRefreshTimer()
    func logLifecycleWarning(_ message: String)
}

@MainActor
protocol CommonUserspaceLifecycleControlling: AnyObject {
    func stopUserspaceServices()
}

@MainActor
final class OpenConnectAppLifecycle {
    private let helper: OpenConnectHelperReadying
    private let openConnect: OpenConnectLifecycleControlling
    private let legacy: LegacyVPNLifecycleControlling
    private let common: CommonUserspaceLifecycleControlling

    convenience init() {
        self.init(
            helper: HelperManager.shared,
            openConnect: OpenConnectController.shared,
            legacy: RouteManager.shared,
            common: NoopCommonUserspaceLifecycle()
        )
    }

    init(
        helper: OpenConnectHelperReadying,
        openConnect: OpenConnectLifecycleControlling,
        legacy: LegacyVPNLifecycleControlling,
        common: CommonUserspaceLifecycleControlling
    ) {
        self.helper = helper
        self.openConnect = openConnect
        self.legacy = legacy
        self.common = common
    }

    func launch(managedEnabled: Bool, networkAvailable: Bool) async {
        let helperReady = await helper.ensureReadyForOpenConnectLifecycle()
        guard helperReady else {
            if managedEnabled {
                openConnect.prerequisiteFailed("Helper/runtime is not ready.")
            } else {
                legacy.logLifecycleWarning("Helper not ready. Route application skipped.")
                await legacy.detectVPNStateOnly()
                await legacy.reconcileProxyListeners()
            }
            return
        }

        if managedEnabled {
            await openConnect.applicationDidLaunch(networkAvailable: networkAvailable)
        } else {
            await legacy.detectAndApplyRoutes()
            legacy.startDNSRefreshTimer()
        }
    }

    func networkChanged(_ status: NWPath.Status, managedEnabled: Bool) async {
        if managedEnabled {
            await openConnect.networkChanged(available: status == .satisfied)
        } else {
            legacy.refreshStatus()
        }
    }

    func periodicRefresh(managedEnabled: Bool) async {
        if managedEnabled {
            await openConnect.periodicRefresh()
        } else {
            legacy.refreshStatus()
        }
    }

    func watchdog(managedEnabled: Bool) async {
        if managedEnabled {
            await openConnect.watchdog()
        } else {
            await legacy.checkVPNStatus()
        }
    }

    func shutdown(managedEnabled: Bool) async {
        if managedEnabled {
            await openConnect.shutdown()
        } else {
            await legacy.cleanupOnQuit()
        }
        common.stopUserspaceServices()
    }
}

@MainActor
private final class NoopCommonUserspaceLifecycle: CommonUserspaceLifecycleControlling {
    func stopUserspaceServices() {}
}

extension HelperManager: OpenConnectHelperReadying {
    func ensureReadyForOpenConnectLifecycle() async -> Bool {
        await ensureHelperReady()
    }
}

extension RouteManager: LegacyVPNLifecycleControlling {
    func detectAndApplyRoutes() async {
        await detectAndApplyRoutesAsync()
    }

    func logLifecycleWarning(_ message: String) {
        log(.warning, message)
    }
}
