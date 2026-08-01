import Foundation

enum RoutingHealth: String, Codable, Equatable, Sendable {
    case healthy
    case degraded
    case fatal
}

struct SplitRouteApplyReport: Equatable, Sendable {
    let installedDestinations: Set<String>
    let failedDestinations: Set<String>
    let routeError: String?
    let scopedDNSSuffixes: Set<String>
    let scopedDNSError: String?
    let serverRouteRecursive: Bool

    var health: RoutingHealth {
        if serverRouteRecursive { return .fatal }
        if !failedDestinations.isEmpty || routeError != nil || scopedDNSError != nil { return .degraded }
        return .healthy
    }

    init(
        installedDestinations: Set<String> = [],
        failedDestinations: Set<String> = [],
        routeError: String? = nil,
        scopedDNSSuffixes: Set<String> = [],
        scopedDNSError: String? = nil,
        serverRouteRecursive: Bool = false
    ) {
        self.installedDestinations = installedDestinations
        self.failedDestinations = failedDestinations
        self.routeError = routeError
        self.scopedDNSSuffixes = scopedDNSSuffixes
        self.scopedDNSError = scopedDNSError
        self.serverRouteRecursive = serverRouteRecursive
    }

    func withScopedDNS(suffixes: Set<String>, error: String?) -> Self {
        SplitRouteApplyReport(
            installedDestinations: installedDestinations,
            failedDestinations: failedDestinations,
            routeError: routeError,
            scopedDNSSuffixes: suffixes,
            scopedDNSError: error,
            serverRouteRecursive: serverRouteRecursive
        )
    }
}

@MainActor
protocol ManagedSplitRouteApplying: AnyObject {
    func applyConfiguredDirectState(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport

    func removeConfiguredDirectState(sessionID: String) async
}

@MainActor
protocol SplitRouteSessionControlling: AnyObject {
    func activate(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport

    func deactivate(sessionID: String) async

    func retry(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport
}

@MainActor
final class SplitRouteSessionController: SplitRouteSessionControlling {
    private let routes: ManagedSplitRouteApplying

    convenience init() {
        self.init(routes: RouteManager.shared)
    }

    init(routes: ManagedSplitRouteApplying) {
        self.routes = routes
    }

    func activate(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport {
        await routes.applyConfiguredDirectState(
            sessionID: sessionID,
            expectedVPNInterface: expectedVPNInterface,
            serverIPs: serverIPs
        )
    }

    func deactivate(sessionID: String) async {
        await routes.removeConfiguredDirectState(sessionID: sessionID)
    }

    func retry(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport {
        await routes.applyConfiguredDirectState(
            sessionID: sessionID,
            expectedVPNInterface: expectedVPNInterface,
            serverIPs: serverIPs
        )
    }
}

extension RouteManager: ManagedSplitRouteApplying {}
