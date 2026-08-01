import Foundation

@MainActor
protocol OpenConnectProfileProviding {
    var profile: OpenConnectProfile? { get }
}

struct RouteManagerOpenConnectProfileProvider: OpenConnectProfileProviding {
    var profile: OpenConnectProfile? {
        RouteManager.shared.config.openConnectProfile
    }
}

struct OpenConnectLeaseHandle: Sendable {
    private let cancelHandler: @Sendable () -> Void

    init(_ cancelHandler: @escaping @Sendable () -> Void) {
        self.cancelHandler = cancelHandler
    }

    func cancel() {
        cancelHandler()
    }
}

protocol OpenConnectLeaseRenewing: AnyObject {
    func start(
        sessionID: String,
        generation: UInt64,
        helper: OpenConnectHelperServing
    ) async -> OpenConnectLeaseHandle
}

protocol OpenConnectRetryScheduling: AnyObject {
    func scheduleRetry(attempt: Int, delay: TimeInterval) async
}

final class PeriodicOpenConnectLeaseRenewer: OpenConnectLeaseRenewing {
    private let interval: TimeInterval

    init(interval: TimeInterval = 5) {
        self.interval = interval
    }

    func start(
        sessionID: String,
        generation: UInt64,
        helper: OpenConnectHelperServing
    ) async -> OpenConnectLeaseHandle {
        let interval = self.interval
        let task = Task.detached {
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: UInt64(max(0.1, min(interval, 60)) * 1_000_000_000))
                    try await helper.renewLease(OpenConnectLeaseRequest(
                        sessionID: sessionID,
                        generation: generation
                    ))
                } catch {
                    return
                }
            }
        }
        return OpenConnectLeaseHandle { task.cancel() }
    }
}

final class DefaultOpenConnectRetryScheduler: OpenConnectRetryScheduling {
    func scheduleRetry(attempt: Int, delay: TimeInterval) async {
        guard delay > 0 else {
            await Task.yield()
            return
        }
        try? await Task.sleep(nanoseconds: UInt64(min(delay, 60) * 1_000_000_000))
    }
}

@MainActor
final class OpenConnectController: ObservableObject {
    static let shared = OpenConnectController()

    @Published private(set) var state: OpenConnectConnectionState = .disconnected(
        manualSuppression: false
    )
    @Published private(set) var lastSanitizedMessage: String?
    @Published private(set) var credentialPresent = false

    private let profileProvider: OpenConnectProfileProviding
    private let credentialStore: OpenConnectCredentialStoring
    private let helper: OpenConnectHelperServing
    private let cisco: CiscoConflictControlling
    private let serverRoutes: ManagedVPNServerRouteControlling
    private let tunnelProbe: ManagedTunnelProbing
    private let splitRoutes: SplitRouteSessionControlling
    private let leaseRenewer: OpenConnectLeaseRenewing
    private let retryScheduler: OpenConnectRetryScheduling
    private let stateMachine = OpenConnectStateMachine()

    private var attemptID: UInt64 = 0
    private(set) var currentAttemptID: UInt64 = 0
    private(set) var retryScheduleCount = 0
    private var sessionID: String?
    private var leaseHandle: OpenConnectLeaseHandle?
    private var retryAttempt = 0
    private var manuallyDisconnected = false

    convenience init() {
        let helper = OpenConnectHelperClient()
        self.init(
            profileProvider: RouteManagerOpenConnectProfileProvider(),
            credentialStore: OpenConnectCredentialStore(securityMode: .localClassicKeychain),
            helper: helper,
            cisco: CiscoClientController(),
            serverRoutes: ManagedVPNServerRouteController(),
            tunnelProbe: OpenConnectTunnelProbe(helper: helper),
            splitRoutes: SplitRouteSessionController(),
            leaseRenewer: PeriodicOpenConnectLeaseRenewer(),
            retryScheduler: DefaultOpenConnectRetryScheduler()
        )
    }

    init(
        profileProvider: OpenConnectProfileProviding,
        credentialStore: OpenConnectCredentialStoring,
        helper: OpenConnectHelperServing,
        cisco: CiscoConflictControlling,
        serverRoutes: ManagedVPNServerRouteControlling,
        tunnelProbe: ManagedTunnelProbing,
        splitRoutes: SplitRouteSessionControlling,
        leaseRenewer: OpenConnectLeaseRenewing,
        retryScheduler: OpenConnectRetryScheduling,
        initialSessionID: String? = nil
    ) {
        self.profileProvider = profileProvider
        self.credentialStore = credentialStore
        self.helper = helper
        self.cisco = cisco
        self.serverRoutes = serverRoutes
        self.tunnelProbe = tunnelProbe
        self.splitRoutes = splitRoutes
        self.leaseRenewer = leaseRenewer
        self.retryScheduler = retryScheduler
        self.sessionID = initialSessionID
        if let initialSessionID {
            self.state = .connected(sessionID: initialSessionID)
        }
    }

    func applicationDidLaunch(networkAvailable: Bool) async {
        guard let profile = profileProvider.profile else {
            state = .needsConfiguration
            return
        }
        guard profile.enabled else {
            state = .disabled
            return
        }
        guard profile.autoConnectAtLogin else {
            state = .disconnected(manualSuppression: false)
            return
        }
        await connect(networkAvailable: networkAvailable)
    }

    func refreshConfigurationStatus() {
        switch state {
        case .connecting,
             .connected,
             .connectedDegraded,
             .disconnectingConflictingVPN,
             .reconnecting,
             .stopping,
             .waitingForNetwork:
            return
        case .disabled,
             .needsConfiguration,
             .needsCredential,
             .disconnected,
             .authenticationFailed,
             .configurationFailed,
             .conflictFailed,
             .runtimeFailed:
            break
        }

        guard let profile = profileProvider.profile else {
            credentialPresent = false
            state = .needsConfiguration
            return
        }

        guard profile.enabled else {
            state = .disabled
            return
        }

        let validatedProfile: ValidatedOpenConnectProfile
        do {
            validatedProfile = try profile.validated()
            credentialPresent = try credentialStore.contains(for: validatedProfile.id)
        } catch {
            state = .configurationFailed
            lastSanitizedMessage = "OpenConnect profile is invalid"
            return
        }

        lastSanitizedMessage = nil
        state = credentialPresent
            ? .disconnected(manualSuppression: manuallyDisconnected)
            : .needsCredential
    }

    func connect(networkAvailable: Bool = true) async {
        manuallyDisconnected = false
        guard let profile = profileProvider.profile else {
            state = .needsConfiguration
            return
        }
        guard profile.enabled else {
            state = .disabled
            return
        }
        guard networkAvailable else {
            state = .waitingForNetwork
            return
        }

        let validatedProfile: ValidatedOpenConnectProfile
        do {
            validatedProfile = try profile.validated()
            credentialPresent = try credentialStore.contains(for: validatedProfile.id)
        } catch {
            state = .configurationFailed
            lastSanitizedMessage = "OpenConnect profile is invalid"
            return
        }

        attemptID &+= 1
        let attempt = attemptID
        currentAttemptID = attempt
        state = stateMachine.reduce(state: state, event: .beginConnect(attempt: attempt))

        do {
            try await helper.ensureRuntimeReady()
            guard isCurrent(attempt) else { return }

            guard let credential = try credentialStore.read(for: validatedProfile.id) else {
                state = .needsCredential
                credentialPresent = false
                return
            }
            credentialPresent = true
            guard isCurrent(attempt) else { return }

            guard await cisco.disconnectAndWait(timeout: 20) else {
                state = .conflictFailed
                return
            }
            guard isCurrent(attempt) else { return }

            let physicalServerRoutes = try await serverRoutes.resolveAndSnapshot(
                endpoint: validatedProfile.url
            )
            guard isCurrent(attempt) else { return }

            let request = OpenConnectStartRequest(
                sessionID: "managed-\(attempt)",
                validatedProfile: validatedProfile,
                serverPhysicalRoutes: physicalServerRoutes
            )
            let startStatus = try await helper.start(request: request, password: credential)
            let liveSessionID = startStatus.sessionID ?? request.sessionID
            sessionID = liveSessionID
            guard isCurrent(attempt) else {
                _ = try? await helper.stop(sessionID: liveSessionID, reason: .supersededAttempt)
                return
            }

            leaseHandle = await leaseRenewer.start(
                sessionID: liveSessionID,
                generation: attempt,
                helper: helper
            )
            guard isCurrent(attempt) else {
                leaseHandle?.cancel()
                _ = try? await helper.stop(sessionID: liveSessionID, reason: .supersededAttempt)
                return
            }

            let ready = try await tunnelProbe.waitUntilReady(
                sessionID: liveSessionID,
                serverIPs: physicalServerRoutes.map(\.address),
                timeout: 30
            )
            guard isCurrent(attempt) else {
                leaseHandle?.cancel()
                _ = try? await helper.stop(sessionID: liveSessionID, reason: .supersededAttempt)
                return
            }

            try await serverRoutes.verifyStillPhysical(
                physicalServerRoutes,
                expectedVPNInterface: ready.interface
            )
            guard isCurrent(attempt) else {
                leaseHandle?.cancel()
                _ = try? await helper.stop(sessionID: liveSessionID, reason: .supersededAttempt)
                return
            }

            let splitReport = await splitRoutes.activate(
                sessionID: liveSessionID,
                expectedVPNInterface: ready.interface,
                serverIPs: ready.serverIPs
            )
            guard isCurrent(attempt) else {
                leaseHandle?.cancel()
                await splitRoutes.deactivate(sessionID: liveSessionID)
                _ = try? await helper.stop(sessionID: liveSessionID, reason: .supersededAttempt)
                return
            }

            switch splitReport.health {
            case .healthy:
                state = .connected(sessionID: liveSessionID)
                retryAttempt = 0
            case .degraded:
                state = .connectedDegraded(
                    sessionID: liveSessionID,
                    failedDestinations: Array(splitReport.failedDestinations).sorted()
                )
            case .fatal:
                await splitRoutes.deactivate(sessionID: liveSessionID)
                _ = try? await helper.stop(sessionID: liveSessionID, reason: .supersededAttempt)
                state = .runtimeFailed(.routingDegraded)
            }
        } catch let failure as OpenConnectFailure {
            publishFailure(failure)
        } catch let failure as OpenConnectTunnelProbeError {
            switch failure {
            case .timedOut:
                publishFailure(.tunnelReadiness)
            case .failed(let openConnectFailure):
                publishFailure(openConnectFailure)
            }
        } catch let failure as ManagedVPNServerRouteError {
            switch failure {
            case .recursiveVPNRoute:
                publishFailure(.tunnelReadiness)
            default:
                publishFailure(.prerequisite)
            }
        } catch {
            publishFailure(.prerequisite)
        }
    }

    func disconnect() async {
        manuallyDisconnected = true
        attemptID &+= 1
        currentAttemptID = attemptID
        leaseHandle?.cancel()
        leaseHandle = nil

        let oldSession = sessionID
        state = stateMachine.reduce(state: state, event: .manualDisconnect)
        if let oldSession {
            await splitRoutes.deactivate(sessionID: oldSession)
            _ = try? await helper.stop(sessionID: oldSession, reason: .user)
        }
        sessionID = nil
        state = .disconnected(manualSuppression: true)
    }

    func handleUnexpectedTunnelLoss(_ failure: OpenConnectFailure) async {
        attemptID &+= 1
        currentAttemptID = attemptID
        leaseHandle?.cancel()
        leaseHandle = nil

        let oldSession = sessionID
        if let oldSession {
            await splitRoutes.deactivate(sessionID: oldSession)
            _ = try? await helper.stop(sessionID: oldSession, reason: .supersededAttempt)
        }
        sessionID = nil

        guard profileProvider.profile?.autoReconnect == true,
              !manuallyDisconnected,
              failure.isRetryable else {
            state = .disconnected(manualSuppression: false)
            return
        }

        retryScheduleCount += 1
        let delay = OpenConnectRetryPolicy.delay(forAttempt: retryAttempt)
        state = .reconnecting(attempt: retryAttempt, delay: delay)
        await retryScheduler.scheduleRetry(attempt: retryAttempt, delay: delay)
        retryAttempt += 1
    }

    func shutdown() async {
        leaseHandle?.cancel()
        leaseHandle = nil
        if let sessionID {
            await splitRoutes.deactivate(sessionID: sessionID)
            _ = try? await helper.stop(sessionID: sessionID, reason: .appTermination)
        }
        sessionID = nil
    }

    private func isCurrent(_ attempt: UInt64) -> Bool {
        attempt == currentAttemptID
    }

    private func publishFailure(_ failure: OpenConnectFailure) {
        state = stateMachine.reduce(state: state, event: .failed(failure))
        lastSanitizedMessage = failure.rawValue
    }
}

extension OpenConnectController: OpenConnectLifecycleControlling {
    func networkChanged(available: Bool) async {
        guard available else {
            if sessionID != nil {
                await handleUnexpectedTunnelLoss(.transientNetwork)
            } else {
                state = .waitingForNetwork
            }
            return
        }

        switch state {
        case .waitingForNetwork,
             .reconnecting:
            await connect(networkAvailable: true)
        default:
            break
        }
    }

    func periodicRefresh() async {
        // Keep this hook explicit so managed mode never falls through to the
        // legacy route auto-apply path during the app's 30-second refresh.
    }

    func watchdog() async {
        // Managed tunnel loss is handled by the helper status/lease flow. The
        // watchdog intentionally stays on the managed branch without invoking
        // legacy route detection.
    }

    func prerequisiteFailed(_ message: String) {
        lastSanitizedMessage = message
        state = .runtimeFailed(.prerequisite)
    }
}
