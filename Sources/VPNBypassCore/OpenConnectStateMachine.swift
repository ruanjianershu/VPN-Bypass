import Foundation

enum OpenConnectFailure: String, Error, Codable, Equatable, Sendable {
    case prerequisite
    case missingCredential
    case authenticationRejected
    case conflictingVPN
    case transientNetwork
    case tunnelReadiness
    case routingDegraded

    var isRetryable: Bool {
        switch self {
        case .transientNetwork, .tunnelReadiness:
            true
        case .prerequisite,
             .missingCredential,
             .authenticationRejected,
             .conflictingVPN,
             .routingDegraded:
            false
        }
    }
}

enum OpenConnectConnectionState: Equatable, Sendable {
    case disabled
    case needsConfiguration
    case needsCredential
    case disconnected(manualSuppression: Bool)
    case waitingForNetwork
    case disconnectingConflictingVPN
    case connecting(attempt: UInt64)
    case connected(sessionID: String)
    case connectedDegraded(sessionID: String, failedDestinations: [String])
    case reconnecting(attempt: Int, delay: TimeInterval)
    case stopping(manual: Bool)
    case authenticationFailed
    case configurationFailed
    case conflictFailed
    case runtimeFailed(OpenConnectFailure)
}

enum OpenConnectEvent: Equatable, Sendable {
    case beginConnect(attempt: UInt64)
    case waitForNetwork
    case tunnelReady(sessionID: String)
    case routesDegraded([String])
    case routesRecovered(sessionID: String)
    case failed(OpenConnectFailure)
    case retryScheduled(attempt: Int)
    case manualDisconnect
    case stopped
}

struct OpenConnectRetryPolicy {
    static let schedule: [TimeInterval] = [2, 5, 10, 30, 60]

    static func delay(forAttempt attempt: Int) -> TimeInterval {
        schedule[min(max(attempt, 0), schedule.count - 1)]
    }
}

struct OpenConnectStateMachine {
    func reduce(
        state: OpenConnectConnectionState,
        event: OpenConnectEvent
    ) -> OpenConnectConnectionState {
        switch event {
        case .beginConnect(let attempt):
            switch state {
            case .needsCredential,
                 .disconnected,
                 .waitingForNetwork,
                 .reconnecting,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return .connecting(attempt: attempt)
            case .disabled,
                 .needsConfiguration,
                 .disconnectingConflictingVPN,
                 .connecting,
                 .connected,
                 .connectedDegraded,
                 .stopping:
                return state
            }

        case .waitForNetwork:
            switch state {
            case .disconnected, .connecting, .reconnecting:
                return .waitingForNetwork
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connected,
                 .connectedDegraded,
                 .stopping,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }

        case .tunnelReady(let sessionID):
            switch state {
            case .connecting:
                return .connected(sessionID: sessionID)
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .disconnected,
                 .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connected,
                 .connectedDegraded,
                 .reconnecting,
                 .stopping,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }

        case .routesDegraded(let failedDestinations):
            switch state {
            case .connected(let sessionID):
                return .connectedDegraded(
                    sessionID: sessionID,
                    failedDestinations: failedDestinations
                )
            case .connectedDegraded(let sessionID, _):
                return .connectedDegraded(
                    sessionID: sessionID,
                    failedDestinations: failedDestinations
                )
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .disconnected,
                 .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connecting,
                 .reconnecting,
                 .stopping,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }

        case .routesRecovered(let sessionID):
            switch state {
            case .connectedDegraded(let currentSessionID, _)
                where currentSessionID == sessionID:
                return .connected(sessionID: currentSessionID)
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .disconnected,
                 .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connecting,
                 .connected,
                 .connectedDegraded,
                 .reconnecting,
                 .stopping,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }

        case .failed(let failure):
            switch state {
            case .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connecting,
                 .reconnecting:
                return failureState(for: failure)
            case .connected(let sessionID):
                if failure == .routingDegraded {
                    return .connectedDegraded(
                        sessionID: sessionID,
                        failedDestinations: []
                    )
                }
                return failureState(for: failure)
            case .connectedDegraded(let sessionID, let failedDestinations):
                if failure == .routingDegraded {
                    return .connectedDegraded(
                        sessionID: sessionID,
                        failedDestinations: failedDestinations
                    )
                }
                return failureState(for: failure)
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .disconnected,
                 .stopping,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }

        case .retryScheduled(let attempt):
            switch state {
            case .runtimeFailed(let failure) where failure.isRetryable:
                return .reconnecting(
                    attempt: attempt,
                    delay: OpenConnectRetryPolicy.delay(forAttempt: attempt)
                )
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .disconnected,
                 .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connecting,
                 .connected,
                 .connectedDegraded,
                 .reconnecting,
                 .stopping,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }

        case .manualDisconnect:
            switch state {
            case .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connecting,
                 .connected,
                 .connectedDegraded,
                 .reconnecting:
                return .stopping(manual: true)
            case .stopping(manual: false):
                return .stopping(manual: true)
            case .disconnected:
                return .disconnected(manualSuppression: true)
            case .runtimeFailed(let failure) where failure.isRetryable:
                return .disconnected(manualSuppression: true)
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .stopping,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }

        case .stopped:
            switch state {
            case .stopping(let manual):
                return .disconnected(manualSuppression: manual)
            case .disabled,
                 .needsConfiguration,
                 .needsCredential,
                 .disconnected,
                 .waitingForNetwork,
                 .disconnectingConflictingVPN,
                 .connecting,
                 .connected,
                 .connectedDegraded,
                 .reconnecting,
                 .authenticationFailed,
                 .configurationFailed,
                 .conflictFailed,
                 .runtimeFailed:
                return state
            }
        }
    }

    private func failureState(
        for failure: OpenConnectFailure
    ) -> OpenConnectConnectionState {
        switch failure {
        case .prerequisite:
            return .runtimeFailed(.prerequisite)
        case .missingCredential:
            return .needsCredential
        case .authenticationRejected:
            return .authenticationFailed
        case .conflictingVPN:
            return .conflictFailed
        case .transientNetwork:
            return .runtimeFailed(.transientNetwork)
        case .tunnelReadiness:
            return .runtimeFailed(.tunnelReadiness)
        case .routingDegraded:
            return .runtimeFailed(.routingDegraded)
        }
    }
}
