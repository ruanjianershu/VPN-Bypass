import XCTest
@testable import VPNBypassCore

final class OpenConnectStateMachineTests: XCTestCase {
    private let machine = OpenConnectStateMachine()

    func testTunnelReadyMovesConnectingToConnected() {
        XCTAssertEqual(
            machine.reduce(
                state: .connecting(attempt: 7),
                event: .tunnelReady(sessionID: "s1")
            ),
            .connected(sessionID: "s1")
        )
    }

    func testAuthenticationFailureNeverSchedulesRetry() {
        XCTAssertEqual(
            machine.reduce(
                state: .connecting(attempt: 1),
                event: .failed(.authenticationRejected)
            ),
            .authenticationFailed
        )
    }

    func testManualDisconnectSuppressesReconnectForSession() {
        XCTAssertEqual(
            machine.reduce(
                state: .connected(sessionID: "s1"),
                event: .manualDisconnect
            ),
            .stopping(manual: true)
        )
    }

    func testMatchingDegradedSessionRecoversWithoutTunnelRestart() {
        let state = OpenConnectConnectionState.connectedDegraded(
            sessionID: "s1",
            failedDestinations: ["22.50.0.0/16"]
        )

        XCTAssertEqual(
            machine.reduce(
                state: state,
                event: .routesRecovered(sessionID: "s1")
            ),
            .connected(sessionID: "s1")
        )
        XCTAssertEqual(
            machine.reduce(
                state: state,
                event: .routesRecovered(sessionID: "old")
            ),
            state
        )
    }

    func testPermanentFailuresMapToActionRequiredStatesWhileConnecting() {
        let cases: [(OpenConnectFailure, OpenConnectConnectionState)] = [
            (.prerequisite, .runtimeFailed(.prerequisite)),
            (.missingCredential, .needsCredential),
            (.authenticationRejected, .authenticationFailed),
            (.conflictingVPN, .conflictFailed),
            (.routingDegraded, .runtimeFailed(.routingDegraded))
        ]

        for (failure, expected) in cases {
            XCTAssertEqual(
                machine.reduce(
                    state: .connecting(attempt: 11),
                    event: .failed(failure)
                ),
                expected,
                "Unexpected terminal state for \(failure)"
            )
        }
    }

    func testRetryableFailuresWaitForExplicitRetryScheduling() {
        for failure in [OpenConnectFailure.transientNetwork, .tunnelReadiness] {
            let failed = machine.reduce(
                state: .connecting(attempt: 2),
                event: .failed(failure)
            )
            XCTAssertEqual(failed, .runtimeFailed(failure))

            XCTAssertEqual(
                machine.reduce(
                    state: failed,
                    event: .retryScheduled(attempt: 2)
                ),
                .reconnecting(attempt: 2, delay: 10)
            )
        }
    }

    func testOnlyRetryableRuntimeFailureCanScheduleReconnect() {
        let permanentFailures: [OpenConnectFailure] = [
            .prerequisite,
            .missingCredential,
            .authenticationRejected,
            .conflictingVPN,
            .routingDegraded
        ]

        for failure in permanentFailures {
            let state = OpenConnectConnectionState.runtimeFailed(failure)
            XCTAssertEqual(
                machine.reduce(
                    state: state,
                    event: .retryScheduled(attempt: 0)
                ),
                state,
                "Permanent failure \(failure) must not reconnect"
            )
        }
    }

    func testManualAndAutomaticStopsPreserveSuppressionIntent() {
        XCTAssertEqual(
            machine.reduce(
                state: .stopping(manual: true),
                event: .stopped
            ),
            .disconnected(manualSuppression: true)
        )
        XCTAssertEqual(
            machine.reduce(
                state: .stopping(manual: false),
                event: .stopped
            ),
            .disconnected(manualSuppression: false)
        )
        XCTAssertEqual(
            machine.reduce(
                state: .disconnected(manualSuppression: false),
                event: .manualDisconnect
            ),
            .disconnected(manualSuppression: true)
        )
        XCTAssertEqual(
            machine.reduce(
                state: .runtimeFailed(.transientNetwork),
                event: .manualDisconnect
            ),
            .disconnected(manualSuppression: true)
        )
    }

    func testManualDisconnectStopsEveryActivePhaseAndOverridesAutomaticStop() {
        let activeStates: [OpenConnectConnectionState] = [
            .waitingForNetwork,
            .disconnectingConflictingVPN,
            .connecting(attempt: 3),
            .connected(sessionID: "s1"),
            .connectedDegraded(
                sessionID: "s1",
                failedDestinations: ["internal.example.com"]
            ),
            .reconnecting(attempt: 2, delay: 10),
            .stopping(manual: false)
        ]

        for state in activeStates {
            XCTAssertEqual(
                machine.reduce(state: state, event: .manualDisconnect),
                .stopping(manual: true),
                "Manual stop intent was not preserved from \(state)"
            )
        }
    }

    func testExplicitConnectClearsManualSuppressionAndFailureStates() {
        let restartableStates: [OpenConnectConnectionState] = [
            .disconnected(manualSuppression: true),
            .waitingForNetwork,
            .reconnecting(attempt: 3, delay: 30),
            .needsCredential,
            .authenticationFailed,
            .configurationFailed,
            .conflictFailed,
            .runtimeFailed(.prerequisite)
        ]

        for state in restartableStates {
            XCTAssertEqual(
                machine.reduce(
                    state: state,
                    event: .beginConnect(attempt: 42)
                ),
                .connecting(attempt: 42),
                "Explicit connect did not restart from \(state)"
            )
        }
    }

    func testWaitForNetworkOnlyInterruptsConnectablePhases() {
        let connectableStates: [OpenConnectConnectionState] = [
            .disconnected(manualSuppression: false),
            .connecting(attempt: 9),
            .reconnecting(attempt: 1, delay: 5)
        ]

        for state in connectableStates {
            XCTAssertEqual(
                machine.reduce(state: state, event: .waitForNetwork),
                .waitingForNetwork
            )
        }

        let connected = OpenConnectConnectionState.connected(sessionID: "s1")
        XCTAssertEqual(
            machine.reduce(state: connected, event: .waitForNetwork),
            connected
        )
    }

    func testRoutesDegradedPreservesCurrentSessionAndUpdatesDestinations() {
        XCTAssertEqual(
            machine.reduce(
                state: .connected(sessionID: "s1"),
                event: .routesDegraded(["22.50.0.0/16"])
            ),
            .connectedDegraded(
                sessionID: "s1",
                failedDestinations: ["22.50.0.0/16"]
            )
        )

        XCTAssertEqual(
            machine.reduce(
                state: .connectedDegraded(
                    sessionID: "s1",
                    failedDestinations: ["old.example.com"]
                ),
                event: .routesDegraded(["new.example.com"])
            ),
            .connectedDegraded(
                sessionID: "s1",
                failedDestinations: ["new.example.com"]
            )
        )
    }

    func testRoutingFailureKeepsHealthyTunnelInDegradedState() {
        XCTAssertEqual(
            machine.reduce(
                state: .connected(sessionID: "s1"),
                event: .failed(.routingDegraded)
            ),
            .connectedDegraded(sessionID: "s1", failedDestinations: [])
        )

        let degraded = OpenConnectConnectionState.connectedDegraded(
            sessionID: "s1",
            failedDestinations: ["22.50.0.0/16"]
        )
        XCTAssertEqual(
            machine.reduce(
                state: degraded,
                event: .failed(.routingDegraded)
            ),
            degraded
        )
    }

    func testConnectedFailuresUseClassificationWithoutImplicitRetry() {
        for failure in [OpenConnectFailure.transientNetwork, .tunnelReadiness] {
            XCTAssertEqual(
                machine.reduce(
                    state: .connected(sessionID: "s1"),
                    event: .failed(failure)
                ),
                .runtimeFailed(failure)
            )
        }

        let cases: [(OpenConnectFailure, OpenConnectConnectionState)] = [
            (.prerequisite, .runtimeFailed(.prerequisite)),
            (.missingCredential, .needsCredential),
            (.authenticationRejected, .authenticationFailed),
            (.conflictingVPN, .conflictFailed)
        ]
        for (failure, expected) in cases {
            XCTAssertEqual(
                machine.reduce(
                    state: .connected(sessionID: "s1"),
                    event: .failed(failure)
                ),
                expected
            )
        }
    }

    func testLateEventsDoNotReviveStoppedOrSupersededSessions() {
        let stopping = OpenConnectConnectionState.stopping(manual: true)
        XCTAssertEqual(
            machine.reduce(
                state: stopping,
                event: .tunnelReady(sessionID: "old")
            ),
            stopping
        )
        XCTAssertEqual(
            machine.reduce(
                state: stopping,
                event: .retryScheduled(attempt: 3)
            ),
            stopping
        )

        let current = OpenConnectConnectionState.connected(sessionID: "current")
        XCTAssertEqual(
            machine.reduce(
                state: current,
                event: .tunnelReady(sessionID: "old")
            ),
            current
        )
        XCTAssertEqual(
            machine.reduce(
                state: current,
                event: .routesRecovered(sessionID: "old")
            ),
            current
        )
    }

    func testRepresentativeInvalidEventsAreNoOps() {
        let cases: [(OpenConnectConnectionState, OpenConnectEvent)] = [
            (.disabled, .beginConnect(attempt: 1)),
            (.needsConfiguration, .tunnelReady(sessionID: "s1")),
            (.needsCredential, .stopped),
            (.disconnected(manualSuppression: true), .retryScheduled(attempt: 0)),
            (.authenticationFailed, .routesDegraded(["22.50.0.0/16"])),
            (.configurationFailed, .routesRecovered(sessionID: "s1")),
            (.conflictFailed, .stopped),
            (.runtimeFailed(.prerequisite), .tunnelReady(sessionID: "s1"))
        ]

        for (state, event) in cases {
            XCTAssertEqual(
                machine.reduce(state: state, event: event),
                state,
                "Invalid event \(event) unexpectedly changed \(state)"
            )
        }
    }
}
