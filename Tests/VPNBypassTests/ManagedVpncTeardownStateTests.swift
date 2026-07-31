import Foundation
import XCTest
@testable import VPNBypassCore

final class ManagedVpncTeardownStateTests: XCTestCase {
    private func validState() -> ManagedVpncTeardownState {
        ManagedVpncTeardownState(
            sessionID: "session_01",
            environment: [
                "reason": "connect",
                "interface": "utun7",
                "VPN_GATEWAY": "192.0.2.1",
                "INTERNAL_IP4_ADDRESS": "10.0.0.4",
                "INTERNAL_IP4_NETMASK": "255.255.255.0",
                "INTERNAL_IP4_NETMASKLEN": "24",
                "INTERNAL_IP4_DNS": "10.0.0.53"
            ],
            defaultRouteSnapshot: "default 192.0.2.1",
            dnsSnapshot: "scoped utun7"
        )
    }

    func testAllowlistedStateRoundTripsAndHasBoundedEncoding() throws {
        let state = validState()
        let data = try state.encodedData()
        XCTAssertLessThanOrEqual(data.count, ManagedVpncTeardownState.maximumSerializedBytes)
        XCTAssertEqual(try ManagedVpncTeardownState.decode(data), state)
    }

    func testRejectsUnknownOrSensitiveEnvironmentKeys() {
        var unknown = validState()
        unknown.environment["HOME"] = "/tmp"
        XCTAssertThrowsError(try unknown.validated())

        var secret = validState()
        secret.environment["COOKIE"] = "secret"
        XCTAssertThrowsError(try secret.validated())
    }

    func testRejectsTraversalSessionIDsControlsAndOversizedValues() {
        var traversal = validState()
        traversal.sessionID = "../other"
        XCTAssertThrowsError(try traversal.validated())

        var controls = validState()
        controls.environment["reason"] = "disconnect\n--script=/tmp/pwn"
        XCTAssertThrowsError(try controls.validated())

        var oversized = validState()
        oversized.environment["VPN_GATEWAY"] = String(repeating: "a", count: 4097)
        XCTAssertThrowsError(try oversized.validated())
    }

    func testDisconnectStateRequiresDisconnectReasonAndCanBeRecovered() throws {
        var state = validState()
        state.environment["VPNGATEWAY"] = "192.0.2.1"
        state.environment["CISCO_SPLIT_INC"] = "1"
        state.environment["CISCO_SPLIT_INC_0_ADDR"] = "10.20.0.0"
        state.environment["CISCO_SPLIT_INC_0_MASK"] = "255.255.0.0"
        state.environment["CISCO_SPLIT_INC_0_MASKLEN"] = "16"
        state.environment["CISCO_IPV6_SPLIT_EXC"] = "1"
        state.environment["CISCO_IPV6_SPLIT_EXC_0_ADDR"] = "2001:db8::"
        state.environment["CISCO_IPV6_SPLIT_EXC_0_PREFIX"] = "64"
        state.environment["reason"] = "disconnect"
        XCTAssertNoThrow(try state.validated())

        state.environment["reason"] = "connect"
        XCTAssertNoThrow(try state.validated())
    }

    func testRejectsUnknownDynamicSplitKeyAndRequiresReasonForRecovery() {
        var unknown = validState()
        unknown.environment["CISCO_SPLIT_INC_0_SECRET"] = "not-allowed"
        XCTAssertThrowsError(try unknown.validated())

        var missingReason = validState()
        missingReason.environment.removeValue(forKey: "reason")
        XCTAssertThrowsError(try missingReason.validated())
    }

    func testRecoveryPreservesAllAllowlistedDynamicDisconnectVariables() throws {
        var state = validState()
        state.environment["VPNGATEWAY"] = "192.0.2.1"
        state.environment["CISCO_SPLIT_EXC"] = "1"
        state.environment["CISCO_SPLIT_EXC_0_ADDR"] = "10.30.0.0"
        state.environment["CISCO_SPLIT_EXC_0_MASKLEN"] = "16"
        let encoded = try state.encodedData()
        var recovered = try ManagedVpncTeardownState.decode(encoded)
        recovered.environment["reason"] = "disconnect"
        let validated = try recovered.validated()
        XCTAssertEqual(validated.environment["CISCO_SPLIT_EXC_0_ADDR"], "10.30.0.0")
        XCTAssertEqual(validated.environment["VPNGATEWAY"], "192.0.2.1")
        XCTAssertEqual(validated.environment["reason"], "disconnect")
    }

    func testTransientOpenConnectReasonsUseBoundedAllowlistWithoutPersistenceRequirement() {
        for reason in ["pre-init", "attempt-reconnect", "reconnect"] {
            XCTAssertNoThrow(try ManagedVpncTeardownState.validateEnvironment(
                [
                    "reason": reason,
                    "VPNBYPASS_SESSION_ID": "session_01",
                    "CISCO_DEF_DOMAIN": "corp.example"
                ],
                requireLifecycleReason: false
            ))
        }
        XCTAssertThrowsError(try ManagedVpncTeardownState.validateEnvironment(
            ["reason": "pre-init", "PASSWORD": "secret"],
            requireLifecycleReason: false
        ))
    }
}
