import XCTest
@testable import VPNBypassCore

final class VPNProcessDetectorTests: XCTestCase {

    func testOpenConnectProcessIsDetected() {
        let processes = """
        root 10477 /opt/homebrew/bin/openconnect --protocol=anyconnect vpn.example.com
        """

        XCTAssertEqual(VPNProcessDetector.classify(processes), .openConnect)
    }

    func testOpenConnectWinsOverResidentCiscoAgent() {
        let processes = """
        root 515 /opt/cisco/secureclient/bin/vpnagentd -execv_instance
        root 10477 /opt/homebrew/bin/openconnect --protocol=anyconnect vpn.example.com
        """

        XCTAssertEqual(VPNProcessDetector.classify(processes), .openConnect)
    }

    func testCiscoAgentIsDetectedWithoutOpenConnect() {
        let processes = """
        root 515 /opt/cisco/secureclient/bin/vpnagentd -execv_instance
        """

        XCTAssertEqual(VPNProcessDetector.classify(processes), .ciscoAnyConnect)
    }

    func testOpenVPNDetectionRemainsSupported() {
        let processes = """
        root 812 /usr/local/sbin/openvpn --config client.ovpn
        """

        XCTAssertEqual(VPNProcessDetector.classify(processes), .openVPN)
    }

    func testUnrelatedProcessesReturnNil() {
        XCTAssertNil(VPNProcessDetector.classify("501 Finder"))
    }
}
