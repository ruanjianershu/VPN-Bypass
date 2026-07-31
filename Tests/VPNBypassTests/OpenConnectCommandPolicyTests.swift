import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectCommandPolicyTests: XCTestCase {
    private let runtimeRoot = "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime"

    func testCommandContainsNoPasswordAndUsesTrustedPaths() throws {
        let request = OpenConnectStartRequest.fixture
        let command = try OpenConnectCommandPolicy.build(
            request: request,
            runtimeRoot: runtimeRoot
        )

        XCTAssertEqual(
            command.executable.path,
            runtimeRoot + "/bin/openconnect"
        )
        XCTAssertEqual(
            command.workingDirectory.path,
            OpenConnectCommandPolicy.sessionDirectory
        )
        XCTAssertTrue(command.arguments.contains("--passwd-on-stdin"))
        XCTAssertTrue(command.arguments.contains("--non-inter"))
        XCTAssertFalse(command.arguments.joined().contains("test-password"))
        XCTAssertNil(command.environment["DYLD_LIBRARY_PATH"])
        XCTAssertNil(command.environment["HTTPS_PROXY"])
        XCTAssertEqual(command.environment["HOME"], "/var/empty")
        XCTAssertEqual(command.environment["LC_ALL"], "C")
        XCTAssertEqual(command.environment["LANG"], "C")
        XCTAssertEqual(command.environment["VPNBYPASS_SESSION_DIR"], OpenConnectCommandPolicy.sessionDirectory)
        XCTAssertEqual(command.environment["SSL_CERT_FILE"], runtimeRoot + "/etc/ca-bundle.pem")
    }

    func testCommandHasExactSafeArgumentOrderAndConfirmedPin() throws {
        let pin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        let profile = OpenConnectProfile(
            serverURL: "https://vpn.example.com/group",
            username: "alice",
            serverCertificatePin: pin,
            confirmedServerCertificatePin: pin
        )
        let validatedProfile = try profile.validated()
        let request = OpenConnectStartRequest(
            sessionID: "session",
            validatedProfile: validatedProfile,
            serverPhysicalRoutes: [.fixture]
        )
        let command = try OpenConnectCommandPolicy.build(request: request, runtimeRoot: runtimeRoot)
        XCTAssertEqual(command.arguments, [
            "--protocol=anyconnect",
            "--non-inter",
            "--user=alice",
            "--passwd-on-stdin",
            "--useragent=Cisco AnyConnect VPN Agent for Mac OS X 5.0.01242",
            "--os=mac-intel",
            "--cafile=" + runtimeRoot + "/etc/ca-bundle.pem",
            "--servercert=pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "--script=" + runtimeRoot + "/libexec/vpn-bypass-vpnc-adapter",
            "https://vpn.example.com/group"
        ])
    }

    func testCommandRejectsUnsafeRuntimeRootsAndInvalidRequests() {
        let request = OpenConnectStartRequest.fixture
        for root in [
            "relative/runtime",
            runtimeRoot + "/../escape",
            runtimeRoot + "\n",
            runtimeRoot + "\r",
            runtimeRoot + "\0",
            runtimeRoot + "\t",
            runtimeRoot + String(UnicodeScalar(0x7f)!)
        ] {
            XCTAssertThrowsError(try OpenConnectCommandPolicy.build(request: request, runtimeRoot: root))
        }

        let invalidPayload = try! JSONSerialization.data(withJSONObject: [
            "sessionID": request.sessionID,
            "endpoint": request.endpoint,
            "username": request.username,
            "compatibilityPreset": request.compatibilityPreset.rawValue,
            "serverCertificatePin": "no-cert-check",
            "serverPhysicalRoutes": [[
                "address": "198.51.100.10",
                "interface": "en0",
                "gateway": "link#4"
            ]]
        ])
        XCTAssertThrowsError(try OpenConnectStartRequest.decode(invalidPayload))
    }

    func testCommandPassesFieldsAsSingleArguments() throws {
        let request = OpenConnectStartRequest(
            sessionID: "session",
            endpoint: "https://vpn.example.com",
            username: "alice --script=/tmp/pwn",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverPhysicalRoutes: [.fixture]
        )
        let command = try OpenConnectCommandPolicy.build(request: request, runtimeRoot: runtimeRoot)
        XCTAssertTrue(command.arguments.contains("--user=alice --script=/tmp/pwn"))
    }
}

private extension OpenConnectStartRequest {
    static var fixture: Self {
        Self(
            sessionID: "session",
            endpoint: "https://vpn.example.com/group",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverPhysicalRoutes: [.fixture]
        )
    }
}

private extension ManagedServerRouteSnapshot {
    static var fixture: Self {
        Self(address: "198.51.100.10", interface: "en0", gateway: "link#4")
    }
}
