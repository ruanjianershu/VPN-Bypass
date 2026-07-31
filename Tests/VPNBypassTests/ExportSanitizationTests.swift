// ExportSanitizationTests.swift
// Coverage for the export credential-strip (VPN-Bypass-3sc.5): a shared/exported
// config must never carry proxy usernames/passwords (they leak when users attach
// exports to bug reports). The in-app config keeps them; Import re-prompts.

import XCTest
@testable import VPNBypassCore

final class ExportSanitizationTests: XCTestCase {

    func testSanitizedForExportClearsAllCredentials() throws {
        var cfg = RouteManager.Config()
        cfg.proxyConfig.enabled = true
        cfg.proxyConfig.server = "disp.oxylabs.io"
        cfg.proxyConfig.port = 8001
        cfg.proxyConfig.username = "secret-user"
        cfg.proxyConfig.password = "secret-pass"
        cfg.routes = [Route(name: "p", egress: .proxySOCKS5, proxyHost: "h", proxyPort: 1,
                            proxyUser: "route-user", proxyPass: "route-pass")]

        let s = cfg.sanitizedForExport()

        // Credentials cleared.
        XCTAssertEqual(s.proxyConfig.username, "")
        XCTAssertEqual(s.proxyConfig.password, "")
        XCTAssertNil(s.routes.first?.proxyUser)
        XCTAssertNil(s.routes.first?.proxyPass)

        // Non-credential config preserved.
        XCTAssertEqual(s.proxyConfig.server, "disp.oxylabs.io")
        XCTAssertEqual(s.proxyConfig.port, 8001)
        XCTAssertTrue(s.proxyConfig.enabled)
        XCTAssertEqual(s.routes.first?.proxyHost, "h")

        // Original untouched — the running app keeps its live credentials.
        XCTAssertEqual(cfg.proxyConfig.username, "secret-user")

        // The ENCODED export JSON contains none of the secret values.
        let json = String(data: try JSONEncoder().encode(s), encoding: .utf8)!
        XCTAssertFalse(json.contains("secret-user"))
        XCTAssertFalse(json.contains("secret-pass"))
        XCTAssertFalse(json.contains("route-user"))
        XCTAssertFalse(json.contains("route-pass"))
    }

    func testSanitizedForExportPreservesProfileButRequiresPinReconfirmation() throws {
        let pin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        var cfg = RouteManager.Config()
        cfg.openConnectProfile = OpenConnectProfile(
            id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
            displayName: "Work VPN",
            serverURL: "https://vpn.example.com:10000/group",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: pin,
            confirmedServerCertificatePin: pin,
            autoConnectAtLogin: false,
            autoReconnect: false,
            enabled: true
        )

        let sanitized = cfg.sanitizedForExport()
        let exportedProfile = try XCTUnwrap(sanitized.openConnectProfile)

        XCTAssertEqual(exportedProfile.id, cfg.openConnectProfile?.id)
        XCTAssertEqual(exportedProfile.displayName, "Work VPN")
        XCTAssertEqual(exportedProfile.serverURL, "https://vpn.example.com:10000/group")
        XCTAssertEqual(exportedProfile.username, "alice")
        XCTAssertEqual(exportedProfile.compatibilityPreset, .ciscoSecureClient5Mac)
        XCTAssertEqual(exportedProfile.serverCertificatePin, pin)
        XCTAssertNil(exportedProfile.confirmedServerCertificatePin)
        XCTAssertFalse(exportedProfile.autoConnectAtLogin)
        XCTAssertFalse(exportedProfile.autoReconnect)
        XCTAssertTrue(exportedProfile.enabled)

        XCTAssertThrowsError(try exportedProfile.validated()) { error in
            XCTAssertEqual(error as? OpenConnectProfileError, .unconfirmedCertificatePin)
        }

        XCTAssertEqual(cfg.openConnectProfile?.confirmedServerCertificatePin, pin)
    }
}
