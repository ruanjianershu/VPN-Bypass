import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectProfileTests: XCTestCase {
    private let validPin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private let changedPin = "pin-sha256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="

    func testValidProfilePreservesHTTPSHostPortAndPath() throws {
        let id = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
        let profile = OpenConnectProfile(
            id: id,
            displayName: "Managed VPN",
            serverURL: "https://vpn.example.com:10000/group",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: nil,
            confirmedServerCertificatePin: nil,
            autoConnectAtLogin: true,
            autoReconnect: true,
            enabled: true
        )

        let validated = try profile.validated()

        XCTAssertEqual(validated.id, id)
        XCTAssertEqual(validated.displayName, "Managed VPN")
        XCTAssertEqual(validated.url.scheme, "https")
        XCTAssertEqual(validated.url.host, "vpn.example.com")
        XCTAssertEqual(validated.url.port, 10_000)
        XCTAssertEqual(validated.url.path, "/group")
        XCTAssertEqual(validated.url.absoluteString, "https://vpn.example.com:10000/group")
        XCTAssertEqual(validated.username, "alice")
        XCTAssertEqual(validated.compatibilityPreset, .ciscoSecureClient5Mac)
        XCTAssertNil(validated.serverCertificatePin)
    }

    func testCompatibilityPresetUsesPinnedCiscoIdentity() {
        XCTAssertEqual(
            OpenConnectCompatibilityPreset.ciscoSecureClient5Mac.userAgent,
            "Cisco AnyConnect VPN Agent for Mac OS X 5.0.01242"
        )
        XCTAssertEqual(OpenConnectCompatibilityPreset.ciscoSecureClient5Mac.osIdentity, "mac-intel")
        XCTAssertEqual(OpenConnectCompatibilityPreset.allCases, [.ciscoSecureClient5Mac])
    }

    func testProfileRejectsEmbeddedCredentials() {
        assertValidationError(
            .embeddedCredentials,
            serverURL: "https://alice:secret@vpn.example.com"
        )
        assertValidationError(
            .embeddedCredentials,
            serverURL: "https://alice@vpn.example.com"
        )
    }

    func testProfileRejectsRawControlCharactersInEndpoint() {
        for scalarValue in Array(0...31) + [127] {
            let scalar = UnicodeScalar(scalarValue)!
            assertValidationThrows(
                serverURL: "https://vpn.example.com/group\(String(scalar))suffix",
                message: "Expected U+\(String(scalarValue, radix: 16)) to be rejected"
            )
        }
    }

    func testProfileRejectsPercentDecodedControlCharactersInPath() {
        for encodedControl in ["%00", "%09", "%0a", "%0D", "%7f", "%C2%85"] {
            assertValidationError(
                .invalidEndpointCharacters,
                serverURL: "https://vpn.example.com/\(encodedControl)--script"
            )
        }
    }

    func testProfileRejectsQueryAndFragment() {
        assertValidationError(
            .unsupportedQueryOrFragment,
            serverURL: "https://vpn.example.com/group?next=other"
        )
        assertValidationError(
            .unsupportedQueryOrFragment,
            serverURL: "https://vpn.example.com/group#fragment"
        )
    }

    func testProfileRejectsNonHTTPSAndInvalidHosts() {
        assertValidationError(.httpsRequired, serverURL: "http://vpn.example.com/group")
        assertValidationError(.httpsRequired, serverURL: "ftp://vpn.example.com/group")
        assertValidationThrows(serverURL: "https:///group")
        assertValidationThrows(serverURL: "https://vpn example.com/group")
        assertValidationThrows(serverURL: "https://vpn.example.com:99999/group")
    }

    func testProfileRejectsMalformedAndOversizedEndpoint() throws {
        assertValidationError(.invalidURL, serverURL: "")
        assertValidationError(.invalidURL, serverURL: "not a URL")

        let prefix = "https://vpn.example.com/"
        let maximum = prefix + String(repeating: "a", count: 2_048 - prefix.utf8.count)
        let validated = try OpenConnectProfile(
            serverURL: maximum,
            username: "alice"
        ).validated()
        XCTAssertEqual(validated.url.absoluteString.utf8.count, 2_048)

        assertValidationError(.invalidURL, serverURL: maximum + "a")
    }

    func testProfileRejectsInvalidDisplayNameAndUsername() throws {
        let maximumDisplayName = String(repeating: "d", count: 128)
        let maximumUsername = String(repeating: "u", count: 256)
        XCTAssertNoThrow(try OpenConnectProfile(
            displayName: maximumDisplayName,
            serverURL: "https://vpn.example.com",
            username: maximumUsername
        ).validated())

        for name in ["", String(repeating: "d", count: 129), "Managed\nVPN", "Managed\u{0}VPN"] {
            assertValidationError(.invalidDisplayName, displayName: name)
        }
        for username in ["", String(repeating: "u", count: 257), "alice\n--script=/tmp/pwn", "alice\u{0}root"] {
            assertValidationError(.invalidUsername, username: username)
        }
    }

    func testProfileLimitsDisplayNameAndUsernameByUTF8Bytes() {
        assertValidationError(
            .invalidDisplayName,
            displayName: String(repeating: "界", count: 43)
        )
        assertValidationError(
            .invalidUsername,
            username: String(repeating: "界", count: 86)
        )
    }

    func testCertificatePinAcceptsOnlyOpenConnectSHA256Format() {
        let invalidPins = [
            "",
            "invalid",
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA*=",
            "pin-sha1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ]

        for pin in invalidPins {
            var profile = makeProfile()
            profile.serverCertificatePin = pin
            profile.confirmedServerCertificatePin = pin
            XCTAssertThrowsError(try profile.validated(), "Expected invalid pin: \(pin)") { error in
                XCTAssertEqual(error as? OpenConnectProfileError, .invalidCertificatePin)
            }
        }
    }

    func testCertificatePinRequiresExactConfirmationOnFirstUseAndChange() throws {
        var profile = makeProfile()
        profile.serverCertificatePin = validPin

        XCTAssertThrowsError(try profile.validated()) { error in
            XCTAssertEqual(error as? OpenConnectProfileError, .unconfirmedCertificatePin)
        }

        profile.confirmCurrentCertificatePin()
        XCTAssertEqual(try profile.validated().serverCertificatePin, validPin)

        profile.serverCertificatePin = changedPin
        XCTAssertThrowsError(try profile.validated()) { error in
            XCTAssertEqual(error as? OpenConnectProfileError, .unconfirmedCertificatePin)
        }

        profile.confirmCurrentCertificatePin()
        XCTAssertEqual(try profile.validated().serverCertificatePin, changedPin)
    }

    func testProfileWithoutCertificatePinNeedsNoConfirmation() {
        let profile = makeProfile()
        XCTAssertNoThrow(try profile.validated())
    }

    func testCodableRoundTripPreservesOnlyNonSecretProfileFields() throws {
        let original = OpenConnectProfile(
            id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
            displayName: "Work VPN",
            serverURL: "https://vpn.example.com:10000/group",
            username: "alice",
            compatibilityPreset: .ciscoSecureClient5Mac,
            serverCertificatePin: validPin,
            confirmedServerCertificatePin: validPin,
            autoConnectAtLogin: false,
            autoReconnect: false,
            enabled: true
        )

        let data = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(OpenConnectProfile.self, from: data)
        XCTAssertEqual(decoded, original)

        var config = RouteManager.Config()
        config.openConnectProfile = original
        let configData = try JSONEncoder().encode(config)
        let configObject = try XCTUnwrap(JSONSerialization.jsonObject(with: configData) as? [String: Any])
        let object = try XCTUnwrap(configObject["openConnectProfile"] as? [String: Any])
        let forbiddenFragments = ["credential", "password", "cookie", "executable", "script", "argument"]
        for key in object.keys {
            XCTAssertFalse(
                forbiddenFragments.contains(where: { key.localizedCaseInsensitiveContains($0) }),
                "OpenConnect profile unexpectedly encoded sensitive/executable key \(key)"
            )
        }

        let reflectedLabels = Mirror(reflecting: original).children.compactMap(\.label)
        for label in reflectedLabels {
            XCTAssertFalse(
                forbiddenFragments.contains(where: { label.localizedCaseInsensitiveContains($0) }),
                "OpenConnect profile unexpectedly defines sensitive/executable field \(label)"
            )
        }
    }

    func testConfigWithManagedProfileDoesNotEncodeCredentialOrCommandFields() throws {
        var config = RouteManager.Config()
        config.openConnectProfile = makeProfile()

        let json = String(decoding: try JSONEncoder().encode(config), as: UTF8.self)
        for forbidden in ["credential", "password", "cookie", "executable", "script", "argument"] {
            XCTAssertFalse(
                json.localizedCaseInsensitiveContains("\"\(forbidden)\""),
                "Config unexpectedly encoded forbidden field \(forbidden)"
            )
        }
    }

    private func makeProfile() -> OpenConnectProfile {
        OpenConnectProfile(
            serverURL: "https://vpn.example.com/group",
            username: "alice"
        )
    }

    private func assertValidationError(
        _ expected: OpenConnectProfileError,
        displayName: String = "Managed VPN",
        serverURL: String = "https://vpn.example.com/group",
        username: String = "alice",
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(
            try OpenConnectProfile(
                displayName: displayName,
                serverURL: serverURL,
                username: username
            ).validated(),
            file: file,
            line: line
        ) { error in
            XCTAssertEqual(error as? OpenConnectProfileError, expected, file: file, line: line)
        }
    }

    private func assertValidationThrows(
        serverURL: String,
        message: String = "",
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(
            try OpenConnectProfile(
                serverURL: serverURL,
                username: "alice"
            ).validated(),
            message,
            file: file,
            line: line
        )
    }
}
