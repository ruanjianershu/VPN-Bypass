import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectDiagnosticStreamTests: XCTestCase {
    func testSecretSplitAcrossChunksIsRedactedAndFactsAreParsed() {
        var stream = OpenConnectDiagnosticStream(secretValues: [Data("known-secret".utf8)])

        XCTAssertEqual(stream.consume(Data("password=known-".utf8)), [])
        let emitted = stream.consume(Data("""
        secret
        CSTP connected. DPD 30
        Configured as 172.16.40.2, with SSL connected and DTLS disabled

        """.utf8))

        XCTAssertEqual(emitted, [
            "password=[REDACTED]",
            "CSTP connected. DPD 30",
            "Configured as 172.16.40.2, with SSL connected and DTLS disabled"
        ])
        XCTAssertTrue(stream.facts.cstpConnected)
        XCTAssertEqual(stream.facts.tunnelAddress, "172.16.40.2")
        XCTAssertFalse(stream.sanitizedTail.contains("known-secret"))
    }

    func testAuthenticationTerminalEventWipesExactSecretPattern() {
        let credential = SecureCredentialBuffer(Data("known-secret".utf8))
        var stream = OpenConnectDiagnosticStream(secretOwner: credential)

        XCTAssertTrue(stream.hasActiveExactSecretPatterns)
        stream.authenticationWindowDidEnd()

        XCTAssertFalse(stream.hasActiveExactSecretPatterns)
        XCTAssertTrue(credential.isZeroized)
        XCTAssertFalse(stream.consume(Data("password=known-secret\n".utf8)).joined(separator: "\n").contains("known-secret"))
    }

    func testAuthenticationTerminalEventDropsPendingSecretLine() {
        let credential = SecureCredentialBuffer(Data("known-secret".utf8))
        var stream = OpenConnectDiagnosticStream(secretOwner: credential)

        XCTAssertEqual(stream.consume(Data("diagnostic known-".utf8)), [])
        stream.authenticationWindowDidEnd()
        XCTAssertEqual(stream.consume(Data("secret\nnext line\n".utf8)), ["next line"])

        XCTAssertTrue(credential.isZeroized)
        XCTAssertFalse(stream.sanitizedTail.contains("known-secret"))
        XCTAssertFalse(stream.sanitizedTail.contains("known-"))
        XCTAssertFalse(stream.sanitizedTail.contains("secret"))
        XCTAssertTrue(stream.sanitizedTail.contains("next line"))
    }

    func testTerminalFailuresAreMappedWithoutRawOutput() {
        var rejected = OpenConnectDiagnosticStream(secretValues: [Data("secret".utf8)])
        _ = rejected.consume(Data("Login failed.\n".utf8))
        XCTAssertEqual(rejected.facts.failure, .authenticationRejected)

        var timeout = OpenConnectDiagnosticStream(secretValues: [])
        _ = timeout.consume(Data("SSL connection failure: Operation timed out\n".utf8))
        XCTAssertEqual(timeout.facts.failure, .transientNetwork)
    }

    func testFinishFlushesFinalUnterminatedDiagnostics() {
        var stream = OpenConnectDiagnosticStream(secretValues: [Data("secret".utf8)])

        XCTAssertEqual(stream.consume(Data("Login failed.".utf8)), [])
        XCTAssertEqual(stream.finish(), ["Login failed."])
        XCTAssertEqual(stream.facts.failure, .authenticationRejected)
        XCTAssertTrue(stream.sanitizedTail.contains("Login failed."))
    }

    func testOptionalDTLSTimeoutDoesNotFailCSTPConnectedSession() {
        var stream = OpenConnectDiagnosticStream(secretValues: [])

        _ = stream.consume(Data("CSTP connected. DPD 30\n".utf8))
        _ = stream.consume(Data("DTLS handshake timed out; continuing with CSTP\n".utf8))

        XCTAssertTrue(stream.facts.cstpConnected)
        XCTAssertNil(stream.facts.failure)
    }
}
