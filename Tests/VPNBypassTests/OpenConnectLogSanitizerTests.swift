import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectLogSanitizerTests: XCTestCase {
    func testSanitizerRedactsPasswordsCookiesAndAuthorization() {
        let secret = Data("known-secret".utf8)
        let input = """
        password=known-secret
        Set-Cookie: webvpn=abc123
        Authorization: Bearer token-value
        """
        let output = OpenConnectLogSanitizer.redact(input, secrets: [secret])
        XCTAssertFalse(output.contains("known-secret"))
        XCTAssertFalse(output.contains("abc123"))
        XCTAssertFalse(output.contains("token-value"))
        XCTAssertTrue(output.contains("[REDACTED]"))
    }

    func testFieldMatchingIsCaseInsensitiveButAvoidsUseragentAndTokenizer() {
        let input = "user=alice\nUSER: bob\nX-CSTP-Cookie: abc\nuseragent=KeepMe\ntokenizer=KeepToo\nordinary sentence user value"
        let output = OpenConnectLogSanitizer.redact(input, secrets: [])
        XCTAssertFalse(output.contains("alice"))
        XCTAssertFalse(output.contains("bob"))
        XCTAssertFalse(output.contains("abc"))
        XCTAssertTrue(output.contains("useragent=KeepMe"))
        XCTAssertTrue(output.contains("tokenizer=KeepToo"))
        XCTAssertTrue(output.contains("ordinary sentence user value"))
    }

    func testSensitiveFieldRedactionNeverCopiesFollowingLineData() {
        let input = "password=secret user=alice token=abc useragent=KeepMe tokenizer=KeepToo\n"
        let output = OpenConnectLogSanitizer.redact(input, secrets: [])
        XCTAssertEqual(output, "password=[REDACTED]\n")

        let headers = OpenConnectLogSanitizer.redact(
            "Authorization: Bearer abc Cookie: webvpn=xyz ordinary=keep\n",
            secrets: []
        )
        XCTAssertFalse(headers.contains("Bearer abc"))
        XCTAssertFalse(headers.contains("webvpn=xyz"))
        XCTAssertTrue(headers.hasSuffix("[REDACTED]\n"))

        let authTokenHeader = OpenConnectLogSanitizer.redact(
            "X-Auth-Token: secret ordinary=keep\n",
            secrets: []
        )
        XCTAssertFalse(authTokenHeader.contains("secret"))
        let csrfTokenHeader = OpenConnectLogSanitizer.redact(
            "ordinary=keep X-CSRF-Token=csrf ordinary2=keep\n",
            secrets: []
        )
        XCTAssertFalse(csrfTokenHeader.contains("csrf"))
    }

    func testGenericCredentialsWithSpacesAreRedactedThroughLineEnd() {
        for input in [
            "password=foo bar secret\n",
            "passwd:foo bar secret\n",
            "username=alice example secret\n",
            "user=alice example secret\n",
            "token=abc def secret\n"
        ] {
            let output = OpenConnectLogSanitizer.redact(input, secrets: [])
            let field = input.split(whereSeparator: { $0 == "=" || $0 == ":" }).first!
            let separator = input.contains("=") ? "=" : ":"
            XCTAssertEqual(output, "\(field)\(separator)[REDACTED]\n")
            XCTAssertFalse(output.contains("secret"))
        }
    }

    func testTokenBearingHeaderVariantsAreRedacted() {
        for input in [
            "X-Token: abc\n",
            "Auth-Token=abc\n",
            "Proxy-Authorization: Bearer abc\n",
            "X-API-Token: abc\n",
            "X-ID-Token: abc\n"
        ] {
            let output = OpenConnectLogSanitizer.redact(input, secrets: [])
            XCTAssertFalse(output.contains("abc"), "leaked token in \(output)")
            XCTAssertTrue(output.hasSuffix("[REDACTED]\n"))
        }
    }

    func testStreamingLineBufferIsBoundedWhenNoNewlineArrives() {
        var sanitizer = OpenConnectLogSanitizer(secrets: [Data("secret".utf8)])
        let retained = sanitizer.consume(Data(repeating: 0x78, count: 8 * 1024 * 1024))
        XCTAssertTrue(retained.isEmpty)
        let completed = sanitizer.consume(Data("secret\n".utf8))
        XCTAssertEqual(completed, "[TRUNCATED]\n")
    }

    func testStaticRedactionBoundsEightMiBUnterminatedInputBeforeCopying() {
        var input = Data(repeating: 0x78, count: 8 * 1024 * 1024)
        input.append(contentsOf: Data("password=do-not-leak".utf8))

        let output = OpenConnectLogSanitizer.redactData(input, secrets: [Data("do-not-leak".utf8)])

        XCTAssertEqual(output, Data("[TRUNCATED]".utf8))
        XCTAssertLessThanOrEqual(output.count, OpenConnectLogSanitizer.maximumLineBytes)
        XCTAssertFalse(output.contains(Data("do-not-leak".utf8)))
    }

    func testExactSecretsSupportOverlapsAndNonUTF8() {
        let output = OpenConnectLogSanitizer.redact(
            Data([0xFF, 0xFE, 0x61, 0x62, 0x63, 0x61, 0x62, 0x63]),
            secrets: [Data("abc".utf8), Data("ab".utf8), Data([0xFF, 0xFE])]
        )
        XCTAssertEqual(output, "[REDACTED][REDACTED][REDACTED]")
    }

    func testEachLineIsBoundedAndDiagnosticTailRetainsOnlyNewestCompleteLines() {
        let line = String(repeating: "x", count: 4_097)
        let output = OpenConnectLogSanitizer.redact(line, secrets: [])
        XCTAssertEqual(output, "[TRUNCATED]")

        var sanitizer = OpenConnectLogSanitizer(secrets: [])
        let lines = (0..<20).map { "line-\($0)-" + String(repeating: "x", count: 4_000) + "\n" }
        let tail = sanitizer.consume(lines.joined())
        XCTAssertLessThanOrEqual(tail.utf8.count, OpenConnectLogSanitizer.maximumDiagnosticTailBytes)
        XCTAssertFalse(tail.contains("line-0-"))
        XCTAssertTrue(tail.contains("line-19-"))
    }

    func testStaticRedactionBoundsTotalMultilineOutputAndRetainsNewestLines() {
        let input = (0..<70_000)
            .map { "line-\($0)-secret\n" }
            .joined()

        let output = OpenConnectLogSanitizer.redactData(
            Data(input.utf8),
            secrets: [Data("secret".utf8)]
        )

        XCTAssertLessThanOrEqual(
            output.count,
            OpenConnectLogSanitizer.maximumDiagnosticTailBytes
        )
        XCTAssertFalse(output.contains(Data("secret".utf8)))
        XCTAssertFalse(output.contains(Data("line-0-".utf8)))
        XCTAssertTrue(output.contains(Data("line-69999-".utf8)))
    }
}
