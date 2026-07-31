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
}
