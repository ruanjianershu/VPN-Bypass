import XCTest
@testable import VPNBypassCore

final class DNSPacketTests: XCTestCase {
    func testReadsFirstQuestion() throws {
        let packet = makeQuery(name: "Api.Example.COM", type: 1)

        let question = try DNSPacket.firstQuestion(in: packet)

        XCTAssertEqual(question.name, "api.example.com")
        XCTAssertEqual(question.type, 1)
    }

    func testReadsPlainAAnswerWithTTL() throws {
        let packet = makeAResponse(name: "api.example.com", address: [203, 0, 113, 7], ttl: 300)

        XCTAssertEqual(
            try DNSPacket.ipv4Answers(in: packet),
            [DNSIPv4Answer(owner: "api.example.com", address: "203.0.113.7", ttl: 300)]
        )
    }

    func testReadsCompressedAnswerName() throws {
        var packet = makeHeader(questionCount: 1, answerCount: 1)
        appendName("www.example.com", to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0xC00C, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(60, to: &packet)
        appendUInt16(4, to: &packet)
        packet.append(contentsOf: [198, 51, 100, 9])

        XCTAssertEqual(
            try DNSPacket.ipv4Answers(in: packet).map(\.address),
            ["198.51.100.9"]
        )
    }

    func testIgnoresCNAMEAndReturnsFollowingARecord() throws {
        var packet = makeHeader(questionCount: 1, answerCount: 2)
        appendName("www.example.com", to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)

        appendUInt16(0xC00C, to: &packet)
        appendUInt16(5, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(120, to: &packet)
        var alias = Data()
        appendName("edge.example.net", to: &alias)
        appendUInt16(UInt16(alias.count), to: &packet)
        packet.append(alias)

        appendName("edge.example.net", to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(45, to: &packet)
        appendUInt16(4, to: &packet)
        packet.append(contentsOf: [192, 0, 2, 44])

        XCTAssertEqual(
            try DNSPacket.ipv4Answers(in: packet),
            [DNSIPv4Answer(owner: "edge.example.net", address: "192.0.2.44", ttl: 45)]
        )
    }

    func testReadsCNAMETargetAndTTL() throws {
        var packet = makeHeader(questionCount: 1, answerCount: 1)
        appendName("www.example.com", to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)

        appendUInt16(0xC00C, to: &packet)
        appendUInt16(5, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(120, to: &packet)
        var alias = Data()
        appendName("Edge.Example.NET", to: &alias)
        appendUInt16(UInt16(alias.count), to: &packet)
        packet.append(alias)

        XCTAssertEqual(
            try DNSPacket.cnameAnswers(in: packet),
            [DNSCNAMEAnswer(owner: "www.example.com", target: "edge.example.net", ttl: 120)]
        )
    }

    func testAAAAOnlyResponseReturnsNoIPv4Answers() throws {
        var packet = makeHeader(questionCount: 1, answerCount: 1)
        appendName("v6.example.com", to: &packet)
        appendUInt16(28, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0xC00C, to: &packet)
        appendUInt16(28, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(60, to: &packet)
        appendUInt16(16, to: &packet)
        packet.append(contentsOf: Array(repeating: 0, count: 15) + [1])

        XCTAssertTrue(try DNSPacket.ipv4Answers(in: packet).isEmpty)
    }

    func testRejectsCompressionPointerLoop() {
        var packet = makeHeader(questionCount: 1, answerCount: 0)
        appendUInt16(0xC00C, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)

        XCTAssertThrowsError(try DNSPacket.firstQuestion(in: packet))
    }

    func testRejectsTruncatedPacketAndRecord() {
        XCTAssertThrowsError(try DNSPacket.firstQuestion(in: Data([0, 1, 2])))

        var packet = makeHeader(questionCount: 1, answerCount: 1)
        appendName("x.example", to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0xC00C, to: &packet)
        appendUInt16(1, to: &packet)
        XCTAssertThrowsError(try DNSPacket.ipv4Answers(in: packet))
    }

    func testResponseMustMatchTransactionAndQuestion() {
        let query = makeQuery(name: "api.example.com", type: 1)
        var response = makeAResponse(
            name: "api.example.com",
            address: [203, 0, 113, 7],
            ttl: 60
        )
        XCTAssertTrue(DNSPacket.isResponse(response, to: query))

        response[1] ^= 0x01
        XCTAssertFalse(DNSPacket.isResponse(response, to: query))

        response = makeAResponse(
            name: "other.example.com",
            address: [203, 0, 113, 7],
            ttl: 60
        )
        XCTAssertFalse(DNSPacket.isResponse(response, to: query))

        response = query
        XCTAssertFalse(DNSPacket.isResponse(response, to: query))
    }

    func testDeterministicMalformedSlicesNeverTrap() {
        var state: UInt32 = 0x12345678
        for length in 0...256 {
            var bytes: [UInt8] = []
            for _ in 0..<length {
                state = state &* 1_664_525 &+ 1_013_904_223
                bytes.append(UInt8(truncatingIfNeeded: state >> 16))
            }
            let data = Data(bytes)
            _ = try? DNSPacket.firstQuestion(in: data)
            _ = try? DNSPacket.ipv4Answers(in: data)
            _ = try? DNSPacket.cnameAnswers(in: data)
        }
    }

    private func makeQuery(name: String, type: UInt16) -> Data {
        var packet = makeHeader(questionCount: 1, answerCount: 0, flags: 0x0100)
        appendName(name, to: &packet)
        appendUInt16(type, to: &packet)
        appendUInt16(1, to: &packet)
        return packet
    }

    private func makeAResponse(name: String, address: [UInt8], ttl: UInt32) -> Data {
        var packet = makeHeader(questionCount: 1, answerCount: 1)
        appendName(name, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0xC00C, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(ttl, to: &packet)
        appendUInt16(UInt16(address.count), to: &packet)
        packet.append(contentsOf: address)
        return packet
    }

    private func makeHeader(
        questionCount: UInt16,
        answerCount: UInt16,
        flags: UInt16 = 0x8180
    ) -> Data {
        var packet = Data()
        appendUInt16(0x1234, to: &packet)
        appendUInt16(flags, to: &packet)
        appendUInt16(questionCount, to: &packet)
        appendUInt16(answerCount, to: &packet)
        appendUInt16(0, to: &packet)
        appendUInt16(0, to: &packet)
        return packet
    }

    private func appendName(_ name: String, to data: inout Data) {
        for label in name.split(separator: ".") {
            data.append(UInt8(label.utf8.count))
            data.append(contentsOf: label.utf8)
        }
        data.append(0)
    }

    private func appendUInt16(_ value: UInt16, to data: inout Data) {
        data.append(UInt8(value >> 8))
        data.append(UInt8(value & 0xFF))
    }

    private func appendUInt32(_ value: UInt32, to data: inout Data) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
}
