import XCTest
@testable import VPNBypassCore

final class SuffixDNSProxyTests: XCTestCase {
    func testInstallsRouteBeforeReturningAnswer() async {
        let events = EventLog()
        let exchange = makeExchange(
            name: "api.example.com",
            address: [203, 0, 113, 11],
            ttl: 60
        )
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: exchange,
            installRoute: { address, _ in
                await events.append("route:\(address)")
                return true
            },
            removeRoute: { _ in true }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))
        await events.append("complete")

        let snapshot = await events.snapshot()
        XCTAssertEqual(snapshot, ["route:203.0.113.11", "complete"])
    }

    func testSuffixMatchHonorsLabelBoundaryAndRoot() async {
        let events = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { query in
                let question = try DNSPacket.firstQuestion(in: query)
                switch question.name {
                case "example.com":
                    return self.makeResponse(
                        name: question.name,
                        address: [192, 0, 2, 1],
                        ttl: 60
                    )
                case "api.example.com":
                    return self.makeResponse(
                        name: question.name,
                        address: [192, 0, 2, 2],
                        ttl: 60
                    )
                default:
                    return self.makeResponse(
                        name: question.name,
                        address: [192, 0, 2, 3],
                        ttl: 60
                    )
                }
            },
            installRoute: { address, _ in
                await events.append(address)
                return true
            },
            removeRoute: { _ in true }
        )

        _ = await handler.handle(makeQuery(name: "example.com"))
        _ = await handler.handle(makeQuery(name: "api.example.com"))
        _ = await handler.handle(makeQuery(name: "badexample.com"))

        let routed = await events.snapshot()
        XCTAssertEqual(routed, ["192.0.2.1", "192.0.2.2"])
    }

    func testCNAMEAliasIsRegisteredBeforeResponseAndAliasQueryGetsRoute() async {
        let events = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { query in
                let question = try DNSPacket.firstQuestion(in: query)
                if question.name == "api.example.com" {
                    return self.makeCNAMEResponse(
                        name: question.name,
                        target: "edge.example.net",
                        ttl: 120
                    )
                }
                return self.makeResponse(
                    name: question.name,
                    address: [192, 0, 2, 88],
                    ttl: 60
                )
            },
            installRoute: { address, _ in
                await events.append("route:\(address)")
                return true
            },
            removeRoute: { _ in true },
            registerAliases: { aliases in
                await events.append("aliases:\(aliases.joined(separator: ","))")
                return true
            }
        )

        let first = await handler.handle(makeQuery(name: "api.example.com"))
        await events.append("first-response")
        let second = await handler.handle(makeQuery(name: "edge.example.net"))
        let eventSnapshot = await events.snapshot()

        XCTAssertEqual(first[3] & 0x0F, 0)
        XCTAssertEqual(second[3] & 0x0F, 0)
        XCTAssertEqual(
            eventSnapshot,
            ["aliases:edge.example.net", "first-response", "route:192.0.2.88"]
        )
    }

    func testCNAMERegistrationFailureReturnsSERVFAIL() async {
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { query in
                self.makeCNAMEResponse(
                    name: try DNSPacket.firstQuestion(in: query).name,
                    target: "edge.example.net",
                    ttl: 120
                )
            },
            installRoute: { _, _ in true },
            removeRoute: { _ in true },
            registerAliases: { _ in false }
        )

        let response = await handler.handle(makeQuery(name: "api.example.com"))

        XCTAssertEqual(response[3] & 0x0F, 2)
    }

    func testUpstreamFailureReturnsSERVFAIL() async {
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { _ in throw TestFailure.upstream },
            installRoute: { _, _ in true },
            removeRoute: { _ in true }
        )

        let response = await handler.handle(makeQuery(name: "api.example.com"))

        XCTAssertGreaterThanOrEqual(response.count, 12)
        XCTAssertEqual(response[3] & 0x0F, 2)
        XCTAssertEqual(try? DNSPacket.firstQuestion(in: response).name, "api.example.com")
    }

    func testMismatchedUpstreamResponseReturnsSERVFAILWithoutRouting() async {
        let attempts = Counter()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { _ in
                self.makeResponse(
                    name: "other.example.com",
                    address: [192, 0, 2, 99],
                    ttl: 60
                )
            },
            installRoute: { _, _ in
                await attempts.increment()
                return true
            },
            removeRoute: { _ in true }
        )

        let response = await handler.handle(makeQuery(name: "api.example.com"))

        XCTAssertEqual(response[3] & 0x0F, 2)
        let count = await attempts.value()
        XCTAssertEqual(count, 0)
    }

    func testRouteFailureReturnsSERVFAILWithoutAAnswerAndRetriesLater() async {
        let attempts = Counter()
        let exchange = makeExchange(
            name: "api.example.com",
            address: [198, 51, 100, 8],
            ttl: 60
        )
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: exchange,
            installRoute: { _, _ in
                await attempts.increment()
                return false
            },
            removeRoute: { _ in true }
        )
        let query = makeQuery(name: "api.example.com")
        let first = await handler.handle(query)
        let second = await handler.handle(query)
        let attemptCount = await attempts.value()
        XCTAssertEqual(first[3] & 0x0F, 2)
        XCTAssertEqual(second[3] & 0x0F, 2)
        XCTAssertEqual(answerCount(in: first), 0)
        XCTAssertEqual(answerCount(in: second), 0)
        XCTAssertEqual(attemptCount, 2)
    }

    func testCachedLeaseRevalidatesBeforeEveryDirectAnswer() async {
        let attempts = Counter()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: makeExchange(
                name: "api.example.com",
                address: [198, 51, 100, 8],
                ttl: 60
            ),
            installRoute: { _, _ in
                let attempt = await attempts.incrementAndGet()
                return attempt == 1 ? .owned : .conflict
            },
            removeRoute: { _ in true }
        )
        let query = makeQuery(name: "api.example.com")

        let first = await handler.handle(query)
        let second = await handler.handle(query)

        XCTAssertEqual(first[3] & 0x0F, 0)
        XCTAssertEqual(second[3] & 0x0F, 2)
        let attemptCount = await attempts.value()
        XCTAssertEqual(attemptCount, 2)
    }

    func testMatchingSuffixAAAAQueryReturnsNoDataWithoutRouting() async {
        let attempts = Counter()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { query in self.makeAAAAResponse(for: query) },
            installRoute: { _, _ in
                await attempts.increment()
                return true
            },
            removeRoute: { _ in true }
        )

        let query = makeQuery(name: "api.example.com", type: 28)
        let response = await handler.handle(query)

        XCTAssertEqual(response[3] & 0x0F, 0)
        XCTAssertEqual(answerCount(in: response), 0)
        XCTAssertEqual(try? DNSPacket.firstQuestion(in: response), try? DNSPacket.firstQuestion(in: query))
        let attemptCount = await attempts.value()
        XCTAssertEqual(attemptCount, 0)
    }

    func testUnrelatedAAnswerIsNotRouted() async {
        let attempts = Counter()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { _ in
                self.makeResponse(
                    question: "api.example.com",
                    records: [.a(owner: "unrelated.example.net", address: [192, 0, 2, 44])]
                )
            },
            installRoute: { _, _ in
                await attempts.increment()
                return true
            },
            removeRoute: { _ in true }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))

        let attemptCount = await attempts.value()
        XCTAssertEqual(attemptCount, 0)
    }

    func testUnrelatedCNAMEIsNotRegistered() async {
        let aliases = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { _ in
                self.makeResponse(
                    question: "api.example.com",
                    records: [.cname(owner: "unrelated.example.net", target: "edge.example.net")]
                )
            },
            installRoute: { _, _ in true },
            removeRoute: { _ in true },
            registerAliases: { values in
                await aliases.append(values.joined(separator: ","))
                return true
            }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))

        let registrations = await aliases.snapshot()
        XCTAssertEqual(registrations, [])
    }

    func testCNAMECycleReturnsSERVFAILWithoutRouteOrAliasRegistration() async {
        let routes = Counter()
        let aliases = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { _ in
                self.makeResponse(
                    question: "api.example.com",
                    records: [
                        .cname(owner: "api.example.com", target: "edge.example.net"),
                        .cname(owner: "edge.example.net", target: "api.example.com")
                    ]
                )
            },
            installRoute: { _, _ in
                await routes.increment()
                return true
            },
            removeRoute: { _ in true },
            registerAliases: { values in
                await aliases.append(values.joined(separator: ","))
                return true
            }
        )

        let response = await handler.handle(makeQuery(name: "api.example.com"))

        XCTAssertEqual(response[3] & 0x0F, 2)
        let routeCount = await routes.value()
        let registrations = await aliases.snapshot()
        XCTAssertEqual(routeCount, 0)
        XCTAssertEqual(registrations, [])
    }

    func testExistingRoutesAreNeverReleasedAfterSuffixInstallRefusal() async {
        let removed = EventLog()
        for existingGateway in ["192.168.1.1", "10.0.0.1"] {
            let handler = SuffixDNSRequestHandler(
                suffixes: ["example.com"],
                exchange: makeExchange(
                    name: "api.example.com",
                    address: [198, 51, 100, 9],
                    ttl: 60
                ),
                installRoute: { _, _ in
                    // The helper reports an existing route (whether direct or VPN) as
                    // unowned; it must neither be replaced nor removed by suffix cleanup.
                    _ = existingGateway
                    return false
                },
                removeRoute: { address in
                    await removed.append(address)
                    return true
                }
            )

            let response = await handler.handle(makeQuery(name: "api.example.com"))
            XCTAssertEqual(response[3] & 0x0F, 2)
            let failedStops = await handler.stop()
            XCTAssertEqual(failedStops, [])
        }

        let removedRoutes = await removed.snapshot()
        XCTAssertEqual(removedRoutes, [])
    }

    func testBorrowedDynamicRouteIsUsableButNeverReleased() async {
        let removed = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: makeExchange(
                name: "api.example.com",
                address: [198, 51, 100, 9],
                ttl: 60
            ),
            installRoute: { _, _ in .borrowed },
            removeRoute: { address in
                await removed.append(address)
                return true
            }
        )

        let response = await handler.handle(makeQuery(name: "api.example.com"))
        let failedStops = await handler.stop()

        XCTAssertEqual(response[3] & 0x0F, 0)
        XCTAssertEqual(failedStops, [])
        let removedRoutes = await removed.snapshot()
        XCTAssertEqual(removedRoutes, [])
    }

    func testCNAMEChainRoutesOnlyTheFinalOwnerARecord() async {
        let routes = EventLog()
        let aliases = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { _ in
                self.makeResponse(
                    question: "api.example.com",
                    records: [
                        .cname(owner: "api.example.com", target: "edge.example.net"),
                        .a(owner: "edge.example.net", address: [198, 51, 100, 9]),
                        .a(owner: "unrelated.example.net", address: [203, 0, 113, 44])
                    ]
                )
            },
            installRoute: { address, _ in
                await routes.append(address)
                return true
            },
            removeRoute: { _ in true },
            registerAliases: { values in
                await aliases.append(values.joined(separator: ","))
                return true
            }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))

        let installedRoutes = await routes.snapshot()
        let registrations = await aliases.snapshot()
        XCTAssertEqual(installedRoutes, ["198.51.100.9"])
        XCTAssertEqual(registrations, ["edge.example.net"])
    }

    func testSuccessfulRouteIsRevalidatedForEachAnswer() async {
        let attempts = Counter()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: makeExchange(
                name: "api.example.com",
                address: [203, 0, 113, 5],
                ttl: 60
            ),
            installRoute: { _, _ in
                await attempts.increment()
                return true
            },
            removeRoute: { _ in true }
        )
        let query = makeQuery(name: "api.example.com")

        _ = await handler.handle(query)
        _ = await handler.handle(query)

        let attemptCount = await attempts.value()
        XCTAssertEqual(attemptCount, 2)
    }

    func testExpiredLeaseSweepRemovesOwnedRoute() async {
        let removed = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: makeExchange(
                name: "api.example.com",
                address: [203, 0, 113, 6],
                ttl: 60
            ),
            installRoute: { _, _ in true },
            removeRoute: { address in
                await removed.append(address)
                return true
            }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))
        await handler.removeExpiredRoutes(at: Date().addingTimeInterval(61))

        let removedRoutes = await removed.snapshot()
        XCTAssertEqual(removedRoutes, ["203.0.113.6"])
    }

    func testExpiredLeaseRemovalFailureIsRetried() async {
        let attempts = Counter()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: makeExchange(
                name: "api.example.com",
                address: [203, 0, 113, 7],
                ttl: 60
            ),
            installRoute: { _, _ in true },
            removeRoute: { _ in
                await attempts.increment()
                return await attempts.value() > 1
            }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))
        await handler.removeExpiredRoutes(at: Date().addingTimeInterval(61))
        await handler.removeExpiredRoutes(at: Date().addingTimeInterval(3_600))

        let removalAttempts = await attempts.value()
        let failedAtStop = await handler.stop()
        XCTAssertEqual(removalAttempts, 2)
        XCTAssertEqual(failedAtStop, [])
    }

    func testStopRemovesOnlyRoutesOwnedByHandler() async {
        let removed = EventLog()
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: makeExchange(
                name: "api.example.com",
                address: [192, 0, 2, 55],
                ttl: 60
            ),
            installRoute: { _, _ in true },
            removeRoute: { address in
                await removed.append(address)
                return true
            }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))
        await handler.stop()
        await handler.stop()

        let removedRoutes = await removed.snapshot()
        XCTAssertEqual(removedRoutes, ["192.0.2.55"])
    }

    func testStopReturnsRoutesWhoseRemovalFailed() async {
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: makeExchange(
                name: "api.example.com",
                address: [192, 0, 2, 56],
                ttl: 60
            ),
            installRoute: { _, _ in true },
            removeRoute: { _ in false }
        )

        _ = await handler.handle(makeQuery(name: "api.example.com"))
        let failed = await handler.stop()

        XCTAssertEqual(failed, ["192.0.2.56"])
    }

    func testLoopbackProxyServesUDPAndTCP() async throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/dig") else {
            throw XCTSkip("dig is unavailable")
        }
        let handler = SuffixDNSRequestHandler(
            suffixes: ["example.com"],
            exchange: { query in self.makeResponse(for: query, address: [203, 0, 113, 77]) },
            installRoute: { _, _ in true },
            removeRoute: { _ in true }
        )

        var runningProxy: SuffixDNSProxy?
        let base = 54_000 + (ProcessInfo.processInfo.processIdentifier % 500)
        for candidate in base..<(base + 20) {
            let proxy = SuffixDNSProxy(port: UInt16(candidate), handler: handler)
            do {
                try proxy.start()
                runningProxy = proxy
                break
            } catch {
                await proxy.stop()
            }
        }
        let proxy = try XCTUnwrap(runningProxy, "could not reserve a UDP/TCP test port")
        defer { Task { await proxy.stop() } }

        XCTAssertEqual(try runDig(port: proxy.port, tcp: false), "203.0.113.77")
        XCTAssertEqual(try runDig(port: proxy.port, tcp: true), "203.0.113.77")
        await proxy.stop()
    }

    private func makeExchange(
        name: String,
        address: [UInt8],
        ttl: UInt32
    ) -> SuffixDNSRequestHandler.Exchange {
        { _ in self.makeResponse(name: name, address: address, ttl: ttl) }
    }

    private func makeQuery(name: String, type: UInt16 = 1) -> Data {
        var packet = Data()
        appendUInt16(0x1234, to: &packet)
        appendUInt16(0x0100, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0, to: &packet)
        appendUInt16(0, to: &packet)
        appendUInt16(0, to: &packet)
        appendName(name, to: &packet)
        appendUInt16(type, to: &packet)
        appendUInt16(1, to: &packet)
        return packet
    }

    private func makeCNAMEResponse(name: String, target: String, ttl: UInt32) -> Data {
        var packet = Data()
        appendUInt16(0x1234, to: &packet)
        appendUInt16(0x8180, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0, to: &packet)
        appendUInt16(0, to: &packet)
        appendName(name, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0xC00C, to: &packet)
        appendUInt16(5, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(ttl, to: &packet)
        var alias = Data()
        appendName(target, to: &alias)
        appendUInt16(UInt16(alias.count), to: &packet)
        packet.append(alias)
        return packet
    }

    private func makeResponse(name: String, address: [UInt8], ttl: UInt32) -> Data {
        var packet = Data()
        appendUInt16(0x1234, to: &packet)
        appendUInt16(0x8180, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0, to: &packet)
        appendUInt16(0, to: &packet)
        appendName(name, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(0xC00C, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt32(ttl, to: &packet)
        appendUInt16(4, to: &packet)
        packet.append(contentsOf: address)
        return packet
    }

    private func makeResponse(for query: Data, address: [UInt8]) -> Data {
        var response = query
        response[2] = 0x81
        response[3] = 0x80
        response[6] = 0
        response[7] = 1
        response[8] = 0
        response[9] = 0
        response[10] = 0
        response[11] = 0
        appendUInt16(0xC00C, to: &response)
        appendUInt16(1, to: &response)
        appendUInt16(1, to: &response)
        appendUInt32(60, to: &response)
        appendUInt16(4, to: &response)
        response.append(contentsOf: address)
        return response
    }

    private enum TestRecord {
        case a(owner: String, address: [UInt8], ttl: UInt32 = 60)
        case cname(owner: String, target: String, ttl: UInt32 = 60)
    }

    private func makeResponse(question: String, records: [TestRecord]) -> Data {
        var packet = Data()
        appendUInt16(0x1234, to: &packet)
        appendUInt16(0x8180, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(UInt16(records.count), to: &packet)
        appendUInt16(0, to: &packet)
        appendUInt16(0, to: &packet)
        appendName(question, to: &packet)
        appendUInt16(1, to: &packet)
        appendUInt16(1, to: &packet)
        for record in records {
            switch record {
            case let .a(owner, address, ttl):
                appendName(owner, to: &packet)
                appendUInt16(1, to: &packet)
                appendUInt16(1, to: &packet)
                appendUInt32(ttl, to: &packet)
                appendUInt16(UInt16(address.count), to: &packet)
                packet.append(contentsOf: address)
            case let .cname(owner, target, ttl):
                appendName(owner, to: &packet)
                appendUInt16(5, to: &packet)
                appendUInt16(1, to: &packet)
                appendUInt32(ttl, to: &packet)
                var targetData = Data()
                appendName(target, to: &targetData)
                appendUInt16(UInt16(targetData.count), to: &packet)
                packet.append(targetData)
            }
        }
        return packet
    }

    private func makeAAAAResponse(for query: Data) -> Data {
        var response = query
        response[2] = 0x81
        response[3] = 0x80
        response[6] = 0
        response[7] = 1
        response[8] = 0
        response[9] = 0
        response[10] = 0
        response[11] = 0
        appendUInt16(0xC00C, to: &response)
        appendUInt16(28, to: &response)
        appendUInt16(1, to: &response)
        appendUInt32(60, to: &response)
        appendUInt16(16, to: &response)
        response.append(contentsOf: Array(repeating: 0, count: 15) + [1])
        return response
    }

    private func answerCount(in response: Data) -> UInt16 {
        (UInt16(response[6]) << 8) | UInt16(response[7])
    }

    private func runDig(port: UInt16, tcp: Bool) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/dig")
        process.arguments = [
            "@127.0.0.1", "-p", String(port), "+short", "+time=1",
            "+tries=1", "+noedns"
        ] + (tcp ? ["+tcp"] : []) + ["api.example.com", "A"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        let output = String(
            data: pipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8
        ) ?? ""
        XCTAssertEqual(process.terminationStatus, 0, output)
        return output.trimmingCharacters(in: .whitespacesAndNewlines)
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

private enum TestFailure: Error {
    case upstream
}

private actor EventLog {
    private var events: [String] = []

    func append(_ event: String) {
        events.append(event)
    }

    func snapshot() -> [String] {
        events
    }
}

private actor Counter {
    private var count = 0

    func increment() {
        count += 1
    }

    func incrementAndGet() -> Int {
        count += 1
        return count
    }

    func value() -> Int {
        count
    }
}
