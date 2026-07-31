// SuffixDNSProxy.swift
// Route-before-answer request handling for scoped suffix DNS. Network listeners
// are layered on this pure, injected handler so ordering and ownership stay
// deterministic under unit tests.

import Foundation
import Network

final class SuffixDNSRequestHandler: @unchecked Sendable {
    typealias Exchange = @Sendable (Data) async throws -> Data
    typealias InstallRoute = @Sendable (_ address: String, _ ttl: UInt32) async -> SuffixRoutePreparation
    typealias RemoveRoute = @Sendable (_ address: String) async -> Bool
    typealias RegisterAliases = @Sendable (_ aliases: [String]) async -> Bool

    private let exchange: Exchange
    private let installRoute: InstallRoute
    private let removeRoute: RemoveRoute
    private let registerAliases: RegisterAliases
    private let directNames: DirectDNSNameRegistry
    private let leases = SuffixRouteLeaseRegistry()

    init(
        suffixes: [String],
        exchange: @escaping Exchange,
        installRoute: @escaping InstallRoute,
        removeRoute: @escaping RemoveRoute,
        registerAliases: @escaping RegisterAliases = { _ in true }
    ) {
        self.exchange = exchange
        self.installRoute = installRoute
        self.removeRoute = removeRoute
        self.registerAliases = registerAliases
        self.directNames = DirectDNSNameRegistry(suffixes: suffixes)
    }

    convenience init(
        suffixes: [String],
        exchange: @escaping Exchange,
        installRoute: @escaping @Sendable (_ address: String, _ ttl: UInt32) async -> Bool,
        removeRoute: @escaping RemoveRoute,
        registerAliases: @escaping RegisterAliases = { _ in true }
    ) {
        self.init(suffixes: suffixes, exchange: exchange, installRoute: { address, ttl in
            await installRoute(address, ttl) ? .owned : .conflict
        }, removeRoute: removeRoute, registerAliases: registerAliases)
    }

    func handle(_ query: Data) async -> Data {
        guard let question = try? DNSPacket.firstQuestion(in: query) else {
            return DNSPacket.servfailResponse(for: query)
        }

        let isDirectName = await directNames.matches(question.name)
        if isDirectName, question.type == 28 {
            // IPv6 requires a separate route model. Do not forward AAAA through a
            // suffix-direct resolver that only guarantees IPv4 route-before-answer.
            return DNSPacket.noDataResponse(for: query)
        }

        let response: Data
        do {
            response = try await exchange(query)
        } catch {
            return DNSPacket.servfailResponse(for: query)
        }
        guard DNSPacket.isResponse(response, to: query) else {
            return DNSPacket.servfailResponse(for: query)
        }

        guard isDirectName else {
            return response
        }
        guard let cnameAnswers = try? DNSPacket.cnameAnswers(in: response),
              let answers = try? DNSPacket.ipv4Answers(in: response) else {
            return DNSPacket.servfailResponse(for: query)
        }

        guard let chain = Self.answerChain(
            from: question.name,
            cnameAnswers: cnameAnswers,
            ipv4Answers: answers
        ) else {
            return DNSPacket.servfailResponse(for: query)
        }

        let now = Date()
        await removeExpiredRoutes(at: now)

        var seen: Set<String> = []
        for answer in chain.ipv4Answers where seen.insert(answer.address).inserted {
            guard await leases.ensureRoute(
                address: answer.address,
                ttl: answer.ttl,
                at: now,
                install: installRoute
            ) != .conflict else {
                return DNSPacket.servfailResponse(for: query)
            }
        }

        if !chain.aliasTargets.isEmpty,
           !(await directNames.register(chain.aliasTargets, using: registerAliases)) {
            return DNSPacket.servfailResponse(for: query)
        }
        return response
    }

    func removeExpiredRoutes(at now: Date = Date()) async {
        await leases.removeExpired(at: now, remove: removeRoute)
    }

    @discardableResult
    func stop() async -> [String] {
        let owned = await leases.stopAndTakeOwnedRoutes()
        var failed: [String] = []
        for address in owned.sorted() {
            if !(await removeRoute(address)) {
                failed.append(address)
            }
        }
        return failed
    }

    static func matches(_ hostname: String, suffixes: Set<String>) -> Bool {
        let name = hostname.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return suffixes.contains { suffix in
            name == suffix || name.hasSuffix(".\(suffix)")
        }
    }

    private static func answerChain(
        from queryName: String,
        cnameAnswers: [DNSCNAMEAnswer],
        ipv4Answers: [DNSIPv4Answer]
    ) -> (aliasTargets: [String], ipv4Answers: [DNSIPv4Answer])? {
        var targetsByOwner: [String: Set<String>] = [:]
        for answer in cnameAnswers {
            targetsByOwner[answer.owner, default: []].insert(answer.target)
        }

        var current = queryName.lowercased()
        var visited: Set<String> = []
        var aliases: [String] = []
        for _ in 0..<32 {
            guard visited.insert(current).inserted else { return nil }
            let targets = targetsByOwner[current] ?? []
            guard targets.count <= 1 else { return nil }
            guard let target = targets.first else {
                return (Array(Set(aliases)).sorted(), ipv4Answers.filter { $0.owner == current })
            }
            aliases.append(target)
            current = target
        }
        return nil
    }
}

private actor DirectDNSNameRegistry {
    private let suffixes: Set<String>
    private var aliases: Set<String> = []

    init(suffixes: [String]) {
        self.suffixes = Set(suffixes.compactMap(DirectSuffixPlanner.normalize))
    }

    func matches(_ hostname: String) -> Bool {
        SuffixDNSRequestHandler.matches(
            hostname,
            suffixes: suffixes.union(aliases)
        )
    }

    func register(
        _ targets: [String],
        using callback: SuffixDNSRequestHandler.RegisterAliases
    ) async -> Bool {
        let normalized = targets.compactMap(DirectSuffixPlanner.normalize)
        guard normalized.count == targets.count else { return false }

        let current = suffixes.union(aliases)
        let newTargets = Set(normalized).filter {
            !SuffixDNSRequestHandler.matches($0, suffixes: current)
        }
        guard !newTargets.isEmpty else { return true }

        let sortedTargets = newTargets.sorted()
        guard await callback(sortedTargets) else { return false }
        aliases.formUnion(newTargets)
        return true
    }
}

private actor SuffixRouteLeaseRegistry {
    private var expirations: [String: Date] = [:]
    private var pending: [String: Task<SuffixRoutePreparation, Never>] = [:]
    private var pendingRemovals: [String: Task<Bool, Never>] = [:]
    private var stopped = false

    func ensureRoute(
        address: String,
        ttl: UInt32,
        at now: Date,
        install: @escaping SuffixDNSRequestHandler.InstallRoute
    ) async -> SuffixRoutePreparation {
        guard !stopped else { return .conflict }
        if let existing = pending[address] {
            return await existing.value
        }

        let task = Task { await install(address, ttl) }
        pending[address] = task
        let success = await task.value
        pending[address] = nil

        guard !stopped else { return .conflict }
        if success == .owned {
            let leaseSeconds = TimeInterval(max(UInt32(1), ttl))
            expirations[address] = now.addingTimeInterval(leaseSeconds)
        } else {
            // A revalidation that no longer reports helper ownership must not
            // leave a local TTL record able to trigger a later release.
            expirations[address] = nil
        }
        return success
    }

    func removeExpired(
        at now: Date,
        remove: @escaping SuffixDNSRequestHandler.RemoveRoute
    ) async {
        let expired = expirations.compactMap { address, expiration in
            expiration <= now ? address : nil
        }
        var removals: [(String, Task<Bool, Never>)] = []
        for address in expired {
            expirations[address] = nil
            let task = Task { await remove(address) }
            pendingRemovals[address] = task
            removals.append((address, task))
        }

        for (address, task) in removals {
            let success = await task.value
            pendingRemovals[address] = nil
            if !success, !stopped {
                expirations[address] = Date().addingTimeInterval(30)
            }
        }
    }

    func stopAndTakeOwnedRoutes() async -> [String] {
        guard !stopped else { return [] }
        stopped = true

        var owned = Set(expirations.keys)
        let inFlight = pending
        for (address, task) in inFlight where await task.value == .owned {
            owned.insert(address)
        }
        let removalsInFlight = pendingRemovals
        for (address, task) in removalsInFlight {
            if !(await task.value) {
                owned.insert(address)
            }
        }
        pending.removeAll()
        pendingRemovals.removeAll()
        expirations.removeAll()
        return Array(owned)
    }
}

enum SuffixDNSProxyError: Error {
    case startTimedOut
    case upstreamUnavailable
    case responseTooLarge
}

final class SuffixDNSProxy: @unchecked Sendable {
    let port: UInt16

    private let handler: SuffixDNSRequestHandler
    private let queue = DispatchQueue(label: "com.vpnbypass.suffix-dns", qos: .userInitiated)
    private let stateLock = NSLock()
    private var udpListener: NWListener?
    private var tcpListener: NWListener?
    private var activeConnections: [ObjectIdentifier: NWConnection] = [:]
    private var expiryTimer: DispatchSourceTimer?
    private var startError: Error?

    init(
        port: UInt16 = UInt16(HelperConstants.suffixDNSPort),
        handler: SuffixDNSRequestHandler
    ) {
        self.port = port
        self.handler = handler
    }

    func start() throws {
        let udpParameters = NWParameters.udp
        udpParameters.requiredLocalEndpoint = Self.loopbackEndpoint(port: port)
        let tcpParameters = NWParameters.tcp
        tcpParameters.requiredLocalEndpoint = Self.loopbackEndpoint(port: port)

        let udp = try NWListener(using: udpParameters)
        let tcp = try NWListener(using: tcpParameters)
        udpListener = udp
        tcpListener = tcp

        let ready = DispatchGroup()
        ready.enter()
        ready.enter()
        configureState(udp, ready: ready)
        configureState(tcp, ready: ready)
        udp.newConnectionHandler = { [weak self] in self?.acceptUDP($0) }
        tcp.newConnectionHandler = { [weak self] in self?.acceptTCP($0) }
        udp.start(queue: queue)
        tcp.start(queue: queue)

        if ready.wait(timeout: .now() + 5) == .timedOut {
            cancelListeners()
            throw SuffixDNSProxyError.startTimedOut
        }
        if let error = takeStartError() {
            cancelListeners()
            throw error
        }
        queue.async { [weak self] in
            self?.startExpiryTimer()
        }
    }

    @discardableResult
    func stop() async -> [String] {
        cancelListeners()
        return await handler.stop()
    }

    private static func loopbackEndpoint(port: UInt16) -> NWEndpoint {
        .hostPort(
            host: "127.0.0.1",
            port: NWEndpoint.Port(rawValue: port)!
        )
    }

    private func configureState(_ listener: NWListener, ready: DispatchGroup) {
        let once = DispatchOnce()
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                once.run { ready.leave() }
            case .failed(let error):
                self?.recordStartError(error)
                once.run { ready.leave() }
            default:
                break
            }
        }
    }

    private func acceptUDP(_ connection: NWConnection) {
        track(connection)
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            if case .failed = state, let connection { self?.untrack(connection) }
            if case .cancelled = state, let connection { self?.untrack(connection) }
        }
        connection.start(queue: queue)
        receiveUDP(on: connection)
    }

    private func receiveUDP(on connection: NWConnection) {
        connection.receiveMessage { [weak self, weak connection] data, _, _, error in
            guard let self, let connection else { return }
            guard error == nil, let data, !data.isEmpty else {
                connection.cancel()
                self.untrack(connection)
                return
            }
            Task {
                let response = await self.handler.handle(data)
                connection.send(
                    content: response,
                    contentContext: .defaultMessage,
                    isComplete: true,
                    completion: .contentProcessed { [weak self, weak connection] error in
                        guard let self, let connection else { return }
                        if error == nil {
                            self.receiveUDP(on: connection)
                        } else {
                            connection.cancel()
                            self.untrack(connection)
                        }
                    }
                )
            }
        }
    }

    private func acceptTCP(_ connection: NWConnection) {
        track(connection)
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            if case .failed = state, let connection { self?.untrack(connection) }
            if case .cancelled = state, let connection { self?.untrack(connection) }
        }
        connection.start(queue: queue)
        receiveTCPFrame(on: connection)
    }

    private func receiveTCPFrame(on connection: NWConnection) {
        Self.receiveExactly(2, from: connection) { [weak self, weak connection] lengthData in
            guard let self, let connection, let lengthData, lengthData.count == 2 else {
                connection?.cancel()
                return
            }
            let length = (Int(lengthData[0]) << 8) | Int(lengthData[1])
            guard length > 0 else {
                connection.cancel()
                self.untrack(connection)
                return
            }
            Self.receiveExactly(length, from: connection) { [weak self, weak connection] query in
                guard let self, let connection, let query else {
                    connection?.cancel()
                    return
                }
                Task {
                    let response = await self.handler.handle(query)
                    guard response.count <= Int(UInt16.max) else {
                        connection.cancel()
                        self.untrack(connection)
                        return
                    }
                    var framed = Data([
                        UInt8(response.count >> 8),
                        UInt8(response.count & 0xFF)
                    ])
                    framed.append(response)
                    connection.send(content: framed, completion: .contentProcessed { [weak self, weak connection] error in
                        guard let self, let connection else { return }
                        if error == nil {
                            self.receiveTCPFrame(on: connection)
                        } else {
                            connection.cancel()
                            self.untrack(connection)
                        }
                    })
                }
            }
        }
    }

    fileprivate static func receiveExactly(
        _ count: Int,
        from connection: NWConnection,
        accumulated: Data = Data(),
        completion: @escaping (Data?) -> Void
    ) {
        if accumulated.count == count {
            completion(accumulated)
            return
        }
        connection.receive(
            minimumIncompleteLength: 1,
            maximumLength: count - accumulated.count
        ) { data, _, isComplete, error in
            guard error == nil, let data, !data.isEmpty else {
                completion(nil)
                return
            }
            var next = accumulated
            next.append(data)
            if next.count == count {
                completion(next)
            } else if isComplete {
                completion(nil)
            } else {
                receiveExactly(count, from: connection, accumulated: next, completion: completion)
            }
        }
    }

    private func track(_ connection: NWConnection) {
        activeConnections[ObjectIdentifier(connection)] = connection
    }

    private func untrack(_ connection: NWConnection) {
        activeConnections[ObjectIdentifier(connection)] = nil
    }

    private func cancelListeners() {
        stateLock.lock()
        let udp = udpListener
        let tcp = tcpListener
        udpListener = nil
        tcpListener = nil
        stateLock.unlock()
        udp?.cancel()
        tcp?.cancel()
        queue.async { [weak self] in
            guard let self else { return }
            self.expiryTimer?.cancel()
            self.expiryTimer = nil
            for connection in self.activeConnections.values {
                connection.cancel()
            }
            self.activeConnections.removeAll()
        }
    }

    private func startExpiryTimer() {
        expiryTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            Task { await self.handler.removeExpiredRoutes() }
        }
        expiryTimer = timer
        timer.resume()
    }

    private func recordStartError(_ error: Error) {
        stateLock.lock()
        if startError == nil { startError = error }
        stateLock.unlock()
    }

    private func takeStartError() -> Error? {
        stateLock.lock()
        defer { stateLock.unlock() }
        let error = startError
        startError = nil
        return error
    }
}

enum DNSUpstreamClient {
    static func exchange(
        query: Data,
        servers: [String],
        timeout: TimeInterval = 2
    ) async throws -> Data {
        var lastError: Error = SuffixDNSProxyError.upstreamUnavailable
        for server in servers {
            do {
                let udp = try await withTimeout(timeout) {
                    try await exchangeUDP(query: query, server: server)
                }
                if isTruncated(udp) {
                    return try await withTimeout(timeout) {
                        try await exchangeTCP(query: query, server: server)
                    }
                }
                return udp
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    private static func exchangeUDP(query: Data, server: String) async throws -> Data {
        let connection = NWConnection(
            host: NWEndpoint.Host(server),
            port: 53,
            using: .udp
        )
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let gate = DNSContinuationGate(continuation: continuation, connection: connection)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        connection.send(
                            content: query,
                            contentContext: .defaultMessage,
                            isComplete: true,
                            completion: .contentProcessed { error in
                                if let error { gate.fail(error) }
                            }
                        )
                        connection.receiveMessage { data, _, _, error in
                            if let error {
                                gate.fail(error)
                            } else if let data, !data.isEmpty {
                                gate.succeed(data)
                            } else {
                                gate.fail(SuffixDNSProxyError.upstreamUnavailable)
                            }
                        }
                    case .failed(let error):
                        gate.fail(error)
                    case .cancelled:
                        gate.fail(CancellationError())
                    default:
                        break
                    }
                }
                connection.start(queue: .global(qos: .userInitiated))
            }
        } onCancel: {
            connection.cancel()
        }
    }

    private static func exchangeTCP(query: Data, server: String) async throws -> Data {
        guard query.count <= Int(UInt16.max) else {
            throw SuffixDNSProxyError.responseTooLarge
        }
        let connection = NWConnection(
            host: NWEndpoint.Host(server),
            port: 53,
            using: .tcp
        )
        var framed = Data([UInt8(query.count >> 8), UInt8(query.count & 0xFF)])
        framed.append(query)
        let framedQuery = framed

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let gate = DNSContinuationGate(continuation: continuation, connection: connection)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        connection.send(content: framedQuery, completion: .contentProcessed { error in
                            if let error {
                                gate.fail(error)
                                return
                            }
                            SuffixDNSProxy.receiveExactly(2, from: connection) { lengthData in
                                guard let lengthData, lengthData.count == 2 else {
                                    gate.fail(SuffixDNSProxyError.upstreamUnavailable)
                                    return
                                }
                                let length = (Int(lengthData[0]) << 8) | Int(lengthData[1])
                                guard length > 0 else {
                                    gate.fail(SuffixDNSProxyError.upstreamUnavailable)
                                    return
                                }
                                SuffixDNSProxy.receiveExactly(length, from: connection) { response in
                                    if let response {
                                        gate.succeed(response)
                                    } else {
                                        gate.fail(SuffixDNSProxyError.upstreamUnavailable)
                                    }
                                }
                            }
                        })
                    case .failed(let error):
                        gate.fail(error)
                    case .cancelled:
                        gate.fail(CancellationError())
                    default:
                        break
                    }
                }
                connection.start(queue: .global(qos: .userInitiated))
            }
        } onCancel: {
            connection.cancel()
        }
    }

    private static func isTruncated(_ response: Data) -> Bool {
        response.count >= 4 && (response[2] & 0x02) != 0
    }

    private static func withTimeout<T: Sendable>(
        _ seconds: TimeInterval,
        operation: @escaping @Sendable () async throws -> T
    ) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await operation() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                throw SuffixDNSProxyError.upstreamUnavailable
            }
            let first = try await group.next()!
            group.cancelAll()
            return first
        }
    }
}

private final class DNSContinuationGate: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?
    private let connection: NWConnection

    init(
        continuation: CheckedContinuation<Data, Error>,
        connection: NWConnection
    ) {
        self.continuation = continuation
        self.connection = connection
    }

    func succeed(_ data: Data) {
        complete(.success(data))
    }

    func fail(_ error: Error) {
        complete(.failure(error))
    }

    private func complete(_ result: Result<Data, Error>) {
        lock.lock()
        let continuation = continuation
        self.continuation = nil
        lock.unlock()
        guard let continuation else { return }
        connection.cancel()
        continuation.resume(with: result)
    }
}

private final class DispatchOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var hasRun = false

    func run(_ body: () -> Void) {
        lock.lock()
        guard !hasRun else {
            lock.unlock()
            return
        }
        hasRun = true
        lock.unlock()
        body()
    }
}
