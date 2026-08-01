import Foundation
#if canImport(Darwin)
import Darwin
#endif

final class SecureCredentialBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var bytes: [UInt8]

    init(_ data: Data) {
        self.bytes = Array(data)
    }

    var isZeroized: Bool {
        lock.lock()
        defer { lock.unlock() }
        return bytes.allSatisfy { $0 == 0 }
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return bytes.count
    }

    func snapshot() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return Data(bytes)
    }

    func zeroize() {
        lock.lock()
        defer { lock.unlock() }
        bytes.withUnsafeMutableBufferPointer { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            #if canImport(Darwin)
            _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
            #else
            for index in buffer.indices {
                buffer[index] = 0
            }
            #endif
        }
    }
}

struct OpenConnectDiagnosticFacts: Equatable, Sendable {
    var cstpConnected = false
    var tunnelAddress: String?
    var dtlsEstablished = false
    var failure: OpenConnectFailure?
}

struct OpenConnectDiagnosticStream: Sendable {
    private var sanitizer: OpenConnectLogSanitizer
    private var previousTail = ""
    private let secretOwner: SecureCredentialBuffer?
    private var exactSecretsActive: Bool

    private(set) var facts = OpenConnectDiagnosticFacts()

    init(secretValues: [Data]) {
        self.sanitizer = OpenConnectLogSanitizer(secrets: secretValues)
        self.secretOwner = nil
        self.exactSecretsActive = !secretValues.isEmpty
    }

    init(secretOwner: SecureCredentialBuffer) {
        var secret = secretOwner.snapshot()
        self.sanitizer = OpenConnectLogSanitizer(secrets: [secret])
        secret.withUnsafeMutableBytes { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            #if canImport(Darwin)
            _ = memset_s(baseAddress, buffer.count, 0, buffer.count)
            #else
            memset(baseAddress, 0, buffer.count)
            #endif
        }
        self.secretOwner = secretOwner
        self.exactSecretsActive = secretOwner.count > 0
    }

    var hasActiveExactSecretPatterns: Bool {
        exactSecretsActive
    }

    var sanitizedTail: String {
        previousTail
    }

    mutating func consume(_ data: Data) -> [String] {
        emittedLines(from: sanitizer.consume(data))
    }

    mutating func consume(_ input: String) -> [String] {
        consume(Data(input.utf8))
    }

    mutating func finish() -> [String] {
        emittedLines(from: sanitizer.finish())
    }

    mutating func authenticationWindowDidEnd() {
        secretOwner?.zeroize()
        exactSecretsActive = false
        sanitizer.detachSecretsAndDropPendingLine()
    }

    private mutating func emittedLines(from newTail: String) -> [String] {
        let emittedText: String
        if newTail.hasPrefix(previousTail) {
            emittedText = String(newTail.dropFirst(previousTail.count))
        } else {
            // The bounded tail may evict old bytes. In that case return the
            // retained view and let status polling treat it as the newest
            // sanitized diagnostics, never as raw process output.
            emittedText = newTail
        }
        previousTail = newTail

        let lines = emittedText
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map(String.init)
        for line in lines {
            parseFacts(from: line)
        }
        return lines
    }

    private mutating func parseFacts(from line: String) {
        let lowercased = line.lowercased()
        if lowercased.contains("cstp connected") {
            facts.cstpConnected = true
        }
        if lowercased.contains("dtls connected") || lowercased.contains("dtls established") {
            facts.dtlsEstablished = true
        }
        if let address = Self.configuredAddress(in: line) {
            facts.tunnelAddress = address
        }
        if Self.isAuthenticationRejected(lowercased) {
            facts.failure = .authenticationRejected
        } else if Self.isTransientNetworkFailure(lowercased),
                  facts.failure == nil,
                  !Self.isOptionalDTLSFailure(lowercased) {
            facts.failure = .transientNetwork
        }
    }

    private static func configuredAddress(in line: String) -> String? {
        guard let range = line.range(of: "Configured as ") else { return nil }
        let suffix = line[range.upperBound...]
        let candidate = suffix.prefix { character in
            character == "." || character.isNumber
        }
        let address = String(candidate)
        guard isIPv4(address) else { return nil }
        return address
    }

    private static func isIPv4(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard !part.isEmpty,
                  part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let octet = Int(part) else {
                return false
            }
            return octet <= 255
        }
    }

    private static func isAuthenticationRejected(_ line: String) -> Bool {
        line.contains("login failed") ||
            line.contains("authentication failed") ||
            line.contains("authentication rejected") ||
            line.contains("invalid password") ||
            line.contains("wrong password")
    }

    private static func isTransientNetworkFailure(_ line: String) -> Bool {
        line.contains("timed out") ||
            line.contains("timeout") ||
            line.contains("connection refused") ||
            line.contains("ssl connection failure") ||
            line.contains("no route to host") ||
            line.contains("network is unreachable")
    }

    private static func isOptionalDTLSFailure(_ line: String) -> Bool {
        line.contains("dtls") &&
            (line.contains("timed out") ||
                line.contains("timeout") ||
                line.contains("failed") ||
                line.contains("disabled"))
    }
}

struct ManagedOpenConnectProcessIdentity: Codable, Equatable, Sendable {
    let pid: Int32
    let processGroupID: Int32
    let startTimeMicroseconds: UInt64
    let executableDevice: UInt64
    let executableInode: UInt64
    let executableSHA256: String
}

struct ObservedOpenConnectProcessIdentity: Codable, Equatable, CustomStringConvertible, Sendable {
    let pid: Int32
    let processGroupID: Int32
    let startTimeMicroseconds: UInt64
    let executableDevice: UInt64
    let executableInode: UInt64
    let executableSHA256: String

    var description: String {
        "pid=\(pid) pgid=\(processGroupID) start=\(startTimeMicroseconds) dev=\(executableDevice) ino=\(executableInode) sha256=\(executableSHA256)"
    }
}

enum ManagedProcessSignal: Equatable, Sendable {
    case interrupt
    case terminate
    case kill

    var rawValue: Int32 {
        switch self {
        case .interrupt:
            return Int32(SIGINT)
        case .terminate:
            return Int32(SIGTERM)
        case .kill:
            return Int32(SIGKILL)
        }
    }
}

enum ManagedProcessSignalTarget: Equatable, Sendable {
    case processGroup(Int32)
}

struct ManagedProcessSignalStep: Equatable, Sendable {
    let signal: ManagedProcessSignal
    let target: ManagedProcessSignalTarget
    let waitSecondsAfterSignal: Int
}

enum ManagedProcessStopPolicy {
    static func maySignal(
        journaled: ManagedOpenConnectProcessIdentity,
        observed: ObservedOpenConnectProcessIdentity?
    ) -> Bool {
        guard let observed else { return false }
        guard journaled.pid > 0, journaled.processGroupID > 0 else { return false }
        guard observed.pid == journaled.pid,
              observed.processGroupID == journaled.processGroupID,
              observed.startTimeMicroseconds == journaled.startTimeMicroseconds,
              observed.executableDevice == journaled.executableDevice,
              observed.executableInode == journaled.executableInode,
              observed.executableSHA256 == journaled.executableSHA256 else {
            return false
        }
        return true
    }

    static func escalationPlan(processGroupID: Int32) -> [ManagedProcessSignalStep] {
        guard processGroupID > 0 else { return [] }
        return [
            ManagedProcessSignalStep(
                signal: .interrupt,
                target: .processGroup(processGroupID),
                waitSecondsAfterSignal: 3
            ),
            ManagedProcessSignalStep(
                signal: .terminate,
                target: .processGroup(processGroupID),
                waitSecondsAfterSignal: 2
            ),
            ManagedProcessSignalStep(
                signal: .kill,
                target: .processGroup(processGroupID),
                waitSecondsAfterSignal: 0
            )
        ]
    }
}

enum ManagedSessionResource: Codable, Hashable, Sendable {
    case route(String)
    case resolver(String)

    fileprivate var sortKey: String {
        switch self {
        case .route(let destination):
            return "route:\(destination)"
        case .resolver(let name):
            return "resolver:\(name)"
        }
    }

    fileprivate var isRoute: Bool {
        if case .route = self { return true }
        return false
    }

    fileprivate var isResolver: Bool {
        if case .resolver = self { return true }
        return false
    }
}

struct ManagedSessionJournalModel: Codable, Equatable, Sendable {
    let ownedResources: Set<ManagedSessionResource>
    let borrowedResources: Set<ManagedSessionResource>

    init(
        ownedResources: Set<ManagedSessionResource>,
        borrowedResources: Set<ManagedSessionResource>
    ) {
        self.ownedResources = ownedResources
        self.borrowedResources = borrowedResources
    }
}

struct ManagedSessionObservedSystemState: Equatable, Sendable {
    let resources: Set<ManagedSessionResource>

    init(resources: Set<ManagedSessionResource>) {
        self.resources = resources
    }

    static let empty = ManagedSessionObservedSystemState(resources: [])
}

struct ManagedSessionCleanupPlan: Equatable, Sendable {
    let routesToDelete: [ManagedSessionResource]
    let resolversToDelete: [ManagedSessionResource]
}

enum ManagedSessionCleanupPlanner {
    static func makePlan(
        journal: ManagedSessionJournalModel,
        observedSystemState: ManagedSessionObservedSystemState
    ) -> ManagedSessionCleanupPlan {
        let deletable = journal.ownedResources
            .subtracting(journal.borrowedResources)
            .intersection(observedSystemState.resources)

        return ManagedSessionCleanupPlan(
            routesToDelete: deletable
                .filter(\.isRoute)
                .sorted { $0.sortKey < $1.sortKey },
            resolversToDelete: deletable
                .filter(\.isResolver)
                .sorted { $0.sortKey < $1.sortKey }
        )
    }
}
