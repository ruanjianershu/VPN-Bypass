import Foundation

enum CiscoConnectionState: Equatable, Sendable {
    case unavailable
    case disconnected
    case connected
    case unknown
}

struct CiscoCommandResult: Equatable, Sendable {
    let exitCode: Int32
    let output: String
}

protocol CiscoCommandRunning: Sendable {
    func firstAvailableExecutable(from allowedPaths: [String]) -> String?
    func run(
        executable: String,
        arguments: [String],
        timeout: TimeInterval
    ) async throws -> CiscoCommandResult
}

protocol CiscoConflictControlling: Sendable {
    func state() async -> CiscoConnectionState
    func disconnectAndWait(timeout: TimeInterval) async -> Bool
}

enum CiscoStateParser {
    static func parse(_ output: String) -> CiscoConnectionState {
        var result: CiscoConnectionState?
        for line in output.components(separatedBy: .newlines) {
            guard let range = line.range(of: "state:", options: [.caseInsensitive]) else {
                continue
            }
            let value = line[range.upperBound...]
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .split(separator: " ", maxSplits: 1)
                .first?
                .lowercased()

            switch value {
            case "connected":
                result = .connected
            case "disconnected":
                result = .disconnected
            case "unknown":
                result = .unknown
            default:
                continue
            }
        }
        return result ?? .unknown
    }
}

final class CiscoClientController: CiscoConflictControlling, @unchecked Sendable {
    static let allowedExecutablePaths = [
        "/opt/cisco/secureclient/bin/vpn",
        "/opt/cisco/anyconnect/bin/vpn"
    ]

    private let runner: CiscoCommandRunning
    private let pollInterval: TimeInterval

    init(
        runner: CiscoCommandRunning = CiscoSystemCommandRunner(),
        pollInterval: TimeInterval = 1
    ) {
        self.runner = runner
        self.pollInterval = pollInterval
    }

    func state() async -> CiscoConnectionState {
        guard let executable = runner.firstAvailableExecutable(from: Self.allowedExecutablePaths) else {
            return .unavailable
        }
        return await state(executable: executable)
    }

    func disconnectAndWait(timeout: TimeInterval = 20) async -> Bool {
        guard let executable = runner.firstAvailableExecutable(from: Self.allowedExecutablePaths) else {
            return true
        }

        switch await state(executable: executable) {
        case .unavailable, .disconnected:
            return true
        case .unknown:
            return false
        case .connected:
            break
        }

        do {
            let result = try await runner.run(
                executable: executable,
                arguments: ["disconnect"],
                timeout: min(max(timeout, 0.1), 5)
            )
            guard result.exitCode == 0 else { return false }
        } catch {
            return false
        }

        let deadline = Date().addingTimeInterval(max(timeout, 0))
        repeat {
            let current = await state(executable: executable)
            if current == .disconnected || current == .unavailable {
                return true
            }
            if Date() >= deadline {
                return false
            }
            await sleepForPollInterval()
        } while true
    }

    private func state(executable: String) async -> CiscoConnectionState {
        do {
            let result = try await runner.run(
                executable: executable,
                arguments: ["state"],
                timeout: 5
            )
            guard result.exitCode == 0 else { return .unknown }
            return CiscoStateParser.parse(result.output)
        } catch {
            return .unknown
        }
    }

    private func sleepForPollInterval() async {
        guard pollInterval > 0 else {
            await Task.yield()
            return
        }
        let nanoseconds = UInt64(min(pollInterval, 60) * 1_000_000_000)
        try? await Task.sleep(nanoseconds: nanoseconds)
    }
}

private enum CiscoCommandRunnerError: Error {
    case invalidCommand
    case launchFailed
    case timeout
}

final class CiscoSystemCommandRunner: CiscoCommandRunning, @unchecked Sendable {
    private let fileManager: FileManager

    init(fileManager: FileManager = .default) {
        self.fileManager = fileManager
    }

    func firstAvailableExecutable(from allowedPaths: [String]) -> String? {
        allowedPaths.first { fileManager.isExecutableFile(atPath: $0) }
    }

    func run(
        executable: String,
        arguments: [String],
        timeout: TimeInterval
    ) async throws -> CiscoCommandResult {
        guard CiscoClientController.allowedExecutablePaths.contains(executable),
              arguments == ["state"] || arguments == ["disconnect"] else {
            throw CiscoCommandRunnerError.invalidCommand
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        let outputPipe = Pipe()
        let errorPipe = Pipe()
        process.standardOutput = outputPipe
        process.standardError = errorPipe

        return try await withCheckedThrowingContinuation { continuation in
            let gate = CiscoCommandReplyGate(continuation: continuation)
            let timeoutItem = DispatchWorkItem {
                if process.isRunning {
                    process.terminate()
                }
                gate.complete(.failure(CiscoCommandRunnerError.timeout))
            }

            process.terminationHandler = { terminatedProcess in
                timeoutItem.cancel()
                let output = outputPipe.fileHandleForReading.readDataToEndOfFile()
                let stderr = errorPipe.fileHandleForReading.readDataToEndOfFile()
                var combined = output
                if !stderr.isEmpty {
                    combined.append(0x0A)
                    combined.append(stderr)
                }
                let text = String(decoding: combined.prefix(16_384), as: UTF8.self)
                gate.complete(.success(CiscoCommandResult(
                    exitCode: terminatedProcess.terminationStatus,
                    output: text
                )))
            }

            DispatchQueue.global().asyncAfter(
                deadline: .now() + max(timeout, 0.1),
                execute: timeoutItem
            )

            do {
                try process.run()
            } catch {
                timeoutItem.cancel()
                gate.complete(.failure(CiscoCommandRunnerError.launchFailed))
            }
        }
    }
}

private final class CiscoCommandReplyGate<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?

    init(continuation: CheckedContinuation<T, Error>) {
        self.continuation = continuation
    }

    func complete(_ result: Result<T, Error>) {
        lock.lock()
        let continuation = continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }
}
