import Foundation

struct ManagedTunnelReady: Equatable, Sendable {
    let interface: String
    let assignedIPv4: String
    let serverIPs: [String]
}

enum OpenConnectTunnelProbeError: Error, Equatable, Sendable {
    case timedOut
    case failed(OpenConnectFailure)
}

protocol ManagedTunnelProbing: Sendable {
    func waitUntilReady(
        sessionID: String,
        serverIPs: [String],
        timeout: TimeInterval
    ) async throws -> ManagedTunnelReady
}

protocol ManagedTunnelDetecting: Sendable {
    func tunnelInterface(containing address: String) async -> String?
    func defaultRouteInterface() async -> String?
}

protocol ManagedTunnelSleeping: Sendable {
    func sleep(seconds: TimeInterval) async
}

final class OpenConnectTunnelProbe: ManagedTunnelProbing, @unchecked Sendable {
    private let helper: OpenConnectHelperServing
    private let detector: ManagedTunnelDetecting
    private let sleeper: ManagedTunnelSleeping
    private let pollInterval: TimeInterval
    private let maxPolls: Int?

    init(
        helper: OpenConnectHelperServing,
        detector: ManagedTunnelDetecting = SystemManagedTunnelDetector(),
        sleeper: ManagedTunnelSleeping = TaskManagedTunnelSleeper(),
        pollInterval: TimeInterval = 1,
        maxPolls: Int? = nil
    ) {
        self.helper = helper
        self.detector = detector
        self.sleeper = sleeper
        self.pollInterval = pollInterval
        self.maxPolls = maxPolls
    }

    func waitUntilReady(
        sessionID: String,
        serverIPs: [String],
        timeout: TimeInterval
    ) async throws -> ManagedTunnelReady {
        let deadline = Date().addingTimeInterval(max(timeout, 0))
        var polls = 0

        while Date() <= deadline {
            if let maxPolls, polls >= maxPolls {
                break
            }
            polls += 1

            let status = try await helper.status(sessionID: sessionID)
            if status.phase == .failed {
                throw OpenConnectTunnelProbeError.failed(status.failure ?? .tunnelReadiness)
            }

            if status.phase == .cstpConnected,
               let assignedIPv4 = status.tunnelAddress,
               let iface = await detector.tunnelInterface(containing: assignedIPv4),
               await detector.defaultRouteInterface() == iface {
                return ManagedTunnelReady(
                    interface: iface,
                    assignedIPv4: assignedIPv4,
                    serverIPs: serverIPs
                )
            }

            await sleeper.sleep(seconds: pollInterval)
        }

        throw OpenConnectTunnelProbeError.timedOut
    }
}

struct SystemManagedTunnelDetector: ManagedTunnelDetecting {
    func tunnelInterface(containing address: String) async -> String? {
        guard let result = await run("/sbin/ifconfig", arguments: []) else {
            return nil
        }
        return IfconfigParser
            .parse(
                result.output,
                tailscaleIPs: [],
                isVPNInterface: ManagedVPNServerRouteController.isVPNInterface
            )
            .first { $0.isUp && $0.addresses.contains(address) }?
            .interface
    }

    func defaultRouteInterface() async -> String? {
        guard let result = await run("/sbin/route", arguments: ["-n", "get", "default"]) else {
            return nil
        }
        for line in result.output.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("interface:") else { continue }
            let value = trimmed
                .replacingOccurrences(of: "interface:", with: "")
                .trimmingCharacters(in: .whitespaces)
            return value.isEmpty ? nil : value
        }
        return nil
    }

    private func run(
        _ executable: String,
        arguments: [String]
    ) async -> (output: String, exitCode: Int32)? {
        await withCheckedContinuation { continuation in
            vpnBypassProcessQueue.async {
                continuation.resume(returning: DNSResolver.runProcessSyncSafe(
                    executable,
                    arguments: arguments,
                    timeout: 3
                ))
            }
        }
    }
}

struct TaskManagedTunnelSleeper: ManagedTunnelSleeping {
    func sleep(seconds: TimeInterval) async {
        guard seconds > 0 else {
            await Task.yield()
            return
        }
        try? await Task.sleep(nanoseconds: UInt64(min(seconds, 60) * 1_000_000_000))
    }
}
