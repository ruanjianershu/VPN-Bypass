import Foundation

struct ManagedRouteInfo: Equatable, Sendable {
    let gateway: String
    let interface: String
}

enum ManagedVPNServerRouteError: Error, Equatable, Sendable {
    case invalidEndpoint
    case noIPv4Address
    case tooManyAddresses
    case routeUnavailable(String)
    case recursiveVPNRoute(String)
    case routeChanged(String)
}

protocol ManagedVPNServerResolving: Sendable {
    func resolveIPv4(host: String) async throws -> [String]
}

protocol ManagedRouteQuerying: Sendable {
    func routeInfo(for destination: String) async throws -> ManagedRouteInfo
}

protocol ManagedVPNServerRouteControlling: Sendable {
    func resolveAndSnapshot(endpoint: URL) async throws -> [ManagedServerRouteSnapshot]
    func verifyStillPhysical(
        _ routes: [ManagedServerRouteSnapshot],
        expectedVPNInterface: String
    ) async throws
}

final class ManagedVPNServerRouteController: ManagedVPNServerRouteControlling, @unchecked Sendable {
    private let resolver: ManagedVPNServerResolving
    private let routeQuery: ManagedRouteQuerying
    private let maximumServerAddresses: Int

    init(
        resolver: ManagedVPNServerResolving = SystemManagedVPNServerResolver(),
        routeQuery: ManagedRouteQuerying = SystemManagedRouteQuery(),
        maximumServerAddresses: Int = 16
    ) {
        self.resolver = resolver
        self.routeQuery = routeQuery
        self.maximumServerAddresses = maximumServerAddresses
    }

    func resolveAndSnapshot(endpoint: URL) async throws -> [ManagedServerRouteSnapshot] {
        guard let host = endpoint.host, !host.isEmpty else {
            throw ManagedVPNServerRouteError.invalidEndpoint
        }

        let addresses = try await normalizedIPv4Addresses(for: host)
        guard !addresses.isEmpty else {
            throw ManagedVPNServerRouteError.noIPv4Address
        }
        guard addresses.count <= maximumServerAddresses else {
            throw ManagedVPNServerRouteError.tooManyAddresses
        }

        var snapshots: [ManagedServerRouteSnapshot] = []
        for address in addresses {
            let route = try await routeQuery.routeInfo(for: address)
            guard !Self.isVPNInterface(route.interface) else {
                throw ManagedVPNServerRouteError.recursiveVPNRoute(address)
            }
            snapshots.append(ManagedServerRouteSnapshot(
                address: address,
                interface: route.interface,
                gateway: route.gateway
            ))
        }
        return snapshots
    }

    func verifyStillPhysical(
        _ routes: [ManagedServerRouteSnapshot],
        expectedVPNInterface: String
    ) async throws {
        for snapshot in routes {
            let route = try await routeQuery.routeInfo(for: snapshot.address)
            if route.interface == expectedVPNInterface || Self.isVPNInterface(route.interface) {
                throw ManagedVPNServerRouteError.recursiveVPNRoute(snapshot.address)
            }
            guard route.interface == snapshot.interface,
                  route.gateway == snapshot.gateway else {
                throw ManagedVPNServerRouteError.routeChanged(snapshot.address)
            }
        }
    }

    private func normalizedIPv4Addresses(for host: String) async throws -> [String] {
        let direct = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if Self.isIPv4(direct) {
            return [direct]
        }

        let resolved = try await resolver.resolveIPv4(host: direct)
        var seen = Set<String>()
        return resolved.compactMap { raw in
            let address = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard Self.isIPv4(address), seen.insert(address).inserted else { return nil }
            return address
        }
    }

    static func isVPNInterface(_ iface: String) -> Bool {
        ["utun", "tun", "tap", "ppp", "ipsec", "gpd"].contains { iface.hasPrefix($0) }
    }

    static func isIPv4(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard !part.isEmpty,
                  part.allSatisfy(\.isNumber),
                  let octet = Int(part),
                  String(octet) == part else {
                return false
            }
            return (0...255).contains(octet)
        }
    }
}

struct SystemManagedVPNServerResolver: ManagedVPNServerResolving {
    func resolveIPv4(host: String) async throws -> [String] {
        if ManagedVPNServerRouteController.isIPv4(host) {
            return [host]
        }
        return await DNSResolver.resolveIPsParallel(
            for: host,
            userDNS: nil,
            fallbackDNS: ["1.1.1.1", "8.8.8.8"]
        ) ?? []
    }
}

struct SystemManagedRouteQuery: ManagedRouteQuerying {
    func routeInfo(for destination: String) async throws -> ManagedRouteInfo {
        guard let result = await withCheckedContinuation({ continuation in
            vpnBypassProcessQueue.async {
                continuation.resume(returning: DNSResolver.runProcessSyncSafe(
                    "/sbin/route",
                    arguments: ["-n", "get", destination],
                    timeout: 3
                ))
            }
        }) else {
            throw ManagedVPNServerRouteError.routeUnavailable(destination)
        }

        guard let parsed = Self.parse(result.output) else {
            throw ManagedVPNServerRouteError.routeUnavailable(destination)
        }
        return parsed
    }

    static func parse(_ output: String) -> ManagedRouteInfo? {
        var gateway: String?
        var iface: String?
        for line in output.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("gateway:") {
                let value = trimmed
                    .replacingOccurrences(of: "gateway:", with: "")
                    .trimmingCharacters(in: .whitespaces)
                gateway = value.isEmpty ? nil : value
            } else if trimmed.hasPrefix("interface:") {
                let value = trimmed
                    .replacingOccurrences(of: "interface:", with: "")
                    .trimmingCharacters(in: .whitespaces)
                iface = value.isEmpty ? nil : value
            }
        }
        guard let gateway, let iface else { return nil }
        return ManagedRouteInfo(gateway: gateway, interface: iface)
    }
}
