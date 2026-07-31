// SuffixDNSLifecyclePlanner.swift
// Pure start/stop decision for the suffix-direct DNS subsystem.

import Foundation

enum SuffixDNSLifecyclePlanner {
    struct State: Equatable {
        let suffixes: [String]
        let upstreamServers: [String]
        let localGateway: String
    }

    static func desiredState(
        customRoutingActive: Bool,
        isVPNConnected: Bool,
        helperReady: Bool,
        localGateway: String?,
        rules: [Rule],
        routes: [Route],
        detectedDNS: String?,
        fallbackDNS: [String]
    ) -> State? {
        guard customRoutingActive,
              isVPNConnected,
              helperReady,
              let localGateway else {
            return nil
        }

        let suffixes = DirectSuffixPlanner.suffixes(rules: rules, routes: routes)
        guard !suffixes.isEmpty else { return nil }

        let upstreamServers = rawIPv4Servers(
            (detectedDNS.map { [$0] } ?? []) + fallbackDNS
        )
        guard !upstreamServers.isEmpty else { return nil }

        return State(
            suffixes: suffixes,
            upstreamServers: upstreamServers,
            localGateway: localGateway
        )
    }

    static func rawIPv4Servers(_ candidates: [String]) -> [String] {
        var seen: Set<String> = []
        return candidates.compactMap { raw -> String? in
            let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            let parts = value.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 4,
                  value != "127.0.0.1",
                  parts.allSatisfy({
                      guard !$0.isEmpty,
                            $0.allSatisfy(\.isNumber),
                            let octet = Int($0),
                            String(octet) == $0 else {
                          return false
                      }
                      return (0...255).contains(octet)
                  }),
                  seen.insert(value).inserted else {
                return nil
            }
            return value
        }
    }
}
