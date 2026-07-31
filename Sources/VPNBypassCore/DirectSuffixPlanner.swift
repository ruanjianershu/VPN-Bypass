// DirectSuffixPlanner.swift
// Selects the suffix rules that can be implemented by the scoped DNS bypass
// service. This is pure configuration planning: no DNS, routes, helper, or I/O.

import Foundation

enum DirectSuffixPlanner {
    static func suffixes(rules: [Rule], routes: [Route]) -> [String] {
        let directRouteIDs = Set(
            routes
                .filter { $0.enabled && $0.egress == .direct }
                .map(\.id)
        )

        let ordered = rules.enumerated()
            .filter {
                $0.element.enabled
                    && $0.element.matchType == .suffix
                    && directRouteIDs.contains($0.element.routeId)
            }
            .sorted {
                if $0.element.order == $1.element.order {
                    return $0.offset < $1.offset
                }
                return $0.element.order < $1.element.order
            }

        var seen: Set<String> = []
        var result: [String] = []
        for item in ordered {
            guard let suffix = normalize(item.element.pattern),
                  seen.insert(suffix).inserted else {
                continue
            }
            result.append(suffix)
        }
        return result
    }

    static func normalize(_ pattern: String) -> String? {
        var value = pattern
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()

        while value.hasSuffix(".") {
            value.removeLast()
        }
        if value.hasPrefix("*.") {
            value.removeFirst(2)
        } else if value.hasPrefix(".") {
            value.removeFirst()
        }

        guard !value.isEmpty,
              value.utf8.count <= 253,
              !value.contains("*"),
              !value.contains(":"),
              value != "localhost",
              value != "local" else {
            return nil
        }

        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty,
              labels.allSatisfy(Self.isValidLabel),
              !isIPv4Literal(labels) else {
            return nil
        }
        return value
    }

    private static func isValidLabel(_ label: Substring) -> Bool {
        guard !label.isEmpty,
              label.utf8.count <= 63,
              label.first != "-",
              label.last != "-" else {
            return false
        }
        return label.utf8.allSatisfy {
            ($0 >= Character("a").asciiValue! && $0 <= Character("z").asciiValue!)
                || ($0 >= Character("0").asciiValue! && $0 <= Character("9").asciiValue!)
                || $0 == Character("-").asciiValue!
        }
    }

    private static func isIPv4Literal(_ labels: [Substring]) -> Bool {
        guard labels.count == 4 else { return false }
        return labels.allSatisfy {
            guard !$0.isEmpty,
                  $0.allSatisfy(\.isNumber),
                  let octet = Int($0) else {
                return false
            }
            return (0...255).contains(octet)
        }
    }
}
