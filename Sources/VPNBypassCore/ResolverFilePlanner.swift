// ResolverFilePlanner.swift
// Pure diff for marker-owned macOS scoped resolver files.

import Foundation

enum ResolverFilePlanner {
    struct Plan: Equatable {
        let writes: [String: String]
        let removals: [String]
    }

    static func content(port: Int) -> String {
        """
        \(HelperConstants.resolverMarker)
        nameserver 127.0.0.1
        port \(port)
        timeout 1

        """
    }

    static func plan(
        suffixes: [String],
        port: Int,
        existingFiles: [String: String]
    ) -> Plan {
        planIfValid(
            suffixes: suffixes,
            port: port,
            existingFiles: existingFiles
        ) ?? Plan(writes: [:], removals: [])
    }

    static func planIfValid(
        suffixes: [String],
        port: Int,
        existingFiles: [String: String]
    ) -> Plan? {
        guard ResolverFilePolicy.isAllowedPort(port) else { return nil }

        var normalized: Set<String> = []
        for raw in suffixes {
            guard let suffix = DirectSuffixPlanner.normalize(raw),
                  ResolverFilePolicy.isValidSuffix(suffix) else {
                return nil
            }
            normalized.insert(suffix)
        }

        let desiredContent = content(port: port)
        var writes: [String: String] = [:]
        for suffix in normalized where existingFiles[suffix] != desiredContent {
            writes[suffix] = desiredContent
        }

        let ownedPrefix = HelperConstants.resolverMarker + "\n"
        let removals = existingFiles
            .filter { filename, fileContent in
                fileContent.hasPrefix(ownedPrefix) && !normalized.contains(filename)
            }
            .map(\.key)
            .sorted()

        return Plan(writes: writes, removals: removals)
    }
}
