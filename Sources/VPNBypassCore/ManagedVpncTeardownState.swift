import Foundation

/// The only state the trusted vpnc adapter is allowed to persist between a
/// connect and a disconnect.  This is deliberately a small data model rather
/// than a copy of the process environment: the helper can audit every key
/// which may be replayed during recovery.
public struct ManagedVpncTeardownState: Codable, Equatable, Sendable {
    public static let maximumSerializedBytes = 65_536
    public static let maximumValueBytes = 4_096
    public static let maximumSnapshotBytes = 8_192

    /// These are the variables consumed by the pinned vpnc-script.  Keys not
    /// in this set are never persisted, even if a future script starts reading
    /// them accidentally.
    public static let allowedEnvironmentKeys: Set<String> = [
        "reason",
        "interface",
        "TUNDEV",
        "VPNPID",
        "VPN_GATEWAY",
        "VPNGATEWAY",
        "VPN_SERVER",
        "INTERNAL_IP4_ADDRESS",
        "INTERNAL_IP4_NETMASK",
        "INTERNAL_IP4_NETMASKLEN",
        "INTERNAL_IP4_DHCP",
        "INTERNAL_IP4_MTU",
        "INTERNAL_IP4_NETADDR",
        "INTERNAL_IP4_NETMASKLEN",
        "INTERNAL_IP4_DNS",
        "INTERNAL_IP4_DNS_LIST",
        "CISCO_DEF_DOMAIN",
        "CISCO_SPLIT_DNS",
        "CISCO_SPLIT_INC",
        "CISCO_SPLIT_EXC",
        "CISCO_IPV6_SPLIT_INC",
        "CISCO_IPV6_SPLIT_EXC",
        "INTERNAL_IP6_ADDRESS",
        "INTERNAL_IP6_NETMASK",
        "INTERNAL_IP6_NETMASKLEN",
        "INTERNAL_IP6_DNS",
        "DEFAULT_ROUTE",
        "CISCO_IPV6_SPLIT_DNS",
        "VPNBYPASS_SESSION_ID"
    ]

    public var sessionID: String
    public var environment: [String: String]
    public var defaultRouteSnapshot: String?
    public var dnsSnapshot: String?

    public init(
        sessionID: String,
        environment: [String: String],
        defaultRouteSnapshot: String?,
        dnsSnapshot: String?
    ) {
        self.sessionID = sessionID
        self.environment = environment
        self.defaultRouteSnapshot = defaultRouteSnapshot
        self.dnsSnapshot = dnsSnapshot
    }

    public func validated() throws -> Self {
        guard Self.isSafeSessionID(sessionID) else {
            throw ManagedVpncTeardownStateError.invalidField("sessionID")
        }
        try Self.validateEnvironment(environment, requireLifecycleReason: true)
        for (name, value) in [("defaultRouteSnapshot", defaultRouteSnapshot), ("dnsSnapshot", dnsSnapshot)] {
            if let value, !Self.isSafeValue(value, maximum: Self.maximumSnapshotBytes) {
                throw ManagedVpncTeardownStateError.invalidField(name)
            }
        }
        return self
    }

    /// Validates the allowlisted environment before invoking the script for a
    /// transient OpenConnect lifecycle reason such as `pre-init` or
    /// `attempt-reconnect`. Those invocations are deliberately not persisted,
    /// but they still receive the same bounded, secret-free environment.
    public static func validateEnvironment(
        _ environment: [String: String],
        requireLifecycleReason: Bool
    ) throws {
        guard let reason = environment["reason"], !reason.isEmpty else {
            throw ManagedVpncTeardownStateError.invalidField("reason")
        }
        if requireLifecycleReason {
            guard reason == "connect" || reason == "disconnect" else {
                throw ManagedVpncTeardownStateError.invalidField("reason")
            }
        }
        guard environment.count <= 128 else {
            throw ManagedVpncTeardownStateError.unknownEnvironmentKey
        }
        for (key, value) in environment {
            guard Self.isAllowedEnvironmentKey(key) else {
                throw ManagedVpncTeardownStateError.unknownEnvironmentKey
            }
            guard !Self.containsSecretWord(key), Self.isSafeValue(value, maximum: Self.maximumValueBytes) else {
                throw ManagedVpncTeardownStateError.invalidField(key)
            }
            if key == "VPNPID" {
                guard value.allSatisfy({ $0.isNumber }),
                      let pid = Int(value), pid > 0, pid <= Int32.max else {
                    throw ManagedVpncTeardownStateError.invalidField(key)
                }
            }
        }
    }

    public func encodedData() throws -> Data {
        let value = try validated()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(value)
        guard data.count <= Self.maximumSerializedBytes else {
            throw ManagedVpncTeardownStateError.payloadTooLarge
        }
        return data
    }

    public static func decode(_ data: Data) throws -> Self {
        guard data.count <= maximumSerializedBytes else {
            throw ManagedVpncTeardownStateError.payloadTooLarge
        }
        do {
            let value = try JSONDecoder().decode(Self.self, from: data)
            return try value.validated()
        } catch let error as ManagedVpncTeardownStateError {
            throw error
        } catch {
            throw ManagedVpncTeardownStateError.malformedState
        }
    }

    private static func isSafeSessionID(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 128 else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            switch scalar.value {
            case 45, 48...57, 65...90, 95, 97...122: return true
            default: return false
            }
        }
    }

    private static func isSafeValue(_ value: String, maximum: Int) -> Bool {
        guard value.utf8.count <= maximum else { return false }
        return !value.unicodeScalars.contains { scalar in
            scalar.value == 0 || scalar.value == 10 || scalar.value == 13 || scalar.value < 32 || scalar.value == 127
        }
    }

    private static func containsSecretWord(_ key: String) -> Bool {
        let lower = key.lowercased()
        return ["password", "passwd", "cookie", "token", "authorization", "proxy", "dyld_", "ld_"].contains {
            lower.contains($0)
        }
    }

    public static func isAllowedEnvironmentKey(_ key: String) -> Bool {
        if allowedEnvironmentKeys.contains(key) { return true }
        let parts = key.split(separator: "_", omittingEmptySubsequences: false).map(String.init)
        let dynamicFields: Set<String> = ["ADDR", "MASK", "MASKLEN", "NETMASK", "NETMASKLEN", "NETWORK", "PREFIX", "PROTOCOL", "SPORT", "DPORT"]
        guard let index = parts.firstIndex(of: "INC") ?? parts.firstIndex(of: "EXC") else { return false }
        guard index >= 2, index + 3 == parts.count,
              parts[index + 1].allSatisfy({ $0.isASCII && $0.isNumber }),
              dynamicFields.contains(parts[index + 2]) else { return false }
        let prefix = parts[0...index].joined(separator: "_")
        return prefix == "CISCO_SPLIT_INC" || prefix == "CISCO_SPLIT_EXC" ||
            prefix == "CISCO_IPV6_SPLIT_INC" || prefix == "CISCO_IPV6_SPLIT_EXC"
    }

    private enum CodingKeys: String, CodingKey {
        case sessionID
        case environment
        case defaultRouteSnapshot
        case dnsSnapshot
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            sessionID: try container.decode(String.self, forKey: .sessionID),
            environment: try container.decode([String: String].self, forKey: .environment),
            defaultRouteSnapshot: try container.decodeIfPresent(String.self, forKey: .defaultRouteSnapshot),
            dnsSnapshot: try container.decodeIfPresent(String.self, forKey: .dnsSnapshot)
        )
        _ = try validated()
    }

    public func encode(to encoder: Encoder) throws {
        _ = try validated()
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(sessionID, forKey: .sessionID)
        try container.encode(environment, forKey: .environment)
        try container.encodeIfPresent(defaultRouteSnapshot, forKey: .defaultRouteSnapshot)
        try container.encodeIfPresent(dnsSnapshot, forKey: .dnsSnapshot)
    }
}

public enum ManagedVpncTeardownStateError: Error, Equatable, Sendable, CustomStringConvertible {
    case invalidField(String)
    case unknownEnvironmentKey
    case payloadTooLarge
    case malformedState

    public var description: String {
        switch self {
        case .invalidField(let field): return "Invalid teardown state field: \(field)"
        case .unknownEnvironmentKey: return "Unknown teardown environment key"
        case .payloadTooLarge: return "Teardown state exceeds its size limit"
        case .malformedState: return "Malformed teardown state"
        }
    }
}
