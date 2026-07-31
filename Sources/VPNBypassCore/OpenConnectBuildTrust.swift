import Foundation
import Security

enum OpenConnectBuildTrustError: Error, Equatable, CustomStringConvertible {
    case unableToReadCurrentTask
    case missingKeychainAccessGroupsEntitlement
    case invalidKeychainAccessGroupsEntitlement
    case missingExpectedAccessGroup
    case invalidExpectedAccessGroup

    var description: String {
        switch self {
        case .unableToReadCurrentTask:
            return "Unable to inspect the signed application task"
        case .missingKeychainAccessGroupsEntitlement:
            return "Missing keychain-access-groups entitlement"
        case .invalidKeychainAccessGroupsEntitlement:
            return "Invalid keychain-access-groups entitlement"
        case .missingExpectedAccessGroup:
            return "Required OpenConnect Keychain access group is missing"
        case .invalidExpectedAccessGroup:
            return "Required OpenConnect Keychain access group is not concrete"
        }
    }
}

enum OpenConnectBuildTrust {
    static let keychainAccessGroupSuffix =
        ".com.geiserx.vpn-bypass.openconnect"
    static let localSigningNotice =
        "Local test signing — save password again after replacing this build."

    static func currentCredentialSecurityMode() throws
        -> OpenConnectCredentialSecurityMode {
        #if VPNBYPASS_PRODUCTION_SIGNING
        return try productionSecurityMode {
            try currentKeychainAccessGroupsEntitlement()
        }
        #else
        return .localClassicKeychain
        #endif
    }

    static func productionSecurityMode(
        entitlementReader: () throws -> Any?
    ) throws -> OpenConnectCredentialSecurityMode {
        try productionSecurityMode(
            fromKeychainAccessGroupsEntitlement: entitlementReader()
        )
    }

    static func productionSecurityMode(
        fromKeychainAccessGroupsEntitlement entitlement: Any?
    ) throws -> OpenConnectCredentialSecurityMode {
        guard let entitlement else {
            throw OpenConnectBuildTrustError.missingKeychainAccessGroupsEntitlement
        }
        guard let rawGroups = entitlement as? [Any],
              rawGroups.allSatisfy({ $0 is String }) else {
            throw OpenConnectBuildTrustError.invalidKeychainAccessGroupsEntitlement
        }

        let groups = rawGroups.compactMap { $0 as? String }
        guard !groups.contains(where: containsUnexpandedPlaceholder) else {
            throw OpenConnectBuildTrustError.invalidExpectedAccessGroup
        }
        guard let accessGroup = groups.first(where: {
            $0.hasSuffix(keychainAccessGroupSuffix)
        }) else {
            throw OpenConnectBuildTrustError.missingExpectedAccessGroup
        }

        let prefix = accessGroup.dropLast(keychainAccessGroupSuffix.count)
        guard !prefix.isEmpty else {
            throw OpenConnectBuildTrustError.invalidExpectedAccessGroup
        }

        return .productionDataProtection(accessGroup: accessGroup)
    }

    private static func containsUnexpandedPlaceholder(_ value: String) -> Bool {
        value.contains("$(") || value.contains("${")
    }

    private static func currentKeychainAccessGroupsEntitlement() throws -> Any? {
        guard let task = SecTaskCreateFromSelf(nil) else {
            throw OpenConnectBuildTrustError.unableToReadCurrentTask
        }
        return SecTaskCopyValueForEntitlement(
            task,
            "keychain-access-groups" as CFString,
            nil
        )
    }
}
