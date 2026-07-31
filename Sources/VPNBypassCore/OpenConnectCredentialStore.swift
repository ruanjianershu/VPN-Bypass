import Foundation
import Security

protocol OpenConnectCredentialStoring {
    func save(_ credential: Data, for profileID: UUID) throws
    func read(for profileID: UUID) throws -> Data?
    func contains(for profileID: UUID) throws -> Bool
    func delete(for profileID: UUID) throws
}

enum OpenConnectKeychainQuery {
    static let service = "com.geiserx.vpn-bypass.openconnect"

    static func base(profileID: UUID) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: profileID.uuidString
        ]
    }

    static func scopedBase(
        profileID: UUID,
        securityMode: OpenConnectCredentialSecurityMode
    ) -> [String: Any] {
        var query = base(profileID: profileID)
        switch securityMode {
        case .productionDataProtection(let accessGroup):
            query[kSecUseDataProtectionKeychain as String] = true
            query[kSecAttrAccessGroup as String] = accessGroup
        case .localClassicKeychain:
            break
        }
        return query
    }
}

enum OpenConnectCredentialSecurityMode: Equatable, Sendable {
    case productionDataProtection(accessGroup: String)
    case localClassicKeychain
}

enum OpenConnectKeychainOperation: String, Equatable, Sendable {
    case update
    case add
    case read
    case contains
    case delete
}

enum OpenConnectCredentialValidationFailure: Equatable, Sendable {
    case empty
    case tooLarge
    case prohibitedControlByte
}

enum OpenConnectCredentialStoreError: Error, Equatable, CustomStringConvertible {
    case invalidCredential(OpenConnectCredentialValidationFailure)
    case keychain(operation: OpenConnectKeychainOperation, status: OSStatus)
    case invalidResult(operation: OpenConnectKeychainOperation)

    var description: String {
        switch self {
        case .invalidCredential:
            return "OpenConnect credential validation failed"
        case .keychain(let operation, let status):
            return "OpenConnect Keychain \(operation.rawValue) failed (status \(status))"
        case .invalidResult(let operation):
            return "OpenConnect Keychain \(operation.rawValue) returned an invalid result"
        }
    }
}

protocol OpenConnectKeychainBackend {
    func update(query: [String: Any], attributes: [String: Any]) -> OSStatus
    func add(attributes: [String: Any]) -> OSStatus
    func copyMatching(query: [String: Any]) -> (status: OSStatus, result: Any?)
    func delete(query: [String: Any]) -> OSStatus
}

final class SystemOpenConnectKeychainBackend: OpenConnectKeychainBackend {
    func update(query: [String: Any], attributes: [String: Any]) -> OSStatus {
        SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }

    func add(attributes: [String: Any]) -> OSStatus {
        SecItemAdd(attributes as CFDictionary, nil)
    }

    func copyMatching(query: [String: Any]) -> (status: OSStatus, result: Any?) {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result)
    }

    func delete(query: [String: Any]) -> OSStatus {
        SecItemDelete(query as CFDictionary)
    }
}

final class OpenConnectCredentialStore: OpenConnectCredentialStoring {
    static let maximumCredentialBytes = 4_096

    private let backend: OpenConnectKeychainBackend
    private let securityMode: OpenConnectCredentialSecurityMode

    init(
        backend: OpenConnectKeychainBackend = SystemOpenConnectKeychainBackend(),
        securityMode: OpenConnectCredentialSecurityMode
    ) {
        self.backend = backend
        self.securityMode = securityMode
    }

    func save(_ credential: Data, for profileID: UUID) throws {
        try validate(credential)

        let query = scopedQuery(profileID: profileID)
        let updateAttributes = [kSecValueData as String: credential]
        let updateStatus = backend.update(
            query: query,
            attributes: updateAttributes
        )

        switch updateStatus {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            break
        default:
            throw OpenConnectCredentialStoreError.keychain(
                operation: .update,
                status: updateStatus
            )
        }

        var addAttributes = query
        addAttributes[kSecValueData as String] = credential
        switch securityMode {
        case .productionDataProtection:
            addAttributes[kSecAttrAccessible as String] =
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .localClassicKeychain:
            // Classic login-Keychain items use that Keychain's default accessibility.
            break
        }

        let addStatus = backend.add(attributes: addAttributes)
        switch addStatus {
        case errSecSuccess:
            return
        case errSecDuplicateItem:
            let retryStatus = backend.update(
                query: query,
                attributes: updateAttributes
            )
            guard retryStatus == errSecSuccess else {
                throw OpenConnectCredentialStoreError.keychain(
                    operation: .update,
                    status: retryStatus
                )
            }
        default:
            throw OpenConnectCredentialStoreError.keychain(
                operation: .add,
                status: addStatus
            )
        }
    }

    func read(for profileID: UUID) throws -> Data? {
        var query = scopedQuery(profileID: profileID)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecReturnData as String] = true

        let response = backend.copyMatching(query: query)
        switch response.status {
        case errSecSuccess:
            guard let credential = response.result as? Data else {
                throw OpenConnectCredentialStoreError.invalidResult(operation: .read)
            }
            return credential
        case errSecItemNotFound:
            return nil
        default:
            throw OpenConnectCredentialStoreError.keychain(
                operation: .read,
                status: response.status
            )
        }
    }

    func contains(for profileID: UUID) throws -> Bool {
        var query = scopedQuery(profileID: profileID)
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        let response = backend.copyMatching(query: query)
        switch response.status {
        case errSecSuccess:
            return true
        case errSecItemNotFound:
            return false
        default:
            throw OpenConnectCredentialStoreError.keychain(
                operation: .contains,
                status: response.status
            )
        }
    }

    func delete(for profileID: UUID) throws {
        let status = backend.delete(query: scopedQuery(profileID: profileID))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw OpenConnectCredentialStoreError.keychain(
                operation: .delete,
                status: status
            )
        }
    }

    private func scopedQuery(profileID: UUID) -> [String: Any] {
        OpenConnectKeychainQuery.scopedBase(
            profileID: profileID,
            securityMode: securityMode
        )
    }

    private func validate(_ credential: Data) throws {
        guard !credential.isEmpty else {
            throw OpenConnectCredentialStoreError.invalidCredential(.empty)
        }
        guard credential.count <= Self.maximumCredentialBytes else {
            throw OpenConnectCredentialStoreError.invalidCredential(.tooLarge)
        }
        guard !credential.contains(where: { $0 == 0 || $0 == 10 || $0 == 13 }) else {
            throw OpenConnectCredentialStoreError.invalidCredential(.prohibitedControlByte)
        }
    }
}
