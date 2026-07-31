import Foundation
import Security
import XCTest
@testable import VPNBypassCore

final class OpenConnectCredentialStoreTests: XCTestCase {
    private let profileID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
    private let accessGroup = "TEAMID.com.geiserx.vpn-bypass.openconnect"

    func testBaseQueryUsesGenericPasswordServiceAndProfileAccount() {
        let query = OpenConnectKeychainQuery.base(profileID: profileID)

        XCTAssertEqual(query[kSecClass as String] as? String, kSecClassGenericPassword as String)
        XCTAssertEqual(
            query[kSecAttrService as String] as? String,
            "com.geiserx.vpn-bypass.openconnect"
        )
        XCTAssertEqual(query[kSecAttrAccount as String] as? String, profileID.uuidString)
        XCTAssertNil(query[kSecAttrAccessible as String])
    }

    func testInMemoryStoreReplacesAndDeletesArbitraryBytes() throws {
        let store = InMemoryOpenConnectCredentialStore()
        let first = Data([0xFF, 0xFE, 0xFD])
        let second = Data([0x80, 0x81])

        try store.save(first, for: profileID)
        XCTAssertTrue(try store.contains(for: profileID))
        try store.save(second, for: profileID)
        XCTAssertEqual(try store.read(for: profileID), second)
        try store.delete(for: profileID)

        XCTAssertFalse(try store.contains(for: profileID))
        XCTAssertNil(try store.read(for: profileID))
    }

    func testProductionScopeIsUsedForEveryOperation() throws {
        let backend = FakeOpenConnectKeychainBackend(
            updateStatuses: [errSecSuccess],
            copyResponses: [
                (errSecSuccess, Data("secret".utf8)),
                (errSecSuccess, nil)
            ],
            deleteStatuses: [errSecSuccess]
        )
        let store = makeProductionStore(backend: backend)

        try store.save(Data("secret".utf8), for: profileID)
        _ = try store.read(for: profileID)
        _ = try store.contains(for: profileID)
        try store.delete(for: profileID)

        for query in backend.allQueries {
            XCTAssertEqual(query[kSecUseDataProtectionKeychain as String] as? Bool, true)
            XCTAssertEqual(query[kSecAttrAccessGroup as String] as? String, accessGroup)
        }
        XCTAssertEqual(backend.classicKeychainCallCount, 0)
    }

    func testLocalScopeOmitsDataProtectionAndAccessGroup() throws {
        let backend = FakeOpenConnectKeychainBackend(updateStatuses: [errSecSuccess])
        let store = OpenConnectCredentialStore(
            backend: backend,
            securityMode: .localClassicKeychain
        )

        try store.save(Data("secret".utf8), for: profileID)

        let query = try XCTUnwrap(backend.updateQueries.first)
        XCTAssertNil(query[kSecUseDataProtectionKeychain as String])
        XCTAssertNil(query[kSecAttrAccessGroup as String])
        XCTAssertEqual(backend.classicKeychainCallCount, 1)
    }

    func testSaveRejectsInvalidBytesBeforeCallingBackend() {
        let invalidCredentials = [
            Data(),
            Data(repeating: 0x61, count: 4_097),
            Data([0x61, 0x00, 0x62]),
            Data([0x61, 0x0D, 0x62]),
            Data([0x61, 0x0A, 0x62])
        ]

        for credential in invalidCredentials {
            let backend = FakeOpenConnectKeychainBackend()
            let store = makeProductionStore(backend: backend)

            XCTAssertThrowsError(try store.save(credential, for: profileID))
            XCTAssertEqual(backend.totalCallCount, 0)
        }
    }

    func testSaveAccepts4096BytesAndNonUTF8Bytes() throws {
        let backend = FakeOpenConnectKeychainBackend(
            updateStatuses: [errSecSuccess, errSecSuccess]
        )
        let store = makeProductionStore(backend: backend)

        try store.save(Data(repeating: 0x61, count: 4_096), for: profileID)
        try store.save(Data([0xFF, 0xFE, 0xFD]), for: profileID)

        XCTAssertEqual(backend.updateAttributes.count, 2)
    }

    func testUpdateSuccessDoesNotAdd() throws {
        let backend = FakeOpenConnectKeychainBackend(updateStatuses: [errSecSuccess])
        let store = makeProductionStore(backend: backend)

        try store.save(Data("secret".utf8), for: profileID)

        XCTAssertEqual(backend.updateQueries.count, 1)
        XCTAssertEqual(backend.addAttributes.count, 0)
        XCTAssertEqual(
            backend.updateAttributes.first?[kSecValueData as String] as? Data,
            Data("secret".utf8)
        )
    }

    func testItemNotFoundUpdateAddsWithValueAndThisDeviceOnlyAccessibility() throws {
        let backend = FakeOpenConnectKeychainBackend(
            updateStatuses: [errSecItemNotFound],
            addStatuses: [errSecSuccess]
        )
        let store = makeProductionStore(backend: backend)

        try store.save(Data("secret".utf8), for: profileID)

        let add = try XCTUnwrap(backend.addAttributes.first)
        XCTAssertEqual(add[kSecValueData as String] as? Data, Data("secret".utf8))
        XCTAssertEqual(
            add[kSecAttrAccessible as String] as? String,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
        )
        XCTAssertEqual(add[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(add[kSecAttrAccessGroup as String] as? String, accessGroup)
    }

    func testLocalClassicFirstAddUsesLoginKeychainDefaultAccessibility() throws {
        let backend = FakeOpenConnectKeychainBackend(
            updateStatuses: [errSecItemNotFound],
            addStatuses: [errSecSuccess]
        )
        let store = OpenConnectCredentialStore(
            backend: backend,
            securityMode: .localClassicKeychain
        )

        try store.save(Data("secret".utf8), for: profileID)

        let add = try XCTUnwrap(backend.addAttributes.first)
        XCTAssertNil(add[kSecAttrAccessible as String])
        XCTAssertNil(add[kSecUseDataProtectionKeychain as String])
        XCTAssertNil(add[kSecAttrAccessGroup as String])
    }

    func testUnexpectedUpdateStatusDoesNotAdd() {
        let backend = FakeOpenConnectKeychainBackend(updateStatuses: [errSecAuthFailed])
        let store = makeProductionStore(backend: backend)

        XCTAssertThrowsError(try store.save(Data("secret".utf8), for: profileID)) { error in
            XCTAssertEqual(
                error as? OpenConnectCredentialStoreError,
                .keychain(operation: .update, status: errSecAuthFailed)
            )
        }
        XCTAssertEqual(backend.addAttributes.count, 0)
    }

    func testConcurrentDuplicateAddRetriesUpdateOnce() throws {
        let backend = FakeOpenConnectKeychainBackend(
            updateStatuses: [errSecItemNotFound, errSecSuccess],
            addStatuses: [errSecDuplicateItem]
        )
        let store = makeProductionStore(backend: backend)

        try store.save(Data("secret".utf8), for: profileID)

        XCTAssertEqual(backend.updateQueries.count, 2)
        XCTAssertEqual(backend.addAttributes.count, 1)
    }

    func testReadReturnsDataAndRequestsOneDataResult() throws {
        let credential = Data([0xFF, 0xFE])
        let backend = FakeOpenConnectKeychainBackend(
            copyResponses: [(errSecSuccess, credential)]
        )
        let store = makeProductionStore(backend: backend)

        XCTAssertEqual(try store.read(for: profileID), credential)

        let query = try XCTUnwrap(backend.copyQueries.first)
        XCTAssertEqual(query[kSecMatchLimit as String] as? String, kSecMatchLimitOne as String)
        XCTAssertEqual(query[kSecReturnData as String] as? Bool, true)
        XCTAssertNil(query[kSecValueData as String])
    }

    func testReadReturnsNilWhenItemIsMissing() throws {
        let backend = FakeOpenConnectKeychainBackend(
            copyResponses: [(errSecItemNotFound, nil)]
        )
        let store = makeProductionStore(backend: backend)

        XCTAssertNil(try store.read(for: profileID))
    }

    func testReadRejectsSuccessfulNonDataResult() {
        let backend = FakeOpenConnectKeychainBackend(
            copyResponses: [(errSecSuccess, "not data")]
        )
        let store = makeProductionStore(backend: backend)

        XCTAssertThrowsError(try store.read(for: profileID)) { error in
            XCTAssertEqual(
                error as? OpenConnectCredentialStoreError,
                .invalidResult(operation: .read)
            )
        }
    }

    func testContainsUsesExistenceQueryWithoutReturningOrWritingData() throws {
        let backend = FakeOpenConnectKeychainBackend(
            copyResponses: [
                (errSecSuccess, nil),
                (errSecItemNotFound, nil)
            ]
        )
        let store = makeProductionStore(backend: backend)

        XCTAssertTrue(try store.contains(for: profileID))
        XCTAssertFalse(try store.contains(for: profileID))

        for query in backend.copyQueries {
            XCTAssertEqual(query[kSecMatchLimit as String] as? String, kSecMatchLimitOne as String)
            XCTAssertNil(query[kSecReturnData as String])
            XCTAssertNil(query[kSecValueData as String])
        }
    }

    func testDeleteTreatsMissingItemAsSuccess() {
        let backend = FakeOpenConnectKeychainBackend(deleteStatuses: [errSecItemNotFound])
        let store = makeProductionStore(backend: backend)

        XCTAssertNoThrow(try store.delete(for: profileID))
    }

    func testProductionEntitlementFailureDoesNotFallBackToClassicKeychain() {
        let backend = FakeOpenConnectKeychainBackend(
            updateStatuses: [errSecItemNotFound],
            addStatuses: [errSecMissingEntitlement]
        )
        let store = makeProductionStore(backend: backend)

        XCTAssertThrowsError(try store.save(Data("secret".utf8), for: profileID)) { error in
            XCTAssertEqual(
                error as? OpenConnectCredentialStoreError,
                .keychain(operation: .add, status: errSecMissingEntitlement)
            )
        }
        XCTAssertEqual(backend.classicKeychainCallCount, 0)
    }

    func testErrorDescriptionContainsOnlyOperationAndStatus() {
        let secret = "DO-NOT-LOG-THIS"
        let backend = FakeOpenConnectKeychainBackend(updateStatuses: [errSecAuthFailed])
        let store = makeProductionStore(backend: backend)

        XCTAssertThrowsError(try store.save(Data(secret.utf8), for: profileID)) { error in
            let description = String(describing: error)
            XCTAssertTrue(description.contains("update"))
            XCTAssertTrue(description.contains(String(errSecAuthFailed)))
            XCTAssertFalse(description.contains(secret))
        }
    }

    func testBuildTrustAcceptsConcreteExpectedAccessGroup() throws {
        XCTAssertEqual(
            try OpenConnectBuildTrust.productionSecurityMode(
                fromKeychainAccessGroupsEntitlement: [
                    "TEAMID.unrelated",
                    accessGroup
                ]
            ),
            .productionDataProtection(accessGroup: accessGroup)
        )
    }

    func testBuildTrustRejectsPlaceholderAndEmptyPrefixAccessGroups() {
        let invalidGroups: [[String]] = [
            ["$(AppIdentifierPrefix)com.geiserx.vpn-bypass.openconnect"],
            ["${AppIdentifierPrefix}com.geiserx.vpn-bypass.openconnect"],
            [".com.geiserx.vpn-bypass.openconnect"]
        ]

        for groups in invalidGroups {
            XCTAssertThrowsError(
                try OpenConnectBuildTrust.productionSecurityMode(
                    fromKeychainAccessGroupsEntitlement: groups
                )
            )
        }
    }

    func testBuildTrustRejectsWrongSuffixMissingAndInvalidEntitlementType() {
        let invalidEntitlements: [Any?] = [
            ["TEAMID.com.example.other"],
            nil,
            "TEAMID.com.geiserx.vpn-bypass.openconnect",
            [1, 2, 3]
        ]

        for entitlement in invalidEntitlements {
            XCTAssertThrowsError(
                try OpenConnectBuildTrust.productionSecurityMode(
                    fromKeychainAccessGroupsEntitlement: entitlement
                )
            )
        }
    }

    func testLocalBuildUsesClassicModeAndShowsExactNotice() throws {
        XCTAssertEqual(
            try OpenConnectBuildTrust.currentCredentialSecurityMode(),
            .localClassicKeychain
        )
        XCTAssertEqual(
            OpenConnectBuildTrust.localSigningNotice,
            "Local test signing — save password again after replacing this build."
        )
    }

    func testProductionResolverFailsWithoutFallingBackWhenEntitlementIsMissing() {
        var readerCallCount = 0

        XCTAssertThrowsError(
            try OpenConnectBuildTrust.productionSecurityMode {
                readerCallCount += 1
                return nil
            }
        )
        XCTAssertEqual(readerCallCount, 1)
    }

    private func makeProductionStore(
        backend: FakeOpenConnectKeychainBackend
    ) -> OpenConnectCredentialStore {
        OpenConnectCredentialStore(
            backend: backend,
            securityMode: .productionDataProtection(accessGroup: accessGroup)
        )
    }
}

private final class FakeOpenConnectKeychainBackend: OpenConnectKeychainBackend {
    var updateStatuses: [OSStatus]
    var addStatuses: [OSStatus]
    var copyResponses: [(OSStatus, Any?)]
    var deleteStatuses: [OSStatus]

    private(set) var updateQueries: [[String: Any]] = []
    private(set) var updateAttributes: [[String: Any]] = []
    private(set) var addAttributes: [[String: Any]] = []
    private(set) var copyQueries: [[String: Any]] = []
    private(set) var deleteQueries: [[String: Any]] = []

    init(
        updateStatuses: [OSStatus] = [errSecItemNotFound],
        addStatuses: [OSStatus] = [errSecSuccess],
        copyResponses: [(OSStatus, Any?)] = [(errSecItemNotFound, nil)],
        deleteStatuses: [OSStatus] = [errSecSuccess]
    ) {
        self.updateStatuses = updateStatuses
        self.addStatuses = addStatuses
        self.copyResponses = copyResponses
        self.deleteStatuses = deleteStatuses
    }

    var allQueries: [[String: Any]] {
        updateQueries + addAttributes + copyQueries + deleteQueries
    }

    var totalCallCount: Int {
        updateQueries.count + addAttributes.count + copyQueries.count + deleteQueries.count
    }

    var classicKeychainCallCount: Int {
        allQueries.filter {
            $0[kSecUseDataProtectionKeychain as String] == nil
                || $0[kSecAttrAccessGroup as String] == nil
        }.count
    }

    func update(
        query: [String: Any],
        attributes: [String: Any]
    ) -> OSStatus {
        updateQueries.append(query)
        updateAttributes.append(attributes)
        return updateStatuses.isEmpty ? errSecSuccess : updateStatuses.removeFirst()
    }

    func add(attributes: [String: Any]) -> OSStatus {
        addAttributes.append(attributes)
        return addStatuses.isEmpty ? errSecSuccess : addStatuses.removeFirst()
    }

    func copyMatching(query: [String: Any]) -> (status: OSStatus, result: Any?) {
        copyQueries.append(query)
        return copyResponses.isEmpty
            ? (errSecItemNotFound, nil)
            : copyResponses.removeFirst()
    }

    func delete(query: [String: Any]) -> OSStatus {
        deleteQueries.append(query)
        return deleteStatuses.isEmpty ? errSecSuccess : deleteStatuses.removeFirst()
    }
}

private final class InMemoryOpenConnectCredentialStore: OpenConnectCredentialStoring {
    private var credentials: [UUID: Data] = [:]

    func save(_ credential: Data, for profileID: UUID) throws {
        credentials[profileID] = credential
    }

    func read(for profileID: UUID) throws -> Data? {
        credentials[profileID]
    }

    func contains(for profileID: UUID) throws -> Bool {
        credentials[profileID] != nil
    }

    func delete(for profileID: UUID) throws {
        credentials.removeValue(forKey: profileID)
    }
}
