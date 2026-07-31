# OpenConnect-Managed VPN Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make VPN Bypass securely own an OpenConnect AnyConnect tunnel, connect automatically after login using a Keychain password, and apply/repair Direct CIDR and suffix routing without Cisco Secure Client.

**Architecture:** The main app owns a typed profile, Keychain access, a pure connection state machine, and one `OpenConnectController`. A cdhash-pinned root helper owns a manifest-verified OpenConnect runtime, foreground process, session lease, and resource journal. `SplitRouteSessionController` is the only bridge into existing `RouteManager`; OpenConnect lifecycle code does not expand `RouteManager` or `HelperManager`.

**Tech Stack:** Swift 5.9, SwiftUI, POSIX `posix_spawn`, Security.framework Keychain, NSXPC, ServiceManagement, XCTest, zsh/Make, OpenConnect 9.21, macOS routing and scoped resolvers.

**Approved design:** `docs/superpowers/specs/2026-07-31-openconnect-managed-vpn-design.md`

---

## Scope and delivery order

This plan is intentionally phased. Phase A makes a root-owned OpenConnect runtime and helper process safe before automatic connection exists. Phase B adds the app-side control plane. Phase C coordinates routing/UI and performs live acceptance. Each phase ends in working, testable software and a separate commit.

Do not execute production OpenConnect as root from `/opt/homebrew`, `/usr/local`, or another user-writable directory, even temporarily. The existing one-off compatibility script remains test evidence only.

## File map

### New core files

- `Sources/VPNBypassCore/OpenConnectProfile.swift` — non-secret profile, compatibility preset, validation.
- `Sources/VPNBypassCore/OpenConnectCredentialStore.swift` — Keychain protocol and Security.framework implementation.
- `Sources/VPNBypassCore/OpenConnectBuildTrust.swift` — production access-group vs local-test signing mode.
- `Sources/VPNBypassCore/OpenConnectStateMachine.swift` — pure state/event reducer and retry policy.
- `Sources/VPNBypassCore/OpenConnectIPC.swift` — bounded Codable XPC request/status types.
- `Sources/VPNBypassCore/OpenConnectCommandPolicy.swift` — pure validated argument/environment construction.
- `Sources/VPNBypassCore/OpenConnectLogSanitizer.swift` — bounded streaming redaction policy.
- `Sources/VPNBypassCore/OpenConnectRuntimePolicy.swift` — manifest and installed-runtime validation.
- `Sources/VPNBypassCore/MachODependencyScanner.swift` — in-process fat Mach-O dependency/rpath inspection.
- `Sources/VPNBypassCore/ManagedSessionJournalModel.swift` — shared, Codable ownership and lease model.
- `Sources/VPNBypassCore/ManagedVpncTeardownState.swift` — allowlisted tunnel teardown state.
- `Sources/VPNBypassCore/OpenConnectProcessPolicy.swift` — pure process identity and signal decisions.
- `Sources/VPNBypassCore/OpenConnectHelperClient.swift` — dedicated XPC client for start/stop/status/lease.
- `Sources/VPNBypassCore/CiscoClientController.swift` — fixed Cisco CLI disconnect/status parser.
- `Sources/VPNBypassCore/OpenConnectController.swift` — sole connection-lifecycle owner.
- `Sources/VPNBypassCore/ManagedVPNServerRouteController.swift` — resolve/snapshot/verify physical VPN-server routes.
- `Sources/VPNBypassCore/OpenConnectTunnelProbe.swift` — production `utun`/address/default-route readiness probe.
- `Sources/VPNBypassCore/OpenConnectAppLifecycle.swift` — one managed/legacy lifecycle branch point.
- `Sources/VPNBypassCore/SplitRouteSessionController.swift` — narrow adapter to route/DNS activation and teardown.
- `Sources/VPNBypassCore/OpenConnectPresentation.swift` — pure connection/routing-health presentation mapping.
- `Sources/VPNBypassCore/OpenConnectViews.swift` — settings card and menu connection card.

### New helper/build files

- `Helper/OpenConnectProcessService.swift` — daemon-global process/session owner.
- `Helper/ManagedSessionJournal.swift` — root-only journal model and atomic persistence.
- `Helper/OpenConnectRuntimeInstaller.swift` — authenticated atomic runtime installation.
- `Sources/VPNBypassVpncAdapter/main.swift` — trusted vpnc-script adapter and recovery-disconnect entry point.
- `OpenConnectRuntime/runtime-lock.json` — pinned sources, hashes, versions, licenses, deployment target.
- `scripts/build-openconnect-runtime-native.sh` — build one architecture from locked sources.
- `scripts/merge-openconnect-runtime.sh` — assemble arm64/x86_64 payloads and deterministic manifest.
- `scripts/verify-openconnect-runtime.sh` — fail closed on architecture, linkage, owner/mode, or hash drift.
- `ThirdParty/OpenConnect/NOTICE.md` — version, source, license, vpnc-script revision, dependency notices.

### Existing files with thin wiring changes

- `Sources/VPNBypassCore/ConfigModel.swift`
- `Sources/VPNBypassCore/HelperProtocol.swift`
- `Sources/VPNBypassCore/HelperManager.swift`
- `Sources/VPNBypassCore/RouteManager.swift`
- `Sources/VPNBypassCore/SuffixDNSProxy.swift`
- `Sources/VPNBypassCore/VPNBypassApp.swift`
- `Sources/VPNBypassCore/SettingsView.swift`
- `Sources/VPNBypassCore/MenuBarViews.swift`
- `Helper/HelperTool.swift`
- `Helper/Info.plist`
- `Makefile`
- `.github/workflows/ci.yml`
- `.github/workflows/release.yml`
- `README.md`
- `docs/CHANGELOG.md`

## Phase 0: preserve the existing suffix-routing baseline

### Task 0: Verify and isolate the current suffix-direct work

**Files:**
- Review and commit only the currently modified suffix-routing files shown by `git status`.
- Exclude: `.beads/interactions.jsonl`

- [ ] **Step 1: Record the exact dirty-worktree scope**

Run:

```bash
git status --short
git diff --stat
git diff --check
```

Expected: only the already-developed suffix DNS, direct-suffix, helper resolver, VPN detector, config/UI, and their test changes appear; `git diff --check` exits zero.

- [ ] **Step 2: Run the existing focused regression suite**

Run:

```bash
swift test --filter 'DNSPacketTests|DirectSuffixPlannerTests|ResolverFilePlannerTests|SuffixDNSLifecyclePlannerTests|SuffixDNSProxyTests|VPNProcessDetectorTests|ConfigCodableTests|CustomModeEntryTests'
```

Expected: all selected tests pass.

- [ ] **Step 3: Run the whole package and helper build**

Run:

```bash
swift test
make build-helper
```

Expected: the whole XCTest suite passes and the universal helper is created without warnings or errors.

- [ ] **Step 4: Stage only the reviewed suffix baseline**

Run:

```bash
git add \
  Helper/HelperTool.swift Helper/Info.plist README.md \
  Sources/VPNBypassCore/ConfigModel.swift \
  Sources/VPNBypassCore/HelperManager.swift \
  Sources/VPNBypassCore/HelperProtocol.swift \
  Sources/VPNBypassCore/RouteManager.swift \
  Sources/VPNBypassCore/RulesTab.swift \
  Sources/VPNBypassCore/SettingsView.swift \
  Sources/VPNBypassCore/DNSPacket.swift \
  Sources/VPNBypassCore/DirectSuffixPlanner.swift \
  Sources/VPNBypassCore/ResolverFilePlanner.swift \
  Sources/VPNBypassCore/SuffixDNSLifecyclePlanner.swift \
  Sources/VPNBypassCore/SuffixDNSProxy.swift \
  Sources/VPNBypassCore/VPNProcessDetector.swift \
  Tests/VPNBypassTests/ConfigCodableTests.swift \
  Tests/VPNBypassTests/ConfigDeriveEdgeCaseTests.swift \
  Tests/VPNBypassTests/CustomModeEntryTests.swift \
  Tests/VPNBypassTests/RouteManagerLogicTests.swift \
  Tests/VPNBypassTests/RouteModelTests.swift \
  Tests/VPNBypassTests/DNSPacketTests.swift \
  Tests/VPNBypassTests/DirectSuffixPlannerTests.swift \
  Tests/VPNBypassTests/ResolverFilePlannerTests.swift \
  Tests/VPNBypassTests/SuffixDNSLifecyclePlannerTests.swift \
  Tests/VPNBypassTests/SuffixDNSProxyTests.swift \
  Tests/VPNBypassTests/VPNProcessDetectorTests.swift
git diff --cached --check
git diff --cached --stat
```

Expected: `.beads/interactions.jsonl` is not staged and the staged diff contains only the suffix-routing baseline.

- [ ] **Step 5: Commit the baseline**

Run:

```bash
git commit -m "feat: add live direct suffix routing"
git show --stat --oneline HEAD
```

Expected: one feature commit containing the reviewed baseline.

## Phase A: secure runtime and helper foundation

### Task 1: Add the non-secret OpenConnect profile

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectProfile.swift`
- Modify: `Sources/VPNBypassCore/ConfigModel.swift`
- Test: `Tests/VPNBypassTests/OpenConnectProfileTests.swift`
- Test: `Tests/VPNBypassTests/ConfigCodableTests.swift`
- Test: `Tests/VPNBypassTests/ExportSanitizationTests.swift`

- [ ] **Step 1: Write failing profile validation and Codable tests**

Add tests covering:

```swift
func testValidProfilePreservesHTTPSPathAndPort() throws {
    let profile = OpenConnectProfile(
        id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
        displayName: "Managed VPN",
        serverURL: "https://vpn.example.com:10000/group",
        username: "alice",
        compatibilityPreset: .ciscoSecureClient5Mac,
        serverCertificatePin: nil,
        autoConnectAtLogin: true,
        autoReconnect: true,
        enabled: true
    )

    let validated = try profile.validated()
    XCTAssertEqual(validated.url.host, "vpn.example.com")
    XCTAssertEqual(validated.url.port, 10000)
    XCTAssertEqual(validated.url.path, "/group")
}

func testProfileRejectsEmbeddedCredentialsAndControlCharacters() {
    XCTAssertThrowsError(try OpenConnectProfile(
        serverURL: "https://alice:secret@vpn.example.com",
        username: "alice"
    ).validated())
    XCTAssertThrowsError(try OpenConnectProfile(
        serverURL: "https://vpn.example.com",
        username: "alice\n--script=/tmp/pwn"
    ).validated())
    XCTAssertThrowsError(try OpenConnectProfile(
        serverURL: "https://vpn.example.com/group?next=other",
        username: "alice"
    ).validated())
    XCTAssertThrowsError(try OpenConnectProfile(
        serverURL: "https://vpn.example.com/group#fragment",
        username: "alice"
    ).validated())
    XCTAssertThrowsError(try OpenConnectProfile(
        serverURL: "https://vpn.example.com/%0a--script",
        username: "alice"
    ).validated())
}

func testCertificatePinAcceptsOnlyOpenConnectFingerprintFormat() {
    var profile = OpenConnectProfile(
        serverURL: "https://vpn.example.com",
        username: "alice"
    )
    profile.serverCertificatePin = "pin-sha256:invalid"
    XCTAssertThrowsError(try profile.validated())

    profile.serverCertificatePin =
        "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    XCTAssertThrowsError(try profile.validated())
    profile.confirmCurrentCertificatePin()
    XCTAssertNoThrow(try profile.validated())
}

func testOldConfigDefaultsToNoManagedProfile() throws {
    let decoded = try JSONDecoder().decode(RouteManager.Config.self, from: Data("{}".utf8))
    XCTAssertNil(decoded.openConnectProfile)
}

func testEncodedConfigContainsNoCredentialField() throws {
    var config = RouteManager.Config()
    config.openConnectProfile = OpenConnectProfile(
        serverURL: "https://vpn.example.com",
        username: "alice",
        enabled: true
    )
    let json = String(decoding: try JSONEncoder().encode(config), as: UTF8.self)
    XCTAssertFalse(json.localizedCaseInsensitiveContains("password"))
    XCTAssertFalse(json.localizedCaseInsensitiveContains("cookie"))
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run:

```bash
swift test --filter 'OpenConnectProfileTests|ConfigCodableTests|ExportSanitizationTests'
```

Expected: compilation fails because `OpenConnectProfile` and `openConnectProfile` do not exist.

- [ ] **Step 3: Implement the profile and strict validator**

Create the following public shape in `OpenConnectProfile.swift`:

```swift
import Foundation

enum OpenConnectCompatibilityPreset: String, Codable, CaseIterable, Sendable {
    case ciscoSecureClient5Mac

    var userAgent: String {
        "Cisco AnyConnect VPN Agent for Mac OS X 5.0.01242"
    }

    var osIdentity: String { "mac-intel" }
}

enum OpenConnectProfileError: Error, Equatable {
    case invalidURL
    case httpsRequired
    case embeddedCredentials
    case invalidHost
    case invalidEndpointCharacters
    case unsupportedQueryOrFragment
    case invalidDisplayName
    case invalidUsername
    case invalidCertificatePin
    case unconfirmedCertificatePin
}

struct ValidatedOpenConnectProfile: Equatable, Sendable {
    let id: UUID
    let displayName: String
    let url: URL
    let username: String
    let compatibilityPreset: OpenConnectCompatibilityPreset
    let serverCertificatePin: String?
}

struct OpenConnectProfile: Codable, Equatable, Sendable {
    var id = UUID()
    var displayName = "Managed VPN"
    var serverURL = ""
    var username = ""
    var compatibilityPreset = OpenConnectCompatibilityPreset.ciscoSecureClient5Mac
    var serverCertificatePin: String?
    var confirmedServerCertificatePin: String?
    var autoConnectAtLogin = true
    var autoReconnect = true
    var enabled = false

    func validated() throws -> ValidatedOpenConnectProfile {
        let forbidden = CharacterSet.controlCharacters
        guard serverURL.utf8.count <= 2_048,
              serverURL.rangeOfCharacter(from: forbidden) == nil,
              let components = URLComponents(string: serverURL),
              let url = components.url else { throw OpenConnectProfileError.invalidURL }
        guard let decodedPath = components.percentEncodedPath.removingPercentEncoding,
              decodedPath.rangeOfCharacter(from: forbidden) == nil else {
            throw OpenConnectProfileError.invalidEndpointCharacters
        }
        guard components.scheme?.lowercased() == "https" else {
            throw OpenConnectProfileError.httpsRequired
        }
        guard components.user == nil, components.password == nil else {
            throw OpenConnectProfileError.embeddedCredentials
        }
        guard components.query == nil, components.fragment == nil else {
            throw OpenConnectProfileError.unsupportedQueryOrFragment
        }
        guard let host = components.host,
              !host.isEmpty,
              !host.contains(where: \.isWhitespace) else {
            throw OpenConnectProfileError.invalidHost
        }
        guard !displayName.isEmpty,
              displayName.utf8.count <= 128,
              displayName.rangeOfCharacter(from: forbidden) == nil else {
            throw OpenConnectProfileError.invalidDisplayName
        }
        guard !username.isEmpty,
              username.utf8.count <= 256,
              username.rangeOfCharacter(from: forbidden) == nil else {
            throw OpenConnectProfileError.invalidUsername
        }
        if let pin = serverCertificatePin,
           pin.range(
               of: #"^pin-sha256:[A-Za-z0-9+/]{43}=$"#,
               options: .regularExpression
           ) == nil {
            throw OpenConnectProfileError.invalidCertificatePin
        }
        guard serverCertificatePin == confirmedServerCertificatePin else {
            throw OpenConnectProfileError.unconfirmedCertificatePin
        }
        return ValidatedOpenConnectProfile(
            id: id,
            displayName: displayName,
            url: url,
            username: username,
            compatibilityPreset: compatibilityPreset,
            serverCertificatePin: serverCertificatePin
        )
    }

    mutating func confirmCurrentCertificatePin() {
        confirmedServerCertificatePin = serverCertificatePin
    }
}
```

Add `var openConnectProfile: OpenConnectProfile?` to `RouteManager.Config`, decode it with `decodeIfPresent`, and leave it `nil` for old configurations. Canonicalize the endpoint once from validated scheme/host/port/path components. Task 4's helper-side request validation repeats the same control/query/fragment/userinfo checks rather than trusting app validation. The optional pin is the only TLS override and maps to OpenConnect's strict `--servercert` form; there is no certificate-check bypass. A first, changed, or imported pin stays pending until the user confirms that exact value; connection validation fails while pending. Do not add a credential key, password, cookie, executable path, script path, or argument array.

- [ ] **Step 4: Run focused and full tests**

Run:

```bash
swift test --filter 'OpenConnectProfileTests|ConfigCodableTests|ExportSanitizationTests'
swift test
```

Expected: all tests pass.

- [ ] **Step 5: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectProfile.swift \
  Sources/VPNBypassCore/ConfigModel.swift \
  Tests/VPNBypassTests/OpenConnectProfileTests.swift \
  Tests/VPNBypassTests/ConfigCodableTests.swift \
  Tests/VPNBypassTests/ExportSanitizationTests.swift
git commit -m "feat: add managed OpenConnect profile"
```

### Task 2: Add the pure connection state machine and retry policy

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectStateMachine.swift`
- Test: `Tests/VPNBypassTests/OpenConnectStateMachineTests.swift`
- Test: `Tests/VPNBypassTests/OpenConnectRetryPolicyTests.swift`

- [ ] **Step 1: Write failing transition and retry tests**

Add:

```swift
func testTunnelReadyMovesConnectingToConnected() {
    let machine = OpenConnectStateMachine()
    XCTAssertEqual(
        machine.reduce(state: .connecting(attempt: 7), event: .tunnelReady(sessionID: "s1")),
        .connected(sessionID: "s1")
    )
}

func testAuthenticationFailureNeverSchedulesRetry() {
    let machine = OpenConnectStateMachine()
    XCTAssertEqual(
        machine.reduce(state: .connecting(attempt: 1), event: .failed(.authenticationRejected)),
        .authenticationFailed
    )
}

func testManualDisconnectSuppressesReconnectForSession() {
    let machine = OpenConnectStateMachine()
    XCTAssertEqual(
        machine.reduce(state: .connected(sessionID: "s1"), event: .manualDisconnect),
        .stopping(manual: true)
    )
}

func testRetryScheduleCapsAtSixtySeconds() {
    XCTAssertEqual(
        (0..<8).map { OpenConnectRetryPolicy.delay(forAttempt: $0) },
        [2, 5, 10, 30, 60, 60, 60, 60]
    )
}

func testMatchingDegradedSessionRecoversWithoutTunnelRestart() {
    let machine = OpenConnectStateMachine()
    let state = OpenConnectConnectionState.connectedDegraded(
        sessionID: "s1",
        failedDestinations: ["22.50.0.0/16"]
    )
    XCTAssertEqual(
        machine.reduce(state: state, event: .routesRecovered(sessionID: "s1")),
        .connected(sessionID: "s1")
    )
    XCTAssertEqual(
        machine.reduce(state: state, event: .routesRecovered(sessionID: "old")),
        state
    )
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'OpenConnectStateMachineTests|OpenConnectRetryPolicyTests'
```

Expected: compilation fails because the state-machine types do not exist.

- [ ] **Step 3: Implement the pure reducer**

Use these stable public types:

```swift
enum OpenConnectFailure: String, Error, Codable, Equatable, Sendable {
    case prerequisite
    case missingCredential
    case authenticationRejected
    case conflictingVPN
    case transientNetwork
    case tunnelReadiness
    case routingDegraded

    var isRetryable: Bool {
        self == .transientNetwork || self == .tunnelReadiness
    }
}

enum OpenConnectConnectionState: Equatable, Sendable {
    case disabled
    case needsConfiguration
    case needsCredential
    case disconnected(manualSuppression: Bool)
    case waitingForNetwork
    case disconnectingConflictingVPN
    case connecting(attempt: UInt64)
    case connected(sessionID: String)
    case connectedDegraded(sessionID: String, failedDestinations: [String])
    case reconnecting(attempt: Int, delay: TimeInterval)
    case stopping(manual: Bool)
    case authenticationFailed
    case configurationFailed
    case conflictFailed
    case runtimeFailed(OpenConnectFailure)
}

enum OpenConnectEvent: Equatable, Sendable {
    case beginConnect(attempt: UInt64)
    case waitForNetwork
    case tunnelReady(sessionID: String)
    case routesDegraded([String])
    case routesRecovered(sessionID: String)
    case failed(OpenConnectFailure)
    case retryScheduled(attempt: Int)
    case manualDisconnect
    case stopped
}

struct OpenConnectRetryPolicy {
    static let schedule: [TimeInterval] = [2, 5, 10, 30, 60]

    static func delay(forAttempt attempt: Int) -> TimeInterval {
        schedule[min(max(attempt, 0), schedule.count - 1)]
    }
}
```

Implement `OpenConnectStateMachine.reduce(state:event:)` as an exhaustive switch. Permanent failures map to terminal action-required states; only retryable failures can produce `.reconnecting`. A `.stopped` event following `.stopping(manual: true)` produces `.disconnected(manualSuppression: true)`. Only `.routesRecovered` carrying the current degraded session ID returns that session to `.connected`; stale recovery results are ignored.

- [ ] **Step 4: Run tests**

Run:

```bash
swift test --filter 'OpenConnectStateMachineTests|OpenConnectRetryPolicyTests'
swift test
```

Expected: all tests pass.

- [ ] **Step 5: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectStateMachine.swift \
  Tests/VPNBypassTests/OpenConnectStateMachineTests.swift \
  Tests/VPNBypassTests/OpenConnectRetryPolicyTests.swift
git commit -m "feat: add OpenConnect connection state machine"
```

### Task 3: Add Keychain credential storage

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectCredentialStore.swift`
- Create: `Sources/VPNBypassCore/OpenConnectBuildTrust.swift`
- Modify: `VPNBypass.entitlements`
- Test: `Tests/VPNBypassTests/OpenConnectCredentialStoreTests.swift`

- [ ] **Step 1: Write failing query and fake-store tests**

Add:

```swift
func testKeychainQueryUsesGenericPasswordAndThisDeviceOnlyAccessibility() {
    let id = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
    let query = OpenConnectKeychainQuery.base(profileID: id)
    XCTAssertEqual(query[kSecClass as String] as? String, kSecClassGenericPassword as String)
    XCTAssertEqual(
        query[kSecAttrService as String] as? String,
        "com.geiserx.vpn-bypass.openconnect"
    )
    XCTAssertEqual(query[kSecAttrAccount as String] as? String, id.uuidString)
}

func testInMemoryStoreReplacesAndDeletesBytes() throws {
    let id = UUID()
    let store = InMemoryOpenConnectCredentialStore()
    try store.save(Data("first".utf8), for: id)
    try store.save(Data("second".utf8), for: id)
    XCTAssertEqual(try store.read(for: id), Data("second".utf8))
    try store.delete(for: id)
    XCTAssertNil(try store.read(for: id))
}

func testProductionModeUsesDataProtectionAccessGroupWithoutFallback() throws {
    let backend = FakeKeychainBackend()
    let store = OpenConnectCredentialStore(
        backend: backend,
        securityMode: .productionDataProtection(
            accessGroup: "TEAMID.com.geiserx.vpn-bypass.openconnect"
        )
    )
    try store.save(Data("secret".utf8), for: UUID())
    XCTAssertEqual(backend.lastAdd?[kSecUseDataProtectionKeychain as String] as? Bool, true)
    XCTAssertEqual(
        backend.lastAdd?[kSecAttrAccessGroup as String] as? String,
        "TEAMID.com.geiserx.vpn-bypass.openconnect"
    )
}

func testProductionModeDoesNotFallBackWhenEntitlementIsMissing() {
    let backend = FakeKeychainBackend(addStatus: errSecMissingEntitlement)
    let store = OpenConnectCredentialStore(
        backend: backend,
        securityMode: .productionDataProtection(
            accessGroup: "TEAMID.com.geiserx.vpn-bypass.openconnect"
        )
    )
    XCTAssertThrowsError(try store.save(Data("secret".utf8), for: UUID()))
    XCTAssertEqual(backend.classicKeychainCallCount, 0)
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter OpenConnectCredentialStoreTests
```

Expected: compilation fails because the credential-store types do not exist.

- [ ] **Step 3: Implement the store**

Use a protocol that keeps credentials as bytes:

```swift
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
}

enum OpenConnectCredentialSecurityMode: Equatable, Sendable {
    case productionDataProtection(accessGroup: String)
    case localClassicKeychain
}
```

`OpenConnectCredentialStore.save` must reject empty credentials, credentials above 4 KiB, and bytes containing NUL, CR, or LF. It must use `SecItemUpdate` when an item exists and `SecItemAdd` with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` otherwise. `read` requests one data result. `contains` must not request `kSecReturnData`. `delete` treats `errSecItemNotFound` as success. Convert every other `OSStatus` into a typed error without including credential bytes in descriptions.

Production releases use `kSecUseDataProtectionKeychain = true` and the signed access group `$(AppIdentifierPrefix)com.geiserx.vpn-bypass.openconnect` declared in `VPNBypass.entitlements`. They require one stable Developer ID/team across upgrades and fail closed on missing entitlement; no automatic fallback is allowed.

`localClassicKeychain` exists only for an explicitly labeled local ad-hoc acceptance build, whose Keychain item is saved after that exact build is installed. It supports reboot/login testing but makes no cross-upgrade promise. `OpenConnectBuildTrust.swift` selects production mode only under the `VPNBYPASS_PRODUCTION_SIGNING` compile condition, reads the concrete signed `keychain-access-groups` entitlement with Security.framework, and fails closed if the expected suffix is absent. Builds without that condition use local-test mode and visibly label the OpenConnect prerequisite state “Local test signing — save password again after replacing this build.”

Provide `InMemoryOpenConnectCredentialStore` only in the test file; production auto-connect uses the Security.framework implementation.

- [ ] **Step 4: Run tests**

Run:

```bash
swift test --filter OpenConnectCredentialStoreTests
swift test
```

Expected: all tests pass without prompting for real Keychain access.

- [ ] **Step 5: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectCredentialStore.swift \
  Sources/VPNBypassCore/OpenConnectBuildTrust.swift \
  VPNBypass.entitlements \
  Tests/VPNBypassTests/OpenConnectCredentialStoreTests.swift
git commit -m "feat: store OpenConnect credentials in Keychain"
```

### Task 4: Define bounded IPC, command policy, and secret redaction

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectIPC.swift`
- Create: `Sources/VPNBypassCore/OpenConnectCommandPolicy.swift`
- Create: `Sources/VPNBypassCore/OpenConnectLogSanitizer.swift`
- Test: `Tests/VPNBypassTests/OpenConnectIPCTests.swift`
- Test: `Tests/VPNBypassTests/OpenConnectCommandPolicyTests.swift`
- Test: `Tests/VPNBypassTests/OpenConnectLogSanitizerTests.swift`

- [ ] **Step 1: Write failing policy tests**

Add:

```swift
func testCommandContainsNoPasswordAndUsesTrustedPaths() throws {
    let request = OpenConnectStartRequest.fixture
    let command = try OpenConnectCommandPolicy.build(
        request: request,
        runtimeRoot: "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime"
    )
    XCTAssertEqual(
        command.executable.path,
        "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime/bin/openconnect"
    )
    XCTAssertTrue(command.arguments.contains("--passwd-on-stdin"))
    XCTAssertTrue(command.arguments.contains("--non-inter"))
    XCTAssertFalse(command.arguments.joined().contains("test-password"))
    XCTAssertNil(command.environment["DYLD_LIBRARY_PATH"])
    XCTAssertNil(command.environment["HTTPS_PROXY"])
}

func testStartRequestRejectsOversizeAndControlCharacters() {
    XCTAssertThrowsError(try OpenConnectStartRequest(
        sessionID: String(repeating: "a", count: 300),
        endpoint: "https://vpn.example.com",
        username: "alice",
        compatibilityPreset: .ciscoSecureClient5Mac
    ).validated())
}

func testSanitizerRedactsPasswordsCookiesAndAuthorization() {
    let secret = Data("known-secret".utf8)
    let input = """
    password=known-secret
    Set-Cookie: webvpn=abc123
    Authorization: Bearer token-value
    """
    let output = OpenConnectLogSanitizer.redact(input, secrets: [secret])
    XCTAssertFalse(output.contains("known-secret"))
    XCTAssertFalse(output.contains("abc123"))
    XCTAssertFalse(output.contains("token-value"))
    XCTAssertTrue(output.contains("[REDACTED]"))
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'OpenConnectIPCTests|OpenConnectCommandPolicyTests|OpenConnectLogSanitizerTests'
```

Expected: compilation fails because the IPC and policy types do not exist.

- [ ] **Step 3: Implement stable IPC types**

Define:

```swift
struct OpenConnectStartRequest: Codable, Equatable, Sendable {
    let sessionID: String
    let endpoint: String
    let username: String
    let compatibilityPreset: OpenConnectCompatibilityPreset
    let serverCertificatePin: String?
    let serverPhysicalRoutes: [ManagedServerRouteSnapshot]
}

struct ManagedServerRouteSnapshot: Codable, Equatable, Sendable {
    let address: String
    let interface: String
    let gateway: String
}

enum ManagedOpenConnectPhase: String, Codable, Sendable {
    case starting, cstpConnected, stopping, stopped, failed
}

struct ManagedOpenConnectStatus: Codable, Equatable, Sendable {
    let sessionID: String?
    let phase: ManagedOpenConnectPhase
    let pid: Int32?
    let tunnelAddress: String?
    let sanitizedMessage: String?
    let failure: OpenConnectFailure?
}

struct OpenConnectLeaseRequest: Codable, Equatable, Sendable {
    let sessionID: String
    let generation: UInt64
}

enum OpenConnectStopReason: String, Codable, Equatable, Sendable {
    case user, appTermination, supersededAttempt, leaseExpired, helperRecovery
}

struct OpenConnectStopRequest: Codable, Equatable, Sendable {
    let sessionID: String
    let reason: OpenConnectStopReason
}
```

Add `encoded(maxBytes:)` and `decode(_:maxBytes:)` helpers. Start requests are limited to 8 KiB, status to 64 KiB, lease/stop requests to 1 KiB, and credential bytes to 4 KiB. Decoding validates every field after JSON decoding. A start accepts 1–16 unique IPv4 server snapshots; the helper independently confirms their current physical interface/gateway before using them.

- [ ] **Step 4: Implement command and log policies**

`OpenConnectCommandPolicy.build` must return:

```swift
struct OpenConnectCommand: Equatable {
    let executable: URL
    let arguments: [String]
    let environment: [String: String]
    let workingDirectory: URL
}
```

The base argument order is:

```swift
[
    "--protocol=anyconnect",
    "--non-inter",
    "--user=\(request.username)",
    "--passwd-on-stdin",
    "--useragent=\(request.compatibilityPreset.userAgent)",
    "--os=\(request.compatibilityPreset.osIdentity)",
    "--cafile=\(runtimeRoot)/etc/ca-bundle.pem",
    "--script=\(runtimeRoot)/libexec/vpn-bypass-vpnc-adapter",
    request.endpoint
]
```

Use the fixed runtime CA bundle and the trusted `vpn-bypass-vpnc-adapter`, which delegates to the fixed `libexec/vpnc-script` and records only allowlisted teardown state. When a validated, confirmed certificate pin exists, insert exactly one `--servercert=<pin>` argument before `--script`; otherwise add no certificate option. No request can produce `--no-cert-check`, an arbitrary CA file, an arbitrary script, or an arbitrary environment value.

The executable is `\(runtimeRoot)/bin/openconnect`; the working directory is the root-owned session directory; the environment contains only fixed `PATH`, `HOME=/var/empty`, locale, and the trusted runtime's CA-file location. It contains no `DYLD_*`, `LD_*`, proxy, or inherited credential variables.

`OpenConnectLogSanitizer` must redact case-insensitive password/passwd, username/user, Cookie/Set-Cookie, webvpn, Authorization, token, and `X-CSTP-Cookie` fields, plus exact one-shot password and username byte sequences supplied for the active attempt. Cap each line at 4 KiB and the retained diagnostic tail at 64 KiB.

- [ ] **Step 5: Run tests**

Run:

```bash
swift test --filter 'OpenConnectIPCTests|OpenConnectCommandPolicyTests|OpenConnectLogSanitizerTests'
swift test
```

Expected: all tests pass.

- [ ] **Step 6: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectIPC.swift \
  Sources/VPNBypassCore/OpenConnectCommandPolicy.swift \
  Sources/VPNBypassCore/OpenConnectLogSanitizer.swift \
  Tests/VPNBypassTests/OpenConnectIPCTests.swift \
  Tests/VPNBypassTests/OpenConnectCommandPolicyTests.swift \
  Tests/VPNBypassTests/OpenConnectLogSanitizerTests.swift
git commit -m "feat: define secure OpenConnect IPC policy"
```

### Task 5: Add trusted-runtime manifest validation

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectRuntimePolicy.swift`
- Test: `Tests/VPNBypassTests/OpenConnectRuntimePolicyTests.swift`

- [ ] **Step 1: Write failing manifest-policy tests**

Create a temporary fixture tree and add:

```swift
func testValidRootOwnedManifestPassesInjectedMetadataChecks() throws {
    let manifest = OpenConnectRuntimeManifest(
        version: 1,
        openConnectVersion: "9.21",
        architectures: ["arm64", "x86_64"],
        files: [
            .init(
                path: "bin/openconnect",
                kind: .executable,
                sha256: String(repeating: "a", count: 64),
                mode: 0o555,
                architectures: ["arm64", "x86_64"],
                installName: nil,
                dependencies: ["@rpath/libopenconnect.5.dylib"]
            ),
            .init(
                path: "lib/libopenconnect.5.dylib",
                kind: .dylib,
                sha256: String(repeating: "e", count: 64),
                mode: 0o444,
                architectures: ["arm64", "x86_64"],
                installName: "@rpath/libopenconnect.5.dylib",
                dependencies: []
            ),
            .init(
                path: "libexec/vpnc-script",
                kind: .script,
                sha256: String(repeating: "b", count: 64),
                mode: 0o555,
                architectures: nil,
                installName: nil,
                dependencies: nil
            ),
            .init(
                path: "libexec/vpn-bypass-vpnc-adapter",
                kind: .executable,
                sha256: String(repeating: "f", count: 64),
                mode: 0o555,
                architectures: ["arm64", "x86_64"],
                installName: nil,
                dependencies: []
            ),
            .init(
                path: "etc/ca-bundle.pem",
                kind: .certificate,
                sha256: String(repeating: "c", count: 64),
                mode: 0o444,
                architectures: nil,
                installName: nil,
                dependencies: nil
            ),
            .init(
                path: "licenses/NOTICE.md",
                kind: .notice,
                sha256: String(repeating: "d", count: 64),
                mode: 0o444,
                architectures: nil,
                installName: nil,
                dependencies: nil
            )
        ]
    )
    let inspector = FakeRuntimeInspector.valid(for: manifest)
    XCTAssertNoThrow(try OpenConnectRuntimePolicy.validate(manifest, inspector: inspector))
}

func testManifestRejectsTraversalSymlinkWritableFileAndHashMismatch() {
    XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
        .fixture(path: "../escape"), inspector: .validFixture
    ))
    XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
        .fixture, inspector: .fixture(fileType: .symbolicLink)
    ))
    XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
        .fixture, inspector: .fixture(ownerUID: 501)
    ))
    XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
        .fixture, inspector: .fixture(mode: 0o775)
    ))
    XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
        .fixture, inspector: .fixture(sha256: String(repeating: "0", count: 64))
    ))
    XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
        .fixture, inspector: .fixture(directoryMode: 0o775)
    ))
    XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
        .fixture, inspector: .fixture(directoryType: .symbolicLink)
    ))
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter OpenConnectRuntimePolicyTests
```

Expected: compilation fails because runtime-manifest types do not exist.

- [ ] **Step 3: Implement the pure policy and injectable inspector**

Define:

```swift
struct OpenConnectRuntimeManifest: Codable, Equatable, Sendable {
    struct FileEntry: Codable, Equatable, Sendable {
        enum Kind: String, Codable, Sendable {
            case executable, dylib, script, certificate, notice
        }

        let path: String
        let kind: Kind
        let sha256: String
        let mode: UInt16
        let architectures: [String]?
        let installName: String?
        let dependencies: [String]?
    }

    let version: Int
    let openConnectVersion: String
    let architectures: [String]
    let files: [FileEntry]
}

enum RuntimeFileType: Equatable { case regular, directory, symbolicLink, other }

struct RuntimeFileMetadata: Equatable {
    let type: RuntimeFileType
    let ownerUID: uid_t
    let groupGID: gid_t
    let mode: UInt16
    let sha256: String
}

protocol OpenConnectRuntimeInspecting {
    func metadataForRootAndDirectories() throws -> [String: RuntimeFileMetadata]
    func metadata(forRelativePath path: String) throws -> RuntimeFileMetadata
}
```

`OpenConnectRuntimePolicy.validate` must require manifest version 1, architectures exactly `["arm64", "x86_64"]`, unique normalized relative paths, lowercase 64-character SHA-256 values, root UID 0, wheel GID 0, regular files, exact declared modes, and no group/world write bit. The runtime root and every directory component must be a real root:wheel directory, not a symlink, mode `0755` or stricter, and never group/world writable. It must require `bin/openconnect`, every declared `lib/*.dylib`, `libexec/vpn-bypass-vpnc-adapter`, `libexec/vpnc-script`, `etc/ca-bundle.pem`, and license/source notices. Every non-system dependency in a manifest entry must resolve to exactly one declared dylib entry. Executables and dylibs declare both architectures; scripts, certificates, and notices declare no architecture.

The production inspector opens the runtime root with `O_DIRECTORY | O_NOFOLLOW`, verifies and retains an anchored fd for the root, walks each component with `openat(..., O_DIRECTORY | O_NOFOLLOW)`, validates directory metadata with `fstat`, uses `fstatat(..., AT_SYMLINK_NOFOLLOW)` for files, and hashes the opened regular file. The process service retains the validated root/bin/lib dirfds through final executable identity preparation and verifies the executable fd/device/inode/hash immediately before `posix_spawn`; no user-writable path component is reintroduced after validation. The pure validator and path normalizer live in the core target; POSIX inspection is isolated behind the protocol.

- [ ] **Step 4: Run tests**

Run:

```bash
swift test --filter OpenConnectRuntimePolicyTests
swift test
```

Expected: all tests pass.

- [ ] **Step 5: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectRuntimePolicy.swift \
  Tests/VPNBypassTests/OpenConnectRuntimePolicyTests.swift
git commit -m "feat: validate trusted OpenConnect runtime"
```

### Task 6: Build and merge a universal OpenConnect runtime from locked sources

**Files:**
- Create: `OpenConnectRuntime/runtime-lock.json`
- Create: `scripts/build-openconnect-runtime-native.sh`
- Create: `scripts/merge-openconnect-runtime.sh`
- Create: `scripts/verify-openconnect-runtime.sh`
- Create: `scripts/collect-openconnect-sources.sh`
- Create: `ThirdParty/OpenConnect/NOTICE.md`
- Create: `Sources/VPNBypassCore/ManagedVpncTeardownState.swift`
- Create: `Sources/VPNBypassVpncAdapter/main.swift`
- Modify: `Package.swift`
- Modify: `Makefile`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `Casks/vpn-bypass.rb`
- Test: `Tests/Runtime/build-openconnect-runtime.test.sh`
- Test: `Tests/Runtime/verify-openconnect-runtime.test.sh`
- Test: `Tests/VPNBypassTests/ManagedVpncTeardownStateTests.swift`
- Test: `Tests/Signing/keychain-upgrade.command`

- [ ] **Step 1: Write failing lockfile and shell-policy tests**

Create:

```zsh
#!/bin/zsh
set -euo pipefail

repo_root="${0:A:h:h:h}"
build_script="$repo_root/scripts/build-openconnect-runtime-native.sh"
verify_script="$repo_root/scripts/verify-openconnect-runtime.sh"
lockfile="$repo_root/OpenConnectRuntime/runtime-lock.json"

[[ -x "$build_script" ]] || { print -u2 "missing native builder"; exit 1; }
[[ -x "$verify_script" ]] || { print -u2 "missing verifier"; exit 1; }
[[ -f "$lockfile" ]] || { print -u2 "missing runtime lock"; exit 1; }

rg -q 'MACOSX_DEPLOYMENT_TARGET=13.0' "$build_script"
rg -q 'install_name_tool' "$build_script"
rg -q '@rpath' "$build_script"
rg -q 'otool -L' "$verify_script"
rg -q 'vtool -show-build' "$verify_script"

if rg -q '/opt/homebrew/bin/openconnect|/usr/local/bin/openconnect' \
  "$repo_root/Helper/OpenConnectProcessService.swift" 2>/dev/null; then
    print -u2 "helper must not execute Homebrew"
    exit 1
fi
```

The test decodes the lockfile and requires a URL, SHA-256, version, and SPDX license for OpenConnect, vpnc-script, and every distributed non-system dylib. `verify-openconnect-runtime.test.sh` mutates one staged byte, adds a symlink, injects an absolute Homebrew install name, raises `LC_BUILD_VERSION` above macOS 13, and adds a group-write bit; every mutation must make verification fail.

- [ ] **Step 2: Run to verify failure**

Run:

```bash
zsh Tests/Runtime/build-openconnect-runtime.test.sh
zsh Tests/Runtime/verify-openconnect-runtime.test.sh
```

Expected: both fail because the lockfile and scripts do not exist.

- [ ] **Step 3: Pin every runtime input**

Create the top-level lock contract:

```json
{
  "formatVersion": 1,
  "deploymentTarget": "13.0",
  "openConnect": {
    "version": "9.21",
    "url": "https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz",
    "sha256": "5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58",
    "license": "LGPL-2.1-only",
    "expectedDylibs": ["libopenconnect.5.dylib"]
  },
  "vpncScript": {
    "revision": "ce9e961bd0f6b867e1c7c35f78f6fb973f6ff101",
    "sha256": "f0c4d936a382f07711263242699b5e2d85d1ace37136bb78785d352997c17742",
    "license": "GPL-2.0-or-later"
  },
  "dependencies": [
    {
      "name": "gmp",
      "version": "6.3.0",
      "url": "https://ftpmirror.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz",
      "sha256": "a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898",
      "license": "LGPL-3.0-or-later OR GPL-2.0-or-later",
      "expectedDylibs": ["libgmp.10.dylib"]
    },
    {
      "name": "gnutls",
      "version": "3.8.13",
      "url": "https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-3.8.13.tar.xz",
      "sha256": "ffed8ec1bf09c2426d4f14aae377de4753b53e537d685e604e99a8b16ca9c97e",
      "license": "LGPL-2.1-or-later AND GPL-3.0-only",
      "expectedDylibs": ["libgnutls.30.dylib"]
    },
    {
      "name": "nettle",
      "version": "4.0",
      "url": "https://ftpmirror.gnu.org/gnu/nettle/nettle-4.0.tar.gz",
      "sha256": "3addbc00da01846b232fb3bc453538ea5468da43033f21bb345cb1e9073f5094",
      "license": "GPL-2.0-or-later OR LGPL-3.0-or-later",
      "expectedDylibs": ["libnettle.9.dylib", "libhogweed.7.dylib"]
    },
    {
      "name": "p11-kit",
      "version": "0.26.4",
      "url": "https://github.com/p11-glue/p11-kit/releases/download/0.26.4/p11-kit-0.26.4.tar.xz",
      "sha256": "89c3ffb10e076ee036e14732bf6547a1e1c4fb48699a5dee7ceb5ce4f7c0c462",
      "license": "BSD-3-Clause",
      "expectedDylibs": ["libp11-kit.0.dylib"]
    },
    {
      "name": "stoken",
      "version": "0.93",
      "url": "https://github.com/stoken-dev/stoken/archive/refs/tags/v0.93.tar.gz",
      "sha256": "102e2d112b275efcdc20ef438670e4f24f08870b9072a81fda316efcc38aef9c",
      "license": "LGPL-2.1-or-later",
      "expectedDylibs": ["libstoken.1.dylib"]
    },
    {
      "name": "gettext",
      "version": "1.0",
      "url": "https://ftpmirror.gnu.org/gnu/gettext/gettext-1.0.tar.gz",
      "sha256": "85d99b79c981a404874c02e0342176cf75c7698e2b51fe41031cf6526d974f1a",
      "license": "GPL-3.0-or-later AND LGPL-2.1-or-later",
      "expectedDylibs": ["libintl.8.dylib"]
    },
    {
      "name": "ca-certificates",
      "version": "2026-07-16",
      "url": "https://curl.se/ca/cacert-2026-07-16.pem",
      "sha256": "3ff344e30b9b1ed2971044eabb438a08f2e2245ddb5f8ab1a3ad8b63ab4eaf91",
      "license": "MPL-2.0",
      "expectedDylibs": []
    },
    {
      "name": "libunistring",
      "version": "1.4.2",
      "url": "https://ftpmirror.gnu.org/gnu/libunistring/libunistring-1.4.2.tar.gz",
      "sha256": "e82664b170064e62331962126b259d452d53b227bb4a93ab20040d846fec01d8",
      "license": "GPL-2.0-or-later OR LGPL-3.0-or-later",
      "expectedDylibs": ["libunistring.5.dylib"]
    },
    {
      "name": "json-c",
      "version": "0.19",
      "url": "https://s3.amazonaws.com/json-c_releases/releases/json-c-0.19.tar.gz",
      "sha256": "37ad0249902e301bd9052bf712e511fcc6acff4ecaad4b5900aad9ce564e26de",
      "license": "MIT",
      "expectedDylibs": []
    },
    {
      "name": "libidn2",
      "version": "2.3.8",
      "url": "https://ftpmirror.gnu.org/gnu/libidn/libidn2-2.3.8.tar.gz",
      "sha256": "f557911bf6171621e1f72ff35f5b1825bb35b52ed45325dcdee931e5d3c0787a",
      "license": "(GPL-2.0-or-later OR LGPL-3.0-or-later) AND Unicode-TOU AND Unicode-DFS-2016 AND GPL-3.0-or-later AND LGPL-2.1-or-later AND FSFAP-no-warranty-disclaimer",
      "expectedDylibs": ["libidn2.0.dylib"]
    },
    {
      "name": "libtasn1",
      "version": "4.21.0",
      "url": "https://ftpmirror.gnu.org/gnu/libtasn1/libtasn1-4.21.0.tar.gz",
      "sha256": "1d8a444a223cc5464240777346e125de51d8e6abf0b8bac742ac84609167dc87",
      "license": "LGPL-2.1-or-later",
      "expectedDylibs": ["libtasn1.6.dylib"]
    },
    {
      "name": "libtommath",
      "version": "1.3.0",
      "url": "https://github.com/libtom/libtommath/releases/download/v1.3.0/ltm-1.3.0.tar.xz",
      "sha256": "296272d93435991308eb73607600c034b558807a07e829e751142e65ccfa9d08",
      "license": "Unlicense",
      "expectedDylibs": ["libtommath.1.dylib"]
    },
    {
      "name": "libtomcrypt",
      "version": "1.18.2",
      "url": "https://github.com/libtom/libtomcrypt/archive/refs/tags/v1.18.2.tar.gz",
      "sha256": "d870fad1e31cb787c85161a8894abb9d7283c2a654a9d3d4c6d45a1eba59952c",
      "license": "Unlicense",
      "expectedDylibs": ["libtomcrypt.1.dylib"]
    }
  ]
}
```

Treat this array as the complete source lock for the selected build options. Some entries are build inputs with an empty distributed-dylib list. The builder computes the actual final Mach-O closure from `bin/openconnect` and rejects an unlisted dependency, unexpected dylib, or mismatched source.

- [ ] **Step 4: Implement one native source build**

`build-openconnect-runtime-native.sh` accepts `--arch arm64|x86_64`, `--lock`, and `--output`. It first requires `uname -m` to equal the requested architecture, then sets:

```zsh
set -euo pipefail
umask 022
export MACOSX_DEPLOYMENT_TARGET=13.0
export CFLAGS="-O2 -arch $requested_arch -mmacosx-version-min=13.0"
export CXXFLAGS="$CFLAGS"
export LDFLAGS="-arch $requested_arch -mmacosx-version-min=13.0"

curl --fail --location --proto '=https' --tlsv1.2 \
  "$locked_source_url" -o "$download"
[[ "$(shasum -a 256 "$download" | awk '{print $1}')" == "$locked_sha256" ]]
```

Build every locked dependency and OpenConnect from source into a throwaway prefix. Stage:

```text
native-<arch>/
  bin/openconnect
  lib/*.dylib
  libexec/vpnc-script
  etc/ca-bundle.pem
  licenses/*
```

Rewrite non-system load commands to `@rpath/<basename>`, add only `@executable_path/../lib` to the executable, and set dylib IDs to `@rpath/<basename>`. Sign each Mach-O explicitly after rewriting. Reject unresolved dependencies, name collisions, symlinks, the wrong native architecture, or `vtool -show-build` reporting `minos` above 13.0.

- [ ] **Step 5: Merge and manifest the universal runtime**

`merge-openconnect-runtime.sh` requires arm64 and x86_64 native roots. It compares scripts, notices, and certificates byte-for-byte, then uses `lipo -create` for each matching Mach-O. Produce:

```text
.build/openconnect-runtime/universal/
  bin/openconnect
  lib/*.dylib
  libexec/vpn-bypass-vpnc-adapter
  libexec/vpnc-script
  etc/ca-bundle.pem
  licenses/*
  manifest.json
```

Add a `VPNBypassVpncAdapter` executable target. Build it universal at macOS 13 and copy it into the merged runtime before signing. The adapter:

- accepts the normal vpnc `reason=connect|disconnect` environment or the fixed helper-only `--recover-disconnect` mode;
- obtains the session directory only from the helper-fixed `VPNBYPASS_SESSION_DIR` environment and rejects symlinks, wrong owner/mode, or paths outside `/var/run/vpn-bypass-openconnect/`;
- persists only the exact environment keys read by the locked vpnc-script, plus a pre-change default-route/DNS snapshot; it explicitly excludes names containing password, cookie, token, authorization, proxy, `DYLD_`, or `LD_`;
- fsyncs an allowlisted Codable teardown state before delegating to the fixed `libexec/vpnc-script`;
- launches the script directly without a shell command string and returns its exit status;
- removes teardown state only after a successful disconnect;
- in recovery mode reconstructs only the allowlisted disconnect environment and calls the same fixed script idempotently.

`ManagedVpncTeardownStateTests` parse the locked vpnc-script to require that every environment variable it reads is either persisted or explicitly proven irrelevant to disconnect. Tests reject extra keys, traversal/session substitution, secrets, oversized values, and corrupted state.

Sign the final universal Mach-O files, including the adapter, explicitly, then generate the deterministic Task 5 manifest from their post-signing bytes. No later command may mutate or recursively re-sign the runtime.

`verify-openconnect-runtime.sh` validates hashes, modes, both architectures, `minos <= 13.0`, absence of symlinks and extra files, the single allowed rpath, and complete load-command closure. It rejects `/opt/homebrew`, `/usr/local`, or any other absolute non-system dependency.

- [ ] **Step 6: Wire build, signing, and CI**

Add:

```make
.PHONY: runtime-native verify-runtime-native runtime-universal verify-runtime

OPENCONNECT_RUNTIME = .build/openconnect-runtime/universal

runtime-native:
	zsh scripts/build-openconnect-runtime-native.sh \
	  --arch "$$(uname -m)" \
	  --lock OpenConnectRuntime/runtime-lock.json \
	  --output ".build/openconnect-runtime/native-$$(uname -m)"

verify-runtime-native:
	zsh scripts/verify-openconnect-runtime.sh \
	  ".build/openconnect-runtime/native-$$(uname -m)" \
	  --expected-arch "$$(uname -m)"

runtime-universal:
	zsh scripts/merge-openconnect-runtime.sh \
	  --arm64 .build/openconnect-runtime/native-arm64 \
	  --x86_64 .build/openconnect-runtime/native-x86_64 \
	  --output "$(OPENCONNECT_RUNTIME)"

verify-runtime:
	zsh scripts/verify-openconnect-runtime.sh "$(OPENCONNECT_RUNTIME)"

bundle: verify-runtime build build-helper
	@mkdir -p "$(APP_BUNDLE)/Contents/Resources/OpenConnectRuntime"
	@cp -R "$(OPENCONNECT_RUNTIME)/." \
	  "$(APP_BUNDLE)/Contents/Resources/OpenConnectRuntime/"
```

CI adds a native runtime matrix:

```yaml
strategy:
  matrix:
    include:
      - runner: macos-15
        arch: arm64
      - runner: macos-15-intel
        arch: x86_64
runs-on: ${{ matrix.runner }}
```

Each native job uploads only its locked `native-<arch>` payload. A dependent macOS job downloads both, runs `merge-openconnect-runtime.sh` and `verify-openconnect-runtime.sh`, and uploads exactly one artifact named `openconnect-runtime-universal`. It runs for pull requests and manual branch dispatches so Task 17 can install-test before release.

Release CI uses the same two native runner labels, merge, and verification contract before building the helper/app. It must not reuse a developer's local Homebrew bottle or an artifact from another commit.

Change release signing order to:

```text
rewrite runtime → sign runtime Mach-O → generate manifest → build helper
→ copy runtime → sign helper/vpnb/main explicitly → sign only outer app → DMG
```

Remove mutating `codesign --force --deep` from `Makefile` and any Cask postflight deep re-signing. Keep `codesign --verify --deep --strict` as verification only. Pin all GitHub Actions by commit SHA.

Production `make release` requires a non-ad-hoc `VPN_BYPASS_CODESIGN_IDENTITY`, derives its Team ID, materializes a concrete build-only entitlement from `VPNBypass.entitlements`, compiles with `-Xswiftc -DVPNBYPASS_PRODUCTION_SIGNING`, and signs the main app with that entitlement. It rejects `-`, an empty identity, or a missing/mismatched Team ID. Release CI verifies the signed access group and designated requirement before packaging. Add a distinct `make release-local` for the current-machine acceptance build; it compiles without the production-signing condition, signs ad-hoc in the same inner-to-outer order, and never feeds the production Cask or release workflow.

Add a signing integration harness that uses two fixture app versions signed by the same stable identity: version N stores a canary credential, version N+1 reads it without UI interaction, then deletes it. Run this gate whenever release signing credentials are present. A release cannot claim upgrade-stable auto-connect unless this N→N+1 test passes.

- [ ] **Step 7: Add license and corresponding-source assets**

`ThirdParty/OpenConnect/NOTICE.md` records OpenConnect 9.21, its exact source and hash, vpnc-script revision/hash, and every distributed library's license. `collect-openconnect-sources.sh` produces:

```text
VPN-Bypass-<version>-openconnect-sources.tar.xz
VPN-Bypass-<version>-runtime.spdx.json
```

Release CI uploads both beside the DMG. The source archive includes locked sources, patches, lockfile, build/merge scripts, and full license texts.

- [ ] **Step 8: Run runtime tests**

Run:

```bash
zsh Tests/Runtime/build-openconnect-runtime.test.sh
zsh Tests/Runtime/verify-openconnect-runtime.test.sh
swift test --filter ManagedVpncTeardownStateTests
make runtime-native
make verify-runtime-native
make build-helper
```

Expected: shell tests pass, the native payload uses only locked inputs, matches the current native architecture, and has `minos <= 13.0`; the existing helper builds. The strict universal gate runs in CI after both native artifacts are available and again in Task 17 after download.

- [ ] **Step 9: Commit**

Run:

```bash
git add OpenConnectRuntime/runtime-lock.json \
  scripts/build-openconnect-runtime-native.sh \
  scripts/merge-openconnect-runtime.sh \
  scripts/verify-openconnect-runtime.sh \
  scripts/collect-openconnect-sources.sh \
  ThirdParty/OpenConnect/NOTICE.md \
  Sources/VPNBypassCore/ManagedVpncTeardownState.swift \
  Sources/VPNBypassVpncAdapter/main.swift Package.swift \
  Tests/Runtime/build-openconnect-runtime.test.sh \
  Tests/Runtime/verify-openconnect-runtime.test.sh \
  Tests/VPNBypassTests/ManagedVpncTeardownStateTests.swift \
  Tests/Signing/keychain-upgrade.command \
  Makefile .github/workflows/ci.yml .github/workflows/release.yml \
  Casks/vpn-bypass.rb
git commit -m "build: package trusted OpenConnect runtime"
```

### Task 7: Install the bundled runtime atomically through the authenticated helper

**Files:**
- Create: `Sources/VPNBypassCore/MachODependencyScanner.swift`
- Create: `Helper/OpenConnectRuntimeInstaller.swift`
- Modify: `Sources/VPNBypassCore/HelperProtocol.swift`
- Modify: `Sources/VPNBypassCore/HelperManager.swift`
- Modify: `Helper/HelperTool.swift`
- Modify: `Makefile`
- Test: `Tests/VPNBypassTests/MachODependencyScannerTests.swift`
- Test: `Tests/VPNBypassTests/OpenConnectRuntimeInstallationPolicyTests.swift`
- Test: `Tests/VPNBypassTests/SensitiveCallerPolicyTests.swift`

- [ ] **Step 1: Write failing Mach-O and installation-policy tests**

Use small checked-in fat Mach-O header/load-command fixtures and add:

```swift
func testScannerAcceptsOnlyUniversalRuntimeAndAllowedRPath() throws {
    let result = try MachODependencyScanner.scan(Data.fixtureUniversalOpenConnect)
    XCTAssertEqual(Set(result.architectures), ["arm64", "x86_64"])
    XCTAssertEqual(result.rpaths, ["@executable_path/../lib"])
    XCTAssertTrue(result.dependencies.contains("@rpath/libopenconnect.5.dylib"))
}

func testScannerRejectsHomebrewDependencyAndUnsupportedMinimumOS() {
    XCTAssertThrowsError(try MachODependencyScanner.scan(.fixtureWithHomebrewLoadCommand))
    XCTAssertThrowsError(try MachODependencyScanner.scan(.fixtureWithMinimumOS("14.0")))
}

func testInstallationRequestNeverAcceptsClientSuppliedSourcePath() {
    let protocolText = try! String(
        contentsOfFile: "Sources/VPNBypassCore/HelperProtocol.swift"
    )
    XCTAssertFalse(protocolText.contains("runtimeSourcePath"))
    XCTAssertFalse(protocolText.contains("executablePath"))
}

func testRuntimeInstallIsRejectedWhileManagedSessionNeedsOwnership() {
    let policy = OpenConnectRuntimeInstallationPolicy(
        sessionState: .recoverableJournalPresent
    )
    XCTAssertThrowsError(try policy.authorizeReplacement())
}

func testRuntimeInstallRejectsPIDFallbackContext() {
    XCTAssertFalse(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
        auditTokenPresent: false,
        cdhashMatched: true
    ))
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'MachODependencyScannerTests|OpenConnectRuntimeInstallationPolicyTests|SensitiveCallerPolicyTests'
```

Expected: compilation fails because the scanner does not exist.

- [ ] **Step 3: Implement an in-process Mach-O scanner**

The scanner parses fat headers, `LC_BUILD_VERSION`, `LC_VERSION_MIN_MACOSX`, `LC_RPATH`, `LC_ID_DYLIB`, and all `LC_LOAD_*_DYLIB` commands directly from bytes. It must not invoke developer tools on the user's Mac.

Expose:

```swift
struct MachODependencyReport: Equatable, Sendable {
    let architectures: [String]
    let minimumMacOSVersions: [String]
    let installName: String?
    let rpaths: [String]
    let dependencies: [String]
}

enum MachODependencyScanner {
    static func scan(_ data: Data) throws -> MachODependencyReport
}
```

Reject malformed offsets/lengths, unknown CPU slices, duplicate slices, `minos > 13.0`, any rpath except `@executable_path/../lib`, and non-system dependencies that are not `@rpath/<manifest basename>`.

In `OpenConnectRuntimePolicy.swift`, add the pure `OpenConnectRuntimeInstallationPolicy` used by the test. It accepts `.idle`, `.liveSession`, `.stoppingSession`, or `.recoverableJournalPresent` and authorizes replacement only for `.idle`.

- [ ] **Step 4: Establish the verified caller context before adding sensitive RPCs**

Move method-level caller context into this task so runtime installation never exists without it:

```swift
enum CallerAuthorization: Equatable {
    case pinnedAuditToken
    case pinnedPIDFallback
}

struct VerifiedCallerContext {
    let authorization: CallerAuthorization
    let auditToken: audit_token_t?
    let signingIdentifier: String
    let cdhash: Data
    let appBundleURL: URL?
}

extension HelperAuthPolicy {
    static func canPerformSensitiveOpenConnectOperation(
        auditTokenPresent: Bool,
        cdhashMatched: Bool
    ) -> Bool {
        auditTokenPresent && cdhashMatched
    }
}
```

`HelperToolDelegate` obtains the nonzero kernel audit token, validates the pinned cdhash, derives the signed code URL from that audit token, resolves its containing `.app`, and creates `HelperTool(context:)`. A client never supplies its bundle path. Legacy route calls may retain the existing pinned PID fallback context, but every OpenConnect runtime/process/lease method requires `.pinnedAuditToken` and a non-nil bundle URL.

- [ ] **Step 5: Add the sensitive runtime-install RPC**

Add:

```swift
func installBundledOpenConnectRuntime(
    withReply reply: @escaping (Bool, String?) -> Void
)

func getOpenConnectRuntimeStatus(
    withReply reply: @escaping (Data?, String?) -> Void
)
```

Neither method accepts a path. `HelperTool` derives the already-authenticated caller's app bundle from its kernel audit token and reads only:

```text
Contents/Resources/OpenConnectRuntime
```

An all-zero audit token or PID-fallback authorization rejects both methods. The helper verifies the bundled manifest SHA-256 against `ExpectedOpenConnectRuntime.manifestSHA256`, generated after final runtime signing and compiled into the helper.

Define the shared status payload in `HelperProtocol.swift`:

```swift
struct OpenConnectRuntimeStatus: Codable, Equatable, Sendable {
    enum State: String, Codable, Sendable {
        case missing, stale, valid, integrityFailure
    }

    let state: State
    let openConnectVersion: String?
    let manifestSHA256: String?
    let sanitizedMessage: String?
}
```

It never includes absolute caller-controlled paths, raw filesystem errors, or file contents.

- [ ] **Step 6: Implement the atomic installer**

Use this fixed destination:

```swift
enum OpenConnectRuntimeLocation {
    static let installedRoot =
        "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime"
}
```

Define `OpenConnectRuntimeLocation.installedRoot` in the shared `OpenConnectRuntimePolicy.swift`, not in a Helper-only file.

`OpenConnectRuntimeInstaller` must:

1. Acquire the helper's daemon-global session/install lock.
2. Reject replacement while a live session, stopping session, or recoverable journal exists; the caller must disconnect/recover first.
3. Open the authenticated app's runtime directory without following links.
4. Read `manifest.json` separately, bound its size, and verify its SHA-256 against the helper-compiled digest before trusting any entry.
5. Create a random staging directory under the destination parent, mode `0700`.
6. Copy exactly the manifest entries with `openat`, `O_NOFOLLOW`, and bounded reads.
7. Copy the already verified `manifest.json` separately as root:wheel `0444`; it is the only permitted file not self-listed in the manifest.
8. Set root:wheel; directories `0755`, executable/script `0555`, other files `0444`.
9. Re-run manifest, Mach-O, closure, owner, mode, and extra-file checks on staging with the allowlist `manifest entries + manifest.json`.
10. Atomically replace the installed root using same-volume rename/swap.
11. Remove the old swapped directory.
12. Return only a typed, sanitized status.

Keep `HelperManager.ensureHelperReady()` limited to the existing generic helper/version/cdhash responsibility so legacy routing is not blocked by an unused OpenConnect runtime. Task 10's `OpenConnectHelperClient.ensureRuntimeReady()` performs status/install through the authenticated RPC. A missing/stale runtime does not copy through a user-controlled path.

- [ ] **Step 7: Generate the compiled manifest digest before helper build**

Add to `Makefile`:

```make
EXPECTED_RUNTIME_SWIFT = .build/openconnect-runtime/ExpectedOpenConnectRuntime.generated.swift

$(EXPECTED_RUNTIME_SWIFT): $(OPENCONNECT_RUNTIME)/manifest.json
	@HASH=$$(shasum -a 256 "$<" | awk '{print $$1}'); \
	  printf 'enum ExpectedOpenConnectRuntime {\n' > "$@"; \
	  printf '  static let manifestSHA256 = "%s"\n' "$$HASH" >> "$@"; \
	  printf '  static let version = "9.21"\n}\n' >> "$@"

build-helper: $(EXPECTED_RUNTIME_SWIFT)
```

Include this generated file plus `OpenConnectRuntimePolicy.swift`, `MachODependencyScanner.swift`, and `Helper/OpenConnectRuntimeInstaller.swift` in both explicit helper `swiftc` file lists. Build the production helper only after the final universal runtime manifest exists.

Add a separate `build-helper-compilecheck` target for development before the two native runtime artifacts have been merged. It generates an invalid empty manifest digest, compiles to `.build/helper-compilecheck/`, and is never consumed by `bundle`, `install-helper`, or a Cask. Runtime installation/start therefore remains fail-closed in that binary. All later pre-universal compile checks use this target; only Task 17 builds the installable helper.

- [ ] **Step 8: Run tests and helper build**

Run:

```bash
swift test --filter 'MachODependencyScannerTests|OpenConnectRuntimeInstallationPolicyTests|SensitiveCallerPolicyTests'
swift test
make build-helper-compilecheck
```

Expected: tests pass and both helper architectures compile against the deliberately non-installable development manifest constant.

- [ ] **Step 9: Commit**

Run:

```bash
git add Sources/VPNBypassCore/MachODependencyScanner.swift \
  Sources/VPNBypassCore/HelperProtocol.swift \
  Sources/VPNBypassCore/HelperManager.swift \
  Helper/OpenConnectRuntimeInstaller.swift Helper/HelperTool.swift \
  Tests/VPNBypassTests/MachODependencyScannerTests.swift \
  Tests/VPNBypassTests/OpenConnectRuntimeInstallationPolicyTests.swift \
  Tests/VPNBypassTests/SensitiveCallerPolicyTests.swift \
  Makefile
git commit -m "feat: install trusted OpenConnect runtime"
```

### Task 8: Add method-level sensitive authorization and managed process service

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectProcessPolicy.swift`
- Create: `Helper/OpenConnectProcessService.swift`
- Modify: `Sources/VPNBypassCore/HelperProtocol.swift`
- Modify: `Helper/HelperTool.swift`
- Modify: `Helper/Info.plist`
- Modify: `Makefile`
- Test: `Tests/VPNBypassTests/SensitiveCallerPolicyTests.swift`
- Test: `Tests/VPNBypassTests/OpenConnectProcessPolicyTests.swift`
- Test: `Tests/VPNBypassTests/OpenConnectDiagnosticStreamTests.swift`

- [ ] **Step 1: Write failing authorization, spawn, and streaming-redaction tests**

Add:

```swift
func testSensitiveMethodsRejectPIDFallbackAuthorization() {
    XCTAssertFalse(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
        auditTokenPresent: false,
        cdhashMatched: true
    ))
    XCTAssertFalse(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
        auditTokenPresent: true,
        cdhashMatched: false
    ))
    XCTAssertTrue(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
        auditTokenPresent: true,
        cdhashMatched: true
    ))
}

func testPasswordIsOnlyWrittenToStdin() throws {
    let request = OpenConnectStartRequest.fixture
    let launch = try OpenConnectCommandPolicy.build(
        request: request,
        runtimeRoot: OpenConnectRuntimeLocation.installedRoot
    )
    XCTAssertFalse(launch.arguments.joined().contains("known-secret"))
    XCTAssertFalse(launch.environment.values.joined().contains("known-secret"))
}

func testSecretSplitAcrossChunksIsRedacted() {
    var sanitizer = OpenConnectDiagnosticStream(secretValues: [Data("known-secret".utf8)])
    let first = sanitizer.consume(Data("password=known-".utf8))
    let second = sanitizer.consume(Data("secret\n".utf8))
    XCTAssertTrue(first.isEmpty)
    XCTAssertEqual(second, ["password=[REDACTED]"])
}

func testAuthenticationTerminalEventWipesExactSecretPattern() {
    let owner = SecureCredentialBuffer.fixture("known-secret")
    var stream = OpenConnectDiagnosticStream(secretOwner: owner)
    stream.authenticationWindowDidEnd()
    XCTAssertFalse(stream.hasActiveExactSecretPatterns)
    XCTAssertTrue(owner.isZeroized)
}

func testDifferentProcessIdentityForbidsSignals() {
    XCTAssertFalse(ManagedProcessStopPolicy.maySignal(
        journaled: .fixture,
        observed: .differentProcess
    ))
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'SensitiveCallerPolicyTests|OpenConnectProcessPolicyTests|OpenConnectDiagnosticStreamTests'
```

Expected: the new policy and streaming sanitizer tests fail.

- [ ] **Step 3: Reuse and test the Task 7 caller context for process RPCs**

Task 7 already makes `HelperToolDelegate` pass `VerifiedCallerContext` into `HelperTool`. Every new OpenConnect process/lease method starts with:

```swift
guard authorization == .pinnedAuditToken else {
    reply(nil, "Unauthorized sensitive operation")
    return
}
```

A nonzero audit token with a cdhash mismatch rejects the entire XPC connection.

- [ ] **Step 4: Add narrow process RPCs**

Add Data-only methods:

```swift
func startOpenConnect(
    requestData: Data,
    passwordData: Data,
    withReply reply: @escaping (Data?, String?) -> Void
)

func renewOpenConnectLease(
    requestData: Data,
    withReply reply: @escaping (Bool, String?) -> Void
)

func getOpenConnectStatus(
    requestData: Data?,
    withReply reply: @escaping (Data?, String?) -> Void
)

func stopOpenConnect(
    requestData: Data,
    withReply reply: @escaping (Data?, String?) -> Void
)
```

Configure `NSXPCInterface` to allow only `NSData` and `NSString` for these arguments/replies. Decode with Task 4 size limits and revalidate in the helper. Increment `HelperConstants.helperVersion` and `Helper/Info.plist` from 1.9.0 to 2.0.0.

Extend both explicit helper source lists with `OpenConnectProfile.swift`, `OpenConnectStateMachine.swift`, `OpenConnectIPC.swift`, `OpenConnectCommandPolicy.swift`, `OpenConnectLogSanitizer.swift`, `OpenConnectProcessPolicy.swift`, and `Helper/OpenConnectProcessService.swift`. The helper and app compile the same wire and policy types; no duplicate shadow structs are allowed.

- [ ] **Step 5: Implement the daemon-global process service**

Put process-identity comparison, bounded signal escalation decisions, and testable spawn-policy validation in `Sources/VPNBypassCore/OpenConnectProcessPolicy.swift`; SwiftPM tests do not import Helper-only types.

`HelperTool` instances are per connection, so process ownership must live in:

```swift
protocol OpenConnectProcessServing {
    func start(request: OpenConnectStartRequest, password: Data) async
        -> Result<ManagedOpenConnectStatus, OpenConnectFailure>
    func renewLease(_ request: OpenConnectLeaseRequest) async -> Bool
    func status(sessionID: String?) async -> ManagedOpenConnectStatus
    func stop(sessionID: String, reason: OpenConnectStopReason) async
        -> ManagedOpenConnectStatus
    func recoverOrphanedSession() async
}

final class OpenConnectProcessService: OpenConnectProcessServing {
    static let shared = OpenConnectProcessService()
}
```

Serialize every mutation on one actor or private serial queue. Reject a second start while a session exists. Before spawn, validate the installed runtime on every attempt.

`start` returns `.starting` as soon as the write-ahead journal is active, the child identity is persisted, and the child is running; it does not wait for authentication/CSTP. This lets the app begin lease renewal immediately. CSTP/tunnel facts arrive through bounded status polling.

Use `posix_spawn` with explicit stdin/stdout/stderr pipes, `POSIX_SPAWN_SETPGROUP`, and a minimal environment. Disable core dumps in the helper before spawn. Copy XPC credential bytes once into a uniquely owned mutable `SecureCredentialBuffer`, write the bytes plus one newline, and close stdin immediately. Keep exact-match redaction attached to that same buffer only during a bounded authentication window. On CSTP success, authentication terminal failure, cancellation, or a 60-second authentication timeout, call `explicit_bzero`, detach exact patterns, and assert the owner is zeroized. Generic field redaction continues for the session. Keep OpenConnect in the foreground.

Parse sanitized lines into structured facts:

- `CSTP connected` sets `cstpConnected`;
- `Configured as <IPv4>` sets `tunnelAddress`;
- DTLS is recorded but not required;
- authentication rejection maps to `.authenticationRejected`;
- transport/timeouts map to retryable failures.

Never return raw output. Retain only a 64 KiB sanitized tail.

- [ ] **Step 6: Implement bounded stop**

Stop verifies session ID, PID, process start identity, executable device/inode/hash, and process group. Then:

```text
SIGINT → wait 3 seconds → SIGTERM → wait 2 seconds → SIGKILL
```

Signals target only the managed process group. PID reuse or identity mismatch returns a safe failure without signaling another process.

- [ ] **Step 7: Run tests and build**

Run:

```bash
swift test --filter 'SensitiveCallerPolicyTests|OpenConnectProcessPolicyTests|OpenConnectDiagnosticStreamTests'
swift test
make build-helper-compilecheck
```

Expected: tests pass and the non-installable universal compile-check helper builds with `OpenConnectProcessService.swift`.

- [ ] **Step 8: Commit**

Run:

```bash
git add Sources/VPNBypassCore/HelperProtocol.swift \
  Sources/VPNBypassCore/OpenConnectProcessPolicy.swift \
  Sources/VPNBypassCore/OpenConnectLogSanitizer.swift \
  Helper/OpenConnectProcessService.swift Helper/HelperTool.swift Helper/Info.plist \
  Tests/VPNBypassTests/SensitiveCallerPolicyTests.swift \
  Tests/VPNBypassTests/OpenConnectProcessPolicyTests.swift \
  Tests/VPNBypassTests/OpenConnectDiagnosticStreamTests.swift \
  Makefile
git commit -m "feat: manage OpenConnect in privileged helper"
```

### Task 9: Add the managed-session lease and exact resource journal

**Files:**
- Create: `Sources/VPNBypassCore/ManagedSessionJournalModel.swift`
- Create: `Helper/ManagedSessionJournal.swift`
- Modify: `Helper/OpenConnectProcessService.swift`
- Modify: `Helper/HelperTool.swift`
- Modify: `Helper/main.swift`
- Modify: `Makefile`
- Test: `Tests/VPNBypassTests/ManagedSessionJournalTests.swift`
- Test: `Tests/VPNBypassTests/ManagedRouteOwnershipTests.swift`

- [ ] **Step 1: Write failing journal and ownership tests**

Add:

```swift
func testExistingIdenticalRouteIsBorrowedAndNeverRemoved() {
    var journal = ManagedSessionJournalModel.fixture
    journal.recordRoute(
        .init(destination: "172.16.40.0/21", gateway: "172.16.40.1", isNetwork: true),
        disposition: .borrowed
    )
    XCTAssertTrue(journal.ownedRoutes.isEmpty)
    XCTAssertEqual(journal.borrowedRoutes.count, 1)
    XCTAssertTrue(journal.cleanupDestinations.isEmpty)
}

func testOwnedRouteIsRemovedFromJournalAfterSuccessfulDelete() {
    var journal = ManagedSessionJournalModel.fixture
    let route = JournaledRoute(
        destination: "22.50.0.0/16",
        gateway: "172.16.40.1",
        isNetwork: true
    )
    journal.recordRoute(route, disposition: .owned)
    journal.recordSuccessfulRemoval(destination: route.destination)
    XCTAssertTrue(journal.ownedRoutes.isEmpty)
}

func testExpiredLeaseRequiresManagedCleanupOnly() {
    let journal = ManagedSessionJournalModel.fixture(
        bootSessionID: "boot-1",
        leaseDeadlineUptimeNanoseconds: 100
    )
    XCTAssertTrue(journal.isExpired(
        bootSessionID: "boot-1",
        uptimeNanoseconds: 101
    ))
    XCTAssertTrue(journal.isExpired(
        bootSessionID: "boot-2",
        uptimeNanoseconds: 1
    ))
    XCTAssertFalse(journal.ownedRoutes.contains { $0.destination == "172.16.40.0/21" })
}

func testPendingMutationIsRecoveredFromObservedSystemState() {
    var journal = ManagedSessionJournalModel.fixture
    let route = JournaledRoute(
        destination: "198.51.100.10",
        gateway: "172.16.40.1",
        isNetwork: false
    )
    journal.beginRouteAdd(route)
    journal.reconcilePendingRoute(route, observedExactMatch: true)
    XCTAssertTrue(journal.ownedRoutes.contains(route))
    XCTAssertTrue(journal.pendingRouteAdds.isEmpty)
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'ManagedSessionJournalTests|ManagedRouteOwnershipTests'
```

Expected: compilation fails because journal types do not exist.

- [ ] **Step 3: Implement the pure journal model**

Define:

```swift
struct JournaledRoute: Codable, Hashable, Sendable {
    let destination: String
    let gateway: String
    let isNetwork: Bool
}

struct JournaledResolverFile: Codable, Hashable, Sendable {
    let suffix: String
    let relativeName: String
    let contentSHA256: String
}

enum JournaledRouteDisposition: String, Codable, Sendable {
    case owned, borrowed
}

struct ManagedSessionJournalModel: Codable, Equatable, Sendable {
    enum Phase: String, Codable, Sendable {
        case preparing, childSuspended, active, stopping, recovering
    }

    let sessionID: String
    var phase: Phase
    var pid: Int32?
    var processGroupID: Int32?
    var processStartIdentity: String?
    var executableDevice: UInt64?
    var executableInode: UInt64?
    var executableSHA256: String?
    var leaseGeneration: UInt64
    let bootSessionID: String
    var leaseDeadlineUptimeNanoseconds: UInt64
    var pendingRouteAdds: Set<JournaledRoute>
    var pendingRouteDeletes: Set<JournaledRoute>
    var ownedRoutes: Set<JournaledRoute>
    var borrowedRoutes: Set<JournaledRoute>
    var ownedResolverFiles: Set<JournaledResolverFile>
    var pendingResolverReplacement: Set<JournaledResolverFile>?
    var vpncTeardownStateRelativePath: String?
    var vpncTeardownStateSHA256: String?
}
```

Add pure methods to begin/commit/reconcile route mutations, record owned/borrowed routes, successful removal, begin/commit resolver replacement, monotonic lease renewal, and cleanup destinations. Add `ManagedSessionCleanupPlanner` in the same Core file; it compares journal ownership against an observed exact system-state snapshot and returns typed process, route, resolver, and vpnc-teardown actions without performing I/O. A route can never be both owned and borrowed. Resolver entries use normalized relative names only; cleanup requires both the VPN Bypass session marker and the recorded content hash to match before removal.

- [ ] **Step 4: Implement root-only atomic persistence**

Use:

```text
/var/run/vpn-bypass-openconnect/       root:wheel 0700
  session.json                         root:wheel 0600
  vpnc-teardown.json                   root:wheel 0600
```

Open the directory fd without following links. Create an exclusive random temporary file through `openat`, write bounded JSON, `fsync`, and `renameat` it over `session.json`. Recovery rejects symlinks, non-root owners, wrong modes, oversized data, unknown manifest fields, or invalid destinations.

- [ ] **Step 5: Journal existing helper mutations**

Every privileged mutation uses an fsynced write-ahead transition:

- create and fsync a `.preparing` journal before the first server-route mutation or spawn;
- persist `pendingRouteAdds`/`pendingRouteDeletes` before invoking route changes, then reconcile the observed route and commit owned/borrowed state;
- persist `pendingResolverReplacement` before resolver sync, then reconcile marker/hash results;
- spawn OpenConnect with `POSIX_SPAWN_START_SUSPENDED`, persist PID/process-group/start/executable identity and `.childSuspended`, fsync, then `SIGCONT`;
- recovery resolves every pending mutation from current exact system state before cleanup.

While `OpenConnectProcessService.shared` has an active managed session:

- before spawn, independently verify every `serverPhysicalRoutes` entry and add or borrow an exact physical host route for every resolved VPN server IPv4;
- before any route add, inspect whether the exact route already exists;
- identical pre-existing routes are borrowed and left untouched;
- conflicting pre-existing routes return a routing-degraded failure;
- newly added routes are owned and journaled after success;
- successful removals delete owned journal entries;
- successful `syncResolverFiles` replaces `ownedResolverFiles` with exact suffix, relative filename, and content hash records;
- managed mode does not use unconditional delete-before-add.

Legacy behavior remains unchanged when no managed session exists.

- [ ] **Step 6: Add lease and orphan recovery**

The app renews every 5 seconds; the helper creates the session with expiry 15 seconds ahead using a monotonic uptime clock and current boot-session ID. A valid renewal must match session ID and strictly increasing generation. The helper arms a daemon-global expiry task immediately when the journal is created, re-arms after every accepted renewal, and rechecks generation/deadline before cleanup. It does not use wall-clock `Date` for live expiry.

At helper startup, before accepting new sessions:

```swift
Task {
    do {
        try await OpenConnectProcessService.shared.recoverOrphanedSession()
        listener.resume()
    } catch {
        // Fail closed: do not accept sensitive work until recovery succeeds.
    }
}
dispatchMain()
```

`listener.resume()` occurs only after the idempotent asynchronous bootstrap recovery completes; every sensitive RPC also awaits the same bootstrap task as a second gate.

Recovery validates process identity, stops only the recorded managed process group, invokes the trusted vpnc adapter's fixed recovery-disconnect mode using the hash-verified allowlisted teardown state, removes only owned routes that still match recorded gateway/type, removes only journaled resolver files whose session marker and content hash still match, and removes the journal after every owned resource is reconciled. This fallback restores OpenConnect's default-route/DNS changes even after `SIGKILL`. Borrowed routes, changed resolver files, and unrelated OpenConnect processes are never touched.

Extend both helper source lists with `ManagedSessionJournalModel.swift`, `ManagedVpncTeardownState.swift`, and `Helper/ManagedSessionJournal.swift`.

- [ ] **Step 7: Run tests and helper build**

Run:

```bash
swift test --filter 'ManagedSessionJournalTests|ManagedRouteOwnershipTests|HelperProtocolTests'
swift test
make build-helper-compilecheck
```

Expected: tests pass and helper startup recovery compiles.

- [ ] **Step 8: Commit**

Run:

```bash
git add Sources/VPNBypassCore/ManagedSessionJournalModel.swift \
  Helper/ManagedSessionJournal.swift Helper/OpenConnectProcessService.swift \
  Helper/HelperTool.swift Helper/main.swift \
  Tests/VPNBypassTests/ManagedSessionJournalTests.swift \
  Tests/VPNBypassTests/ManagedRouteOwnershipTests.swift \
  Makefile
git commit -m "feat: journal managed VPN resources"
```

## Phase B: app control plane

### Task 10: Add the dedicated OpenConnect helper client

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectHelperClient.swift`
- Test: `Tests/VPNBypassTests/OpenConnectHelperClientTests.swift`

- [ ] **Step 1: Write failing client timeout and decoding tests**

Add fake-XPC tests:

```swift
func testStartForwardsBoundedDataAndDecodesStatus() async throws {
    let transport = FakeOpenConnectXPCTransport.replying(
        with: ManagedOpenConnectStatus.fixtureStarting
    )
    let client = OpenConnectHelperClient(transport: transport, timeout: 10)
    let result = try await client.start(
        request: .fixture,
        password: Data("secret".utf8)
    )
    XCTAssertEqual(result.phase, .starting)
    XCTAssertEqual(transport.startCallCount, 1)
}

func testTimeoutInvalidatesConnectionAndReturnsPrerequisiteFailure() async {
    let transport = FakeOpenConnectXPCTransport.neverReplying
    let client = OpenConnectHelperClient(transport: transport, timeout: 0.01)
    await XCTAssertThrowsErrorAsync(try await client.status(sessionID: nil))
    XCTAssertTrue(transport.invalidated)
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter OpenConnectHelperClientTests
```

Expected: compilation fails because the client and transport protocol do not exist.

- [ ] **Step 3: Implement the isolated XPC adapter**

Define:

```swift
protocol OpenConnectHelperServing {
    func ensureRuntimeReady() async throws
    func start(request: OpenConnectStartRequest, password: Data) async throws
        -> ManagedOpenConnectStatus
    func renewLease(_ request: OpenConnectLeaseRequest) async throws
    func status(sessionID: String?) async throws -> ManagedOpenConnectStatus
    func stop(sessionID: String, reason: OpenConnectStopReason) async throws
        -> ManagedOpenConnectStatus
}
```

`OpenConnectHelperClient` owns its own XPC connection and timeout gate; it does not add lifecycle state to `HelperManager`. Every reply resumes exactly one continuation. Interruption/invalidation clears the connection and returns a sanitized prerequisite failure. Password bytes are not cached after `start` returns.

- [ ] **Step 4: Run tests**

Run:

```bash
swift test --filter OpenConnectHelperClientTests
swift test
```

Expected: all tests pass.

- [ ] **Step 5: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectHelperClient.swift \
  Tests/VPNBypassTests/OpenConnectHelperClientTests.swift
git commit -m "feat: add OpenConnect helper client"
```

### Task 11: Add deterministic Cisco conflict handling

**Files:**
- Create: `Sources/VPNBypassCore/CiscoClientController.swift`
- Test: `Tests/VPNBypassTests/CiscoClientControllerTests.swift`

- [ ] **Step 1: Write failing parser and disconnect tests**

Add:

```swift
func testParserUsesLastRecognizedStateAfterLeadingUnknown() {
    let output = """
    >> state: Unknown
    >> state: Connected
    """
    XCTAssertEqual(CiscoStateParser.parse(output), .connected)
}

func testConnectedCiscoRunsOnlyFixedDisconnectCommand() async {
    let runner = FakeCiscoCommandRunner(states: [.connected, .disconnected])
    let controller = CiscoClientController(runner: runner)
    XCTAssertTrue(await controller.disconnectAndWait(timeout: 20))
    XCTAssertEqual(runner.commands.first?.arguments, ["disconnect"])
}

func testMissingCiscoCLIIsAlreadyNonConflicting() async {
    let runner = FakeCiscoCommandRunner(executableExists: false)
    let controller = CiscoClientController(runner: runner)
    XCTAssertEqual(await controller.state(), .unavailable)
    XCTAssertTrue(await controller.disconnectAndWait(timeout: 20))
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter CiscoClientControllerTests
```

Expected: compilation fails because Cisco conflict types do not exist.

- [ ] **Step 3: Implement the fixed CLI controller**

Use:

```swift
enum CiscoConnectionState: Equatable, Sendable {
    case unavailable, disconnected, connected, unknown
}

protocol CiscoConflictControlling {
    func state() async -> CiscoConnectionState
    func disconnectAndWait(timeout: TimeInterval) async -> Bool
}

enum CiscoStateParser {
    static func parse(_ output: String) -> CiscoConnectionState
}
```

Allow only:

```swift
[
    "/opt/cisco/secureclient/bin/vpn",
    "/opt/cisco/anyconnect/bin/vpn"
]
```

Parse the last recognized `>> state:` line because Cisco emits leading `Unknown` lines. `vpnagentd` process presence is not connection evidence. When connected, run only the fixed `disconnect` argument and poll `state` until disconnected or 20 seconds. Never kill `vpnagentd`, modify Cisco files, or start OpenConnect while Cisco remains connected.

- [ ] **Step 4: Run tests**

Run:

```bash
swift test --filter CiscoClientControllerTests
swift test
```

Expected: all tests pass.

- [ ] **Step 5: Commit**

Run:

```bash
git add Sources/VPNBypassCore/CiscoClientController.swift \
  Tests/VPNBypassTests/CiscoClientControllerTests.swift
git commit -m "feat: handle Cisco VPN conflicts"
```

## Phase C: routing coordination, UI, and acceptance

### Task 12: Add a structured managed split-route session adapter

**Files:**
- Create: `Sources/VPNBypassCore/SplitRouteSessionController.swift`
- Modify: `Sources/VPNBypassCore/RouteManager.swift`
- Modify: `Sources/VPNBypassCore/SuffixDNSProxy.swift`
- Modify: `Sources/VPNBypassCore/DNSPacket.swift`
- Test: `Tests/VPNBypassTests/SplitRouteSessionControllerTests.swift`
- Test: `Tests/VPNBypassTests/SuffixDNSProxyTests.swift`
- Test: `Tests/VPNBypassTests/DNSPacketTests.swift`

- [ ] **Step 1: Write failing structured-result and IPv4-only tests**

Add:

```swift
func testPartialRouteFailureReturnsDegradedWithoutStoppingTunnel() async {
    let routes = FakeManagedSplitRouteApplier(
        applyResult: .init(
            installedDestinations: ["22.50.0.0/16"],
            failedDestinations: ["203.0.113.8"],
            scopedDNSSuffixes: ["example.cn"],
            scopedDNSError: nil,
            serverRouteRecursive: false
        )
    )
    let controller = SplitRouteSessionController(routes: routes)
    let result = await controller.activate(
        sessionID: "s1",
        expectedVPNInterface: "utun9",
        serverIPs: ["198.51.100.10"]
    )
    XCTAssertEqual(result.health, .degraded)
    XCTAssertEqual(result.failedDestinations, ["203.0.113.8"])
}

func testRecursiveVPNServerRouteIsFatal() async {
    let routes = FakeManagedSplitRouteApplier(serverRouteInterface: "utun9")
    let controller = SplitRouteSessionController(routes: routes)
    let result = await controller.activate(
        sessionID: "s1",
        expectedVPNInterface: "utun9",
        serverIPs: ["198.51.100.10"]
    )
    XCTAssertTrue(result.serverRouteRecursive)
}

func testDirectSuffixSuppressesAAAAResponse() async throws {
    let proxy = SuffixDNSProxy.testInstance(suffixes: ["example.cn"])
    let response = try await proxy.handle(.queryAAAA("api.example.cn"))
    XCTAssertTrue(response.hasNoDataAnswer)
}

func testRouteFailureReturnsSERVFAILWithoutLeakingAAnswer() async throws {
    let proxy = SuffixDNSProxy.testInstance(
        suffixes: ["example.cn"],
        ensureRouteResult: false
    )
    let response = try await proxy.handle(.queryA("api.example.cn"))
    XCTAssertEqual(response.responseCode, .serverFailure)
    XCTAssertTrue(response.answerRecords.isEmpty)
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'SplitRouteSessionControllerTests|SuffixDNSProxyTests|DNSPacketTests'
```

Expected: structured managed-route APIs and AAAA suppression tests fail.

- [ ] **Step 3: Add route health models and narrow RouteManager seams**

Define:

```swift
enum RoutingHealth: String, Codable, Equatable, Sendable {
    case healthy, degraded, fatal
}

struct SplitRouteApplyReport: Equatable, Sendable {
    let installedDestinations: Set<String>
    let failedDestinations: Set<String>
    let scopedDNSSuffixes: Set<String>
    let scopedDNSError: String?
    let serverRouteRecursive: Bool

    var health: RoutingHealth {
        if serverRouteRecursive { return .fatal }
        if !failedDestinations.isEmpty || scopedDNSError != nil { return .degraded }
        return .healthy
    }
}
```

Add only these managed seams to `RouteManager`:

```swift
@MainActor
func applyConfiguredDirectState(
    sessionID: String,
    expectedVPNInterface: String,
    serverIPs: [String]
) async -> SplitRouteApplyReport

@MainActor
func removeConfiguredDirectState(sessionID: String) async
```

`applyConfiguredDirectState` performs a fresh gateway/VPN-interface detection, confirms the default route is the expected tunnel, confirms every VPN server IP still uses the physical interface/gateway, then applies Direct routes and suffix DNS. It returns exact failures instead of inferring success from `activeRoutes.count`.

`removeConfiguredDirectState` invalidates the route epoch, stops refresh timers and suffix DNS, then removes owned routes. It is idempotent.

- [ ] **Step 4: Implement the focused adapter**

Expose:

```swift
@MainActor
protocol SplitRouteSessionControlling: AnyObject {
    func activate(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport
    func deactivate(sessionID: String) async
    func retry(
        sessionID: String,
        expectedVPNInterface: String,
        serverIPs: [String]
    ) async -> SplitRouteApplyReport
}
```

`SplitRouteSessionController` delegates only to the new RouteManager seams. It contains no OpenConnect process, Keychain, or retry logic.

When managed OpenConnect is enabled, suppress the existing `checkVPNStatus()` auto-apply branch so there is only one lifecycle owner. Existing behavior remains byte-equivalent when managed mode is disabled.

- [ ] **Step 5: Make Direct suffix semantics explicitly IPv4-only**

For a matching Direct suffix:

- A responses retain current route-before-answer behavior.
- If any required A/alias host route fails to install, return SERVFAIL with no A answer and retry on the next query; never release an address that has not acquired its Direct route.
- AAAA queries return a valid no-data response while preserving question, ID, recursion flags, and authority/additional records needed by the resolver.
- CNAME traversal still registers aliases and routes every final IPv4 address.
- Log one bounded informational message per suffix session, not per query.

Replace the baseline “route failure still returns upstream answer” expectation with `testRouteFailureReturnsSERVFAILWithoutLeakingAAnswer`. Add tests for root domain, multi-level subdomain, cross-suffix CNAME, AAAA no-data, malformed packet rejection, and route installation before A response completion.

- [ ] **Step 6: Run route and DNS regression tests**

Run:

```bash
swift test --filter 'SplitRouteSessionControllerTests|SuffixDNSLifecyclePlannerTests|SuffixDNSProxyTests|DNSPacketTests|StrandOnPreemptionTests|RouteManagerLogicTests'
swift test
```

Expected: all tests pass, including existing preemption and cleanup coverage.

- [ ] **Step 7: Commit**

Run:

```bash
git add Sources/VPNBypassCore/SplitRouteSessionController.swift \
  Sources/VPNBypassCore/RouteManager.swift \
  Sources/VPNBypassCore/SuffixDNSProxy.swift \
  Sources/VPNBypassCore/DNSPacket.swift \
  Tests/VPNBypassTests/SplitRouteSessionControllerTests.swift \
  Tests/VPNBypassTests/SuffixDNSProxyTests.swift \
  Tests/VPNBypassTests/DNSPacketTests.swift
git commit -m "feat: coordinate managed split routing"
```

### Task 13: Implement the OpenConnect lifecycle controller

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectController.swift`
- Create: `Sources/VPNBypassCore/ManagedVPNServerRouteController.swift`
- Create: `Sources/VPNBypassCore/OpenConnectTunnelProbe.swift`
- Test: `Tests/VPNBypassTests/OpenConnectControllerTests.swift`
- Test: `Tests/VPNBypassTests/ManagedVPNServerRouteControllerTests.swift`
- Test: `Tests/VPNBypassTests/OpenConnectTunnelProbeTests.swift`

- [ ] **Step 1: Write failing orchestration tests**

Add fakes for credentials, helper, Cisco, network/tunnel probe, split routes, clock, and sleeper:

```swift
func testAutoConnectRunsDependenciesInSafeOrder() async {
    let recorder = CallRecorder()
    let controller = OpenConnectController.fixture(recorder: recorder)
    await controller.applicationDidLaunch(networkAvailable: true)
    XCTAssertEqual(recorder.calls, [
        "runtime.ensure",
        "credential.read",
        "cisco.disconnect",
        "server-route.snapshot",
        "helper.start",
        "lease.start",
        "tunnel.wait-ready",
        "split.activate"
    ])
}

func testMissingCredentialNeverStartsHelper() async {
    let helper = FakeOpenConnectHelper()
    let controller = OpenConnectController.fixture(credentials: .missing, helper: helper)
    await controller.connect()
    XCTAssertEqual(controller.state, .needsCredential)
    XCTAssertEqual(helper.startCallCount, 0)
}

func testStaleAttemptCannotOverwriteNewSession() async {
    let helper = ControllableOpenConnectHelper()
    let controller = OpenConnectController.fixture(helper: helper)
    async let first: Void = controller.connect()
    await controller.disconnect()
    await controller.connect()
    helper.completeOldestStart(with: .fixtureCSTPConnected)
    _ = await first
    XCTAssertNotEqual(controller.currentAttemptID, helper.oldestAttemptID)
}

func testTunnelLossCleansRoutesBeforeRetry() async {
    let recorder = CallRecorder()
    let controller = OpenConnectController.fixture(recorder: recorder)
    await controller.handleUnexpectedTunnelLoss(.transientNetwork)
    XCTAssertLessThan(
        recorder.index(of: "split.deactivate"),
        recorder.index(of: "helper.stop")
    )
    XCTAssertLessThan(
        recorder.index(of: "helper.stop"),
        recorder.index(of: "retry.schedule")
    )
}

func testAllResolvedServerAddressesAreSnapshottedBeforeStart() async {
    let routes = FakeManagedVPNServerRoutes(
        resolved: ["198.51.100.10", "198.51.100.11"]
    )
    let helper = FakeOpenConnectHelper()
    let controller = OpenConnectController.fixture(serverRoutes: routes, helper: helper)
    await controller.connect()
    XCTAssertEqual(
        Set(helper.lastStartRequest?.serverPhysicalRoutes.map(\.address) ?? []),
        ["198.51.100.10", "198.51.100.11"]
    )
}

func testSlowReadinessKeepsLeaseAlive() async {
    let clock = TestMonotonicClock()
    let helper = FakeOpenConnectHelper()
    let controller = OpenConnectController.fixture(
        helper: helper,
        tunnelProbeDelay: 30,
        clock: clock
    )
    await controller.connect()
    XCTAssertGreaterThanOrEqual(helper.leaseRenewalCount, 5)
}

func testDisabledAutoConnectAndReconnectFlagsAreHonored() async {
    let disabledAtLogin = OpenConnectController.fixture(autoConnectAtLogin: false)
    await disabledAtLogin.applicationDidLaunch(networkAvailable: true)
    XCTAssertEqual(disabledAtLogin.helperStartCount, 0)

    let noReconnect = OpenConnectController.fixture(autoReconnect: false)
    await noReconnect.handleUnexpectedTunnelLoss(.transientNetwork)
    XCTAssertEqual(noReconnect.retryScheduleCount, 0)
    XCTAssertEqual(noReconnect.state, .disconnected(manualSuppression: false))

    let disabledProfile = OpenConnectController.fixture(profileEnabled: false)
    await disabledProfile.applicationDidLaunch(networkAvailable: true)
    XCTAssertEqual(disabledProfile.state, .disabled)
    XCTAssertEqual(disabledProfile.helperStartCount, 0)
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter OpenConnectControllerTests
```

Expected: compilation fails because `OpenConnectController` does not exist.

- [ ] **Step 3: Define dependencies and published state**

Use:

```swift
protocol ManagedTunnelProbing {
    func waitUntilReady(
        sessionID: String,
        serverIPs: [String],
        timeout: TimeInterval
    ) async throws -> ManagedTunnelReady
}

protocol ManagedVPNServerRouteControlling {
    func resolveAndSnapshot(endpoint: URL) async throws
        -> [ManagedServerRouteSnapshot]
    func verifyStillPhysical(
        _ routes: [ManagedServerRouteSnapshot],
        expectedVPNInterface: String
    ) async throws
}

struct ManagedTunnelReady: Equatable, Sendable {
    let interface: String
    let assignedIPv4: String
    let serverIPs: [String]
}

@MainActor
final class OpenConnectController: ObservableObject {
    @Published private(set) var state: OpenConnectConnectionState = .disconnected(
        manualSuppression: false
    )
    @Published private(set) var lastSanitizedMessage: String?
    @Published private(set) var credentialPresent = false

    private var attemptID: UInt64 = 0
    private var sessionID: String?
    private var attemptTask: Task<Void, Never>?
    private var retryTask: Task<Void, Never>?
    private var leaseTask: Task<Void, Never>?
    private var manuallyDisconnected = false
}
```

`ManagedVPNServerRouteController` resolves every IPv4 A record for the endpoint, rejects an empty/oversized set, and records each address's physical interface and gateway from `route -n get` before OpenConnect starts. It treats any existing `utun` route as a conflict. `OpenConnectTunnelProbe` combines sanitized helper status, `ifconfig`/existing `IfconfigParser`, and `route -n get default` to require a newly active `utun`, matching assigned IPv4, and default route through that interface. Both command runners use fixed system executables/arguments and have cancellation-aware timeouts.

Tests cover multiple A records, DNS result changes between attempts, any server IP entering `utun`, no new `utun`, mismatched tunnel IPv4, default-route timeout, cancellation, and CSTP-only readiness.

Inject profile provider, credential store, helper, Cisco controller, server-route controller, tunnel probe, split-route controller, retry policy, network availability, monotonic clock, and async sleep. Do not hard-code singletons in tests.

- [ ] **Step 4: Implement serialized connect and readiness**

Connection order:

1. Validate enabled profile.
2. Require physical network.
3. `ensureRuntimeReady`.
4. Read Keychain bytes.
5. Disconnect Cisco and confirm it is down.
6. Resolve all VPN server IPv4 addresses and snapshot their physical routes.
7. Pass those snapshots in the bounded start request; the helper independently verifies and pins/borrows every physical host route in its write-ahead journal before spawn.
8. Start 5-second lease renewal immediately after helper start returns a live session ID.
9. Require helper PID, CSTP event, assigned IPv4, new `utun`, and default route through that `utun`.
10. Require every VPN server IP to remain on the snapshotted physical interface/gateway.
11. Activate split routing and publish connected/connected-degraded.

Every `await` checks the captured attempt ID. A late canceled attempt cleans up its own helper session but cannot publish state. Internet HTTPS is an acceptance diagnostic, not a runtime readiness dependency. DTLS absence is not failure.

- [ ] **Step 5: Implement stop, retry, and shutdown**

- User Disconnect sets manual suppression for this app session, cancels retry/attempt/lease, removes split state, then stops helper.
- Unexpected loss invalidates attempt generation, removes split state, asks the helper to stop/recover the prior session and waits for stopped/session-absent status, then schedules 2/5/10/30/60-second retry. The stop path is idempotent when the child already exited.
- Authentication, missing credential, bad profile, runtime integrity, and Cisco conflict do not auto-retry.
- `enabled == false` publishes `.disabled`; launch auto-connect requires both `enabled` and `autoConnectAtLogin`; transient loss schedules no retry when `autoReconnect == false`.
- Explicit Connect clears manual suppression.
- A connection that remains ready for 60 seconds resets the retry count; short-lived flaps continue the existing backoff sequence.
- `shutdown()` removes split state before helper stop and waits within the app termination budget; helper lease remains the crash fallback.

- [ ] **Step 6: Run controller tests**

Run:

```bash
swift test --filter 'OpenConnectControllerTests|ManagedVPNServerRouteControllerTests|OpenConnectTunnelProbeTests'
swift test
```

Expected: orchestration, stale-attempt, retry, manual-disconnect, degraded-routing, and shutdown-order tests pass.

- [ ] **Step 7: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectController.swift \
  Sources/VPNBypassCore/ManagedVPNServerRouteController.swift \
  Sources/VPNBypassCore/OpenConnectTunnelProbe.swift \
  Tests/VPNBypassTests/OpenConnectControllerTests.swift \
  Tests/VPNBypassTests/ManagedVPNServerRouteControllerTests.swift \
  Tests/VPNBypassTests/OpenConnectTunnelProbeTests.swift
git commit -m "feat: orchestrate managed OpenConnect lifecycle"
```

### Task 14: Add focused OpenConnect settings and menu presentation

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectPresentation.swift`
- Create: `Sources/VPNBypassCore/OpenConnectViews.swift`
- Modify: `Sources/VPNBypassCore/SettingsView.swift`
- Modify: `Sources/VPNBypassCore/MenuBarViews.swift`
- Modify: `Sources/VPNBypassCore/Resources/en.lproj/Localizable.strings`
- Modify: `Sources/VPNBypassCore/Resources/es.lproj/Localizable.strings`
- Modify: `Sources/VPNBypassCore/Resources/fr.lproj/Localizable.strings`
- Test: `Tests/VPNBypassTests/OpenConnectPresentationTests.swift`
- Test: `Tests/VPNBypassTests/ExportSanitizationTests.swift`

- [ ] **Step 1: Write failing presentation and secret-safety tests**

Add:

```swift
func testConnectedDegradedPresentationKeepsVPNUpAndExplainsRouting() {
    let presentation = OpenConnectPresentation.make(
        state: .connectedDegraded(
            sessionID: "session-1",
            failedDestinations: ["22.50.0.0/16"]
        ),
        credentialPresent: true,
        lastSanitizedMessage: "One Direct route needs repair"
    )
    XCTAssertEqual(presentation.titleKey, "OpenConnect Connected")
    XCTAssertEqual(presentation.tone, .warning)
    XCTAssertEqual(presentation.primaryAction, .disconnect)
    XCTAssertTrue(presentation.detail.contains("1"))
}

func testActionRequiredPresentationOffersConnectAfterCorrection() {
    let presentation = OpenConnectPresentation.make(
        state: .authenticationFailed,
        credentialPresent: true,
        lastSanitizedMessage: "Authentication rejected"
    )
    XCTAssertEqual(presentation.tone, .error)
    XCTAssertEqual(presentation.primaryAction, .connect)
}

func testConfigExportAndDiagnosticsNeverContainPasswordDraft() throws {
    let draft = "ui-only-password-marker"
    let viewModel = OpenConnectSettingsViewModel.fixture(passwordDraft: draft)
    XCTAssertFalse(try viewModel.exportedProfileJSON().contains(draft))
    XCTAssertFalse(viewModel.diagnosticsText.contains(draft))
}

func testEnablingAutoConnectRequiresLoginItemRegistration() async {
    let loginItem = FakeLoginItemRegistration(result: .success)
    let viewModel = OpenConnectSettingsViewModel.fixture(loginItem: loginItem)
    await viewModel.setAutoConnectAtLogin(true)
    XCTAssertEqual(loginItem.enableCallCount, 1)
    XCTAssertTrue(viewModel.profile.autoConnectAtLogin)
}

func testRejectedLoginItemRegistrationLeavesAutoConnectOff() async {
    let loginItem = FakeLoginItemRegistration(result: .failure)
    let viewModel = OpenConnectSettingsViewModel.fixture(loginItem: loginItem)
    await viewModel.setAutoConnectAtLogin(true)
    XCTAssertFalse(viewModel.profile.autoConnectAtLogin)
}

func testImportedProfileGetsNewIdentityAndNeedsCredentialAndPinConfirmation() async throws {
    let imported = OpenConnectProfile.fixture(
        id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
        serverCertificatePin: "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        confirmedServerCertificatePin: "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    )
    let viewModel = OpenConnectSettingsViewModel.fixture()
    try await viewModel.importProfile(imported)
    XCTAssertNotEqual(viewModel.profile.id, imported.id)
    XCTAssertNil(viewModel.profile.confirmedServerCertificatePin)
    XCTAssertFalse(viewModel.credentialPresent)
}

func testDeletingProfileDeletesItsKeychainItem() async throws {
    let credentials = InMemoryOpenConnectCredentialStore.seededFixture
    let viewModel = OpenConnectSettingsViewModel.fixture(credentials: credentials)
    let deletedID = viewModel.profile.id
    try await viewModel.deleteProfile()
    XCTAssertFalse(try credentials.contains(for: deletedID))
}
```

Also cover disabled, needs configuration, missing credential, waiting for network, disconnecting Cisco, connecting, healthy, reconnecting with seconds, stopping, runtime failure, and manual-disconnect states.

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'OpenConnectPresentationTests|ExportSanitizationTests'
```

Expected: compilation fails because the presentation and settings view model do not exist.

- [ ] **Step 3: Implement a pure presentation mapping**

Define:

```swift
enum OpenConnectPresentationTone: Equatable, Sendable {
    case neutral, progress, success, warning, error
}

enum OpenConnectPrimaryAction: Equatable, Sendable {
    case none, connect, disconnect
}

struct OpenConnectPresentation: Equatable, Sendable {
    let titleKey: String
    let detail: String
    let tone: OpenConnectPresentationTone
    let primaryAction: OpenConnectPrimaryAction
    let showsProgress: Bool
}
```

Mapping rules:

- healthy connected is success + Disconnect;
- connected with failed Direct state is warning + Disconnect, not a disconnected error;
- connecting/reconnecting/stopping uses progress and disables duplicate action;
- missing configuration/credential, authentication failure, runtime integrity failure, and Cisco conflict are action-required errors;
- manual disconnect offers Connect and does not imply automatic retry;
- only sanitized helper/controller messages can appear in detail text.

- [ ] **Step 4: Implement the settings view**

`OpenConnectSettingsViewModel` owns editable non-secret profile fields plus an ephemeral `passwordDraft`. It calls profile validation before saving. Password actions are explicit:

- **Save Password** when no Keychain item exists;
- **Replace Password** when one exists;
- **Remove Password** deletes the Keychain item after confirmation;
- saving or replacing clears `passwordDraft` immediately;
- reopening Settings always shows an empty `SecureField`;
- profile import/export never reads Keychain.
- importing always creates a fresh profile UUID, clears credential presence, and clears certificate-pin confirmation;
- deleting a profile deletes its Keychain item before removing the non-secret profile.

Add an `OpenConnect` settings tab to `SettingsView.SettingsTab`, visible in every routing mode. The tab contains:

- managed OpenConnect enable switch;
- server URL and username;
- Cisco Secure Client 5/macOS compatibility preset;
- optional validated server certificate pin whose first value, replacement, and imported value each require explicit exact-value confirmation before Connect is enabled;
- password-presence badge and the three credential actions;
- auto-connect at login and auto-reconnect switches;
- helper/runtime prerequisite status;
- current connection/routing health and sanitized last error;
- the statement “Direct suffix routing is IPv4-only; disable browser/application Secure DNS or DoH for these rules.”

Keep OpenConnect code in `OpenConnectViews.swift`; `SettingsView.swift` receives only the new tab case and one view reference.

Enabling managed **Auto-connect at login** must also enable the existing `LaunchAtLoginManager`; if macOS rejects login-item registration, keep profile auto-connect disabled and show the returned prerequisite error. Disabling managed auto-connect does not silently disable the app's global launch-at-login setting because the user may still want VPN Bypass route monitoring.

- [ ] **Step 5: Implement the menu connection card**

Add one compact `ManagedOpenConnectMenuCard` above the existing routing-mode controls. It shows:

- disconnected / connecting / reconnecting;
- connected + routes healthy;
- connected + routing degraded;
- action required;
- Connect or Disconnect when the state permits it.

The menu card calls only `OpenConnectController`; it must not call helper methods or route methods directly. Update the menu-bar icon state so a healthy managed tunnel counts as active, while routing degradation uses the warning/error asset without presenting the VPN as disconnected.

- [ ] **Step 6: Localize and run tests**

Add the new strings to all three existing localization files, preserving equivalent keys. Run:

```bash
swift test --filter 'OpenConnectPresentationTests|ExportSanitizationTests'
swift test
```

Expected: all presentation/export tests and the full suite pass.

- [ ] **Step 7: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectPresentation.swift \
  Sources/VPNBypassCore/OpenConnectViews.swift \
  Sources/VPNBypassCore/SettingsView.swift \
  Sources/VPNBypassCore/MenuBarViews.swift \
  Sources/VPNBypassCore/Resources/en.lproj/Localizable.strings \
  Sources/VPNBypassCore/Resources/es.lproj/Localizable.strings \
  Sources/VPNBypassCore/Resources/fr.lproj/Localizable.strings \
  Tests/VPNBypassTests/OpenConnectPresentationTests.swift \
  Tests/VPNBypassTests/ExportSanitizationTests.swift
git commit -m "feat: add managed OpenConnect controls"
```

### Task 15: Wire login, network-change, watchdog, and shutdown lifecycle

**Files:**
- Create: `Sources/VPNBypassCore/OpenConnectAppLifecycle.swift`
- Modify: `Sources/VPNBypassCore/VPNBypassApp.swift`
- Modify: `Sources/VPNBypassCore/RouteManager.swift`
- Modify: `Sources/VPNBypassCore/MenuBarViews.swift`
- Modify: `Sources/VPNBypassCore/SettingsView.swift`
- Test: `Tests/VPNBypassTests/OpenConnectAppLifecycleTests.swift`
- Test: `Tests/VPNBypassTests/ReapplySkipTests.swift`

- [ ] **Step 1: Write failing app-lifecycle decision tests**

Add:

```swift
func testManagedLaunchWaitsForHelperThenDelegatesToOpenConnect() async {
    let recorder = CallRecorder()
    let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)
    await lifecycle.launch(managedEnabled: true, networkAvailable: true)
    XCTAssertEqual(recorder.calls, [
        "helper.ensure-ready",
        "openconnect.application-did-launch"
    ])
    XCTAssertFalse(recorder.calls.contains("legacy.detect-and-apply"))
}

func testLegacyLaunchRemainsUnchangedWhenManagedModeDisabled() async {
    let recorder = CallRecorder()
    let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)
    await lifecycle.launch(managedEnabled: false, networkAvailable: true)
    XCTAssertEqual(recorder.calls, [
        "helper.ensure-ready",
        "legacy.detect-and-apply"
    ])
}

func testManagedNetworkChangeDoesNotStartLegacyRouteApply() async {
    let recorder = CallRecorder()
    let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)
    await lifecycle.networkChanged(.satisfied, managedEnabled: true)
    XCTAssertEqual(recorder.calls, ["openconnect.network-changed"])
}

func testShutdownStopsManagedSessionBeforeReplying() async {
    let recorder = CallRecorder()
    let lifecycle = OpenConnectAppLifecycle.fixture(recorder: recorder)
    await lifecycle.shutdown(managedEnabled: true)
    XCTAssertEqual(recorder.calls, [
        "openconnect.shutdown",
        "common.userspace-stop"
    ])
}
```

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'OpenConnectAppLifecycleTests|ReapplySkipTests'
```

Expected: lifecycle types and managed-mode suppression are missing.

- [ ] **Step 3: Create one app lifecycle coordinator**

Define:

```swift
@MainActor
protocol OpenConnectLifecycleControlling: AnyObject {
    func applicationDidLaunch(networkAvailable: Bool) async
    func networkChanged(available: Bool) async
    func periodicRefresh() async
    func watchdog() async
    func shutdown() async
}

@MainActor
final class OpenConnectAppLifecycle {
    func launch(managedEnabled: Bool, networkAvailable: Bool) async
    func networkChanged(_ status: NWPath.Status, managedEnabled: Bool) async
    func periodicRefresh(managedEnabled: Bool) async
    func watchdog(managedEnabled: Bool) async
    func shutdown(managedEnabled: Bool) async
}
```

The coordinator is the single branch point:

- managed mode delegates connection, reconnect, tunnel probe, routing repair, and shutdown to `OpenConnectController`;
- legacy mode calls the existing `RouteManager` paths;
- it never invokes both branches for one event;
- launch auto-connect additionally requires `profile.autoConnectAtLogin`; managed enable alone only publishes disconnected state when that preference is false;
- route-only retry in connected-degraded state does not restart a healthy tunnel;
- a network change invalidates the old attempt generation before starting another.

- [ ] **Step 4: Inject and publish one controller**

Create one `@StateObject` `OpenConnectController` in `VPNBypassApp`, inject it into `MenuContent`, `MenuBarLabel`, and `SettingsView`, and give `AppDelegate` the same instance through a small bootstrap registry set during app initialization. Do not create view-local controller instances.

In `applicationDidFinishLaunching`:

1. keep the single-instance guard first;
2. load config;
3. ensure the helper/runtime is ready;
4. call the managed or legacy launch path;
5. start network monitoring and timers only after the lifecycle object exists.

If helper/runtime preparation fails in managed mode, publish a prerequisite failure and do not fall through to legacy route auto-apply.

- [ ] **Step 5: Replace duplicate lifecycle branches**

Update:

- network changes to call `OpenConnectAppLifecycle.networkChanged`;
- the 30-second timer to call `periodicRefresh`;
- the 12-hour watchdog to call `watchdog`;
- termination to call `shutdown`.

The existing 8-second app-termination ceiling remains. Managed shutdown first deactivates split routes/resolvers, then stops OpenConnect. `common.userspace-stop` means only control-socket/network-monitor/timer cleanup shared by both branches; it never invokes legacy route apply/removal. If the app is killed before completion, the helper's 15-second lease expiry is the fallback. Stop the DNS refresh timer in both paths.

- [ ] **Step 6: Run lifecycle and regression tests**

Run:

```bash
swift test --filter 'OpenConnectAppLifecycleTests|ReapplySkipTests|DetectVPNStateOnlyTests|StrandOnPreemptionTests'
swift test
make build-helper-compilecheck
```

Expected: managed mode never invokes legacy route auto-apply, disabled mode retains existing behavior, the full suite passes, and the non-installable helper compile check succeeds.

- [ ] **Step 7: Commit**

Run:

```bash
git add Sources/VPNBypassCore/OpenConnectAppLifecycle.swift \
  Sources/VPNBypassCore/VPNBypassApp.swift \
  Sources/VPNBypassCore/RouteManager.swift \
  Sources/VPNBypassCore/MenuBarViews.swift \
  Sources/VPNBypassCore/SettingsView.swift \
  Tests/VPNBypassTests/OpenConnectAppLifecycleTests.swift \
  Tests/VPNBypassTests/ReapplySkipTests.swift
git commit -m "feat: activate OpenConnect across app lifecycle"
```

### Task 16: Add adversarial helper and crash-recovery regression coverage

**Files:**
- Create: `Tests/VPNBypassTests/OpenConnectSecurityRegressionTests.swift`
- Create: `Tests/VPNBypassTests/OpenConnectLeaseRecoveryTests.swift`
- Create: `Tests/Runtime/helper-openconnect-security.test.sh`
- Create: `Tests/Helper/OpenConnectProcessServiceHarness.swift`
- Create: `Tests/Helper/run-openconnect-helper-harness.sh`
- Modify: `Helper/OpenConnectProcessService.swift`
- Modify: `Helper/ManagedSessionJournal.swift`
- Modify: `Helper/OpenConnectRuntimeInstaller.swift`
- Modify: `Helper/HelperTool.swift`
- Modify: `.github/workflows/ci.yml`

- [ ] **Step 1: Write failing adversarial tests**

Cover these independent attacks:

```swift
func testSensitiveRPCRejectsMissingAuditTokenEvenWithMatchingCDHash() {
    XCTAssertFalse(HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
        auditTokenPresent: false,
        cdhashMatched: true
    ))
}

func testStalePIDIdentityNeverReceivesSignal() async {
    XCTAssertFalse(
        ManagedProcessStopPolicy.maySignal(
            journaled: .fixture(pid: 4321),
            observed: .differentProcess
        )
    )
}

func testLeaseExpiryPlansOwnedButNotBorrowedRouteCleanup() {
    let journal = ManagedSessionJournalModel.fixture(
        owned: [.route("22.50.0.0/16")],
        borrowed: [.route("172.16.40.0/21")]
    )
    let plan = ManagedSessionCleanupPlanner.makePlan(
        journal: journal,
        observedSystemState: .exactFixture
    )
    XCTAssertEqual(plan.routesToDelete, [.route("22.50.0.0/16")])
}
```

The shell test asserts source/build properties:

```zsh
#!/bin/zsh
set -euo pipefail
repo_root=${0:A:h:h:h}

! rg -n '/opt/homebrew/bin/openconnect|/usr/local/bin/openconnect' \
  "$repo_root/Helper" "$repo_root/Sources/VPNBypassCore"
! rg -n 'Process\\(\\)|/bin/(ba)?sh|-c,' \
  "$repo_root/Helper/OpenConnectProcessService.swift"
! rg -n 'no-cert-check|--password=|--passwd=' \
  "$repo_root/Helper/OpenConnectProcessService.swift" \
  "$repo_root/Sources/VPNBypassCore/OpenConnectCommandPolicy.swift"
rg -n 'POSIX_SPAWN_SETPGROUP' \
  "$repo_root/Helper/OpenConnectProcessService.swift"
```

The separate Helper harness compiles `OpenConnectProcessService.swift` with injected fake process, route, resolver, vpnc-adapter, monotonic-clock, and journal backends. It does not import `HelperTool` or require root/XPC. It asserts that advancing the fake clock past lease expiry cleans the process/resources while the service itself stays alive.

- [ ] **Step 2: Run to verify failure**

Run:

```bash
swift test --filter 'OpenConnectSecurityRegressionTests|OpenConnectLeaseRecoveryTests'
zsh Tests/Runtime/helper-openconnect-security.test.sh
zsh Tests/Helper/run-openconnect-helper-harness.sh
```

Expected: missing test seams or security assertions fail.

- [ ] **Step 3: Close every fail-open edge**

Implement only the seams required by the tests, then verify:

- sensitive RPC authorization requires a nonzero kernel audit token and the pinned cdhash on every call;
- no PID-derived fallback can authorize install/start/status/lease/stop;
- `posix_spawn` uses a fixed verified executable, fixed script, bounded arguments, minimal environment, and one process group;
- credential and session-cookie values cannot enter argv, environment, returned status, journal, or logs;
- journal and runtime paths are opened component-by-component without following links;
- atomic file writes use random root-only staging names, `O_EXCL`, `fsync`, and same-volume rename;
- start rejects a live or recoverable prior session instead of creating a second process;
- stop checks session ID, process start identity, device/inode/hash, and process group before signaling;
- lease expiration and helper restart remove only resources marked owned; SwiftPM tests exercise `ManagedProcessStopPolicy` and `ManagedSessionCleanupPlanner` in Core, while the shell/compile-check gate covers Helper wiring;
- borrowed routes/resolvers are never deleted;
- every cleanup method is idempotent.

The Helper harness injects a crash after each write-ahead boundary: journal creation, pending server-route add, route syscall, child suspended spawn, PID identity fsync, `SIGCONT`, pending resolver replacement, and vpnc connect-state persistence. Restarted recovery must converge to the same clean observed state for every injection. A forced SIGKILL case must invoke the trusted adapter recovery-disconnect path and restore the fake default route/DNS snapshot.

- [ ] **Step 4: Add runtime tamper matrix**

Extend the shell test to copy a verified fixture and separately:

1. change one byte;
2. chmod one file group-writable;
3. chmod the runtime root or one directory group-writable;
4. replace a file or directory component with a symlink;
5. add an extra dylib;
6. insert a Homebrew absolute load path;
7. raise `minos` above 13.0;
8. remove the x86_64 slice.

Each mutation must make `verify-openconnect-runtime.sh` exit nonzero. Restore the fixture between cases.

- [ ] **Step 5: Run the complete security gate**

Run:

```bash
swift test --filter 'SensitiveCallerPolicyTests|OpenConnectSecurityRegressionTests|OpenConnectLeaseRecoveryTests|ManagedSessionJournalTests|ManagedRouteOwnershipTests|OpenConnectDiagnosticStreamTests'
zsh Tests/Runtime/helper-openconnect-security.test.sh
zsh Tests/Runtime/verify-openconnect-runtime.test.sh
zsh Tests/Helper/run-openconnect-helper-harness.sh
swift test
make build-helper-compilecheck
```

Expected: all unit/shell security tests pass, the full suite passes, and the non-installable helper compile check succeeds.

- [ ] **Step 6: Wire CI and commit**

Run every OpenConnect `Tests/Runtime/*.test.sh` suite plus `Tests/Helper/run-openconnect-helper-harness.sh` in CI before helper build. Commit:

```bash
git add Tests/VPNBypassTests/OpenConnectSecurityRegressionTests.swift \
  Tests/VPNBypassTests/OpenConnectLeaseRecoveryTests.swift \
  Tests/Runtime/helper-openconnect-security.test.sh \
  Tests/Helper/OpenConnectProcessServiceHarness.swift \
  Tests/Helper/run-openconnect-helper-harness.sh \
  Helper/OpenConnectProcessService.swift \
  Helper/ManagedSessionJournal.swift \
  Helper/OpenConnectRuntimeInstaller.swift \
  Helper/HelperTool.swift .github/workflows/ci.yml
git commit -m "test: harden managed OpenConnect recovery"
```

### Task 17: Document, package, install through Homebrew, and run live acceptance

**Files:**
- Create: `Tests/Live/openconnect-managed-acceptance.command`
- Create: `Tests/Runtime/openconnect-managed-acceptance.test.sh`
- Create: `docs/OPENCONNECT-MANAGED-VPN.md`
- Modify: `README.md`
- Modify: `SECURITY.md`
- Modify: `docs/CHANGELOG.md`
- Modify: `Makefile`
- Modify: `Casks/vpn-bypass.rb`

- [ ] **Step 1: Write a failing static test for the acceptance harness**

Create:

```zsh
#!/bin/zsh
set -euo pipefail
repo_root=${0:A:h:h:h}
harness="$repo_root/Tests/Live/openconnect-managed-acceptance.command"

[[ -x "$harness" ]]
rg -q 'route -n get' "$harness"
rg -q 'scutil --dns' "$harness"
rg -q 'tcpdump' "$harness"
rg -q 'ps -eww -p' "$harness"
rg -q 'system_profiler SPNetworkDataType' "$harness"
! rg -q 'VPN_PASSWORD|--passwd-on-stdin|security find-generic-password -w' "$harness"
```

Run:

```bash
zsh Tests/Runtime/openconnect-managed-acceptance.test.sh
```

Expected: failure because the live harness does not exist.

- [ ] **Step 2: Implement a real-password-free guided acceptance harness**

`openconnect-managed-acceptance.command` never reads the Keychain item and never accepts the real VPN password. The user first configures the real profile/password in the app UI. For the controlled invalid-password/leak test only, the user temporarily saves a disposable non-secret canary as the password in the UI and enters that same canary through hidden stdin in the harness; it is never passed as an argument, environment variable, or command-line option. The harness:

1. records physical interface, gateway, current default route, and Cisco CLI state;
2. asks the user to press Connect in VPN Bypass;
3. waits up to 60 seconds for one managed OpenConnect PID and tunnel;
4. records sanitized process identity, `utun`, tunnel IPv4, and default route;
5. runs `route -n get` for every VPN-server IP, configured Direct CIDR probe, suffix-resolved IPv4, and one default-path probe;
6. starts paired background `tcpdump` captures on the physical interface and `utun`, generates the selected requests for 5–10 seconds, sends SIGINT to both capture PIDs, waits, and counts the temporary pcaps offline;
7. records `scutil --dns` scoped resolver ownership;
8. performs an HTTPS request to a user-supplied known-open target on each intended path;
9. for the controlled authentication test, requires the user to save the disposable canary through the UI so it traverses UI → Keychain → XPC → stdin, performs exactly one non-retried attempt, and searches the managed PID's argv/environment, app/helper logs, config export, UserDefaults, journal, and runtime directories without recording unrelated process environments;
10. writes a redacted timestamped report under `~/Library/Logs/VPNBypass/Acceptance/`.

The report distinguishes:

- route-selection evidence;
- packet-capture evidence;
- end-to-end application reachability.

An ICMP timeout alone is never considered a routing failure.

The harness installs a `trap` before starting capture and always interrupts/waits for every tcpdump PID, removes temporary pcaps, and deletes the in-memory canary. After the leak scan it pauses until the user restores the real password through the UI and proves one explicit Connect succeeds; reconnect/login scenarios do not continue with the disposable credential.

- [ ] **Step 3: Document configuration and limitations**

`docs/OPENCONNECT-MANAGED-VPN.md` documents:

- one AnyConnect-compatible profile;
- Keychain password lifecycle;
- Cisco automatic disconnect and conflict behavior;
- login auto-connect and manual-disconnect suppression;
- reconnect backoff;
- Direct CIDR examples `172.16.0.0/12` and `22.50.0.0/16`;
- suffix semantics for root and all subdomains;
- IPv4-only suffix Direct behavior and AAAA suppression;
- DoH/Secure DNS limitation;
- TLS certificate pin replacement;
- helper/runtime integrity failure remediation;
- uninstall cleanup and what remains preserved.

Update README, SECURITY, and CHANGELOG without including an actual VPN host, username, certificate pin, IP probe, password, or cookie.

- [ ] **Step 4: Fix local Homebrew installation so it tests the built DMG**

Remove the Cask `postflight` recursive re-sign. Add `make brew-install-local`, which:

1. requires a verified universal runtime;
2. runs `release-local`, which is visibly marked as local ad-hoc test signing;
3. generates an untracked temporary cask under `.build/local-cask/`;
4. points that cask to the absolute `file://` URL of the just-built DMG;
5. computes the DMG SHA-256;
6. requires VPN Bypass/OpenConnect to be disconnected, refuses replacement while any managed/recoverable session, journal, owned route, or resolver exists, then installs or upgrades that exact artifact through Homebrew Cask;
7. verifies the installed app with `codesign --verify --deep --strict`;
8. confirms the installed runtime manifest matches the helper-compiled digest.

The target must not update the production Cask version/hash and must not tag, publish, or push a release. Because it is a local ad-hoc build, save the Keychain password after installation; production cross-upgrade Keychain stability is validated separately by the stable-signing gate.

- [ ] **Step 5: Run automated preflight**

Run:

```bash
git diff --check
swift test
make build-helper-compilecheck
zsh Tests/Runtime/build-openconnect-runtime.test.sh
zsh Tests/Runtime/verify-openconnect-runtime.test.sh
zsh Tests/Runtime/helper-openconnect-security.test.sh
zsh Tests/Runtime/openconnect-managed-acceptance.test.sh
zsh Tests/Helper/run-openconnect-helper-harness.sh
```

Expected: every automated test passes. No test process, helper test fixture, OpenConnect process, resolver, or packet capture remains running.

- [ ] **Step 6: Obtain and verify the universal runtime artifact**

The universal runtime requires native arm64 and native x86_64 builds. After explicit authorization to push the implementation branch, trigger the branch/PR runtime workflow:

```bash
git push -u origin codex/openconnect-suffix-bypass
gh workflow run ci.yml --ref codex/openconnect-suffix-bypass
RUN_ID=$(gh run list --workflow ci.yml \
  --branch codex/openconnect-suffix-bypass \
  --event workflow_dispatch --limit 1 \
  --json databaseId --jq '.[0].databaseId')
gh run watch "$RUN_ID" --exit-status
gh run download "$RUN_ID" --name openconnect-runtime-universal \
  --dir .build/openconnect-runtime
make verify-runtime
```

Expected: the workflow builds on `macos-15` arm64 and `macos-15-intel` x86_64, merge verification succeeds, and the downloaded manifest contains both slices with `minos <= 13.0`. If branch push is not authorized, stop at this checkpoint rather than weakening the universal-runtime policy.

- [ ] **Step 7: Install the exact build with Homebrew**

With the user present for the one-time administrator prompt:

```bash
make brew-install-local
open -a "VPN Bypass"
```

Expected: Homebrew installs the just-built DMG, the helper/runtime reaches Ready, no Cask postflight mutates signatures, and no further administrator or VPN-password prompt occurs after the Keychain item is saved.

- [ ] **Step 8: Execute the live acceptance matrix**

Use only non-secret local inputs and record evidence for all approved design cases:

- Cisco connected → Connect disconnects Cisco and starts exactly one OpenConnect process;
- CSTP, assigned IPv4, `utun`, default route, and HTTPS readiness are present; DTLS is optional;
- every VPN server IP stays on the physical interface;
- every explicitly configured Direct CIDR uses the physical interface, including `172.16.0.0/12` and `22.50.0.0/16` only when they are present in the acceptance profile;
- a non-Direct probe uses `utun`;
- paired packet captures prove no unintended egress;
- root domain, nested subdomain, and CNAME-to-outside target receive host routes before DNS response release;
- matching AAAA returns no data and the UI states IPv4-only;
- TTL/shared-IP ownership removes a host route only after its final owner expires;
- Wi-Fi interruption, Wi-Fi switch, sleep/wake, killed OpenConnect, and temporary server failure converge to one healthy process and reapplied Direct state;
- the disposable canary password produces one attempt and no automatic retry, leaves no canary in any inspected sink, is then deleted/replaced through the UI, and a real explicit Connect succeeds before continuing;
- manual disconnect suppresses reconnect until explicit Connect or next app launch;
- normal quit cleans process and owned state;
- app force-kill while the helper remains alive triggers the live lease monitor and cleans only owned state; a separate helper-restart case performs the same orphan recovery without deleting borrowed routes/resolvers;
- tampered runtime and changed TLS pin fail closed;
- logout/login auto-connect completes within 60 seconds of network availability.

Store the redacted report path in the task notes; never commit the report.

- [ ] **Step 9: Final verification and commit**

After live cleanup, run:

```bash
pgrep -fl 'openconnect|tcpdump' || true
launchctl print system/com.geiserx.vpnbypass.helper
scutil --dns
netstat -rn -f inet
git status --short
git diff --check
swift test
make build-helper
```

Expected: no test OpenConnect/tcpdump process remains, only intended installed components remain, no orphaned VPN Bypass resolver/route exists after Disconnect, tests pass, helper builds, and `.beads/interactions.jsonl` remains unstaged.

Commit documentation and harness changes:

```bash
git add Tests/Live/openconnect-managed-acceptance.command \
  Tests/Runtime/openconnect-managed-acceptance.test.sh \
  docs/OPENCONNECT-MANAGED-VPN.md README.md SECURITY.md docs/CHANGELOG.md \
  Makefile Casks/vpn-bypass.rb
git commit -m "docs: add managed OpenConnect acceptance workflow"
```

Do not create a tag, GitHub release, or production Cask update as part of this plan. Those remain a separate, explicitly authorized release operation after acceptance.
