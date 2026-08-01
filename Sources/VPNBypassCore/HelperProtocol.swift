// HelperProtocol.swift
// XPC Protocol shared between main app and privileged helper.

import Foundation

/// Bounded status returned by the privileged OpenConnect runtime manager.
///
/// This deliberately contains no filesystem paths, process arguments, or raw
/// installer errors.  The helper is a root daemon and its status payload crosses
/// an XPC boundary, so callers only receive the information needed to decide
/// whether the runtime is usable.
struct OpenConnectRuntimeStatus: Codable, Equatable, Sendable {
    enum State: String, Codable, Sendable {
        case missing
        case stale
        case valid
        case integrityFailure
    }

    static let maxEncodedBytes = 4_096

    let state: State
    let openConnectVersion: String?
    let manifestSHA256: String?
    let sanitizedMessage: String?

    init(
        state: State,
        openConnectVersion: String? = nil,
        manifestSHA256: String? = nil,
        sanitizedMessage: String? = nil
    ) {
        self.state = state
        self.openConnectVersion = openConnectVersion
        self.manifestSHA256 = manifestSHA256
        self.sanitizedMessage = sanitizedMessage
    }

    func encodedData() -> Data? {
        guard let data = try? JSONEncoder().encode(self), data.count <= Self.maxEncodedBytes else {
            return nil
        }
        return data
    }
}

/// Ownership returned by the suffix-only route preparation RPC. Borrowed routes
/// predate this DNS session and must never be deleted by suffix cleanup.
enum SuffixRoutePreparation: Int, Equatable, Sendable {
    case owned
    case borrowed
    case conflict
}

struct SuffixRouteOwner: Equatable, Sendable {
    let gateway: String
    let ownerToken: String
}

enum SuffixRouteOwnership {
    /// `nil` means no exact host route exists and the helper may attempt an add.
    static func disposition(existingGateway: String?, desiredGateway: String) -> SuffixRoutePreparation? {
        guard let existingGateway else { return nil }
        return existingGateway == desiredGateway ? .borrowed : .conflict
    }

    /// A failed add may have raced with another writer. Only an exact route to
    /// the requested gateway is safe to use, and it remains borrowed.
    static func afterAddFailure(existingGateway: String?, desiredGateway: String) -> SuffixRoutePreparation {
        disposition(existingGateway: existingGateway, desiredGateway: desiredGateway) ?? .conflict
    }

    /// Every legacy route mutation takes precedence over suffix DNS ownership.
    /// The suffix session must re-prepare before it can answer another A query.
    static func ownerAfterGenericMutation(_: SuffixRouteOwner?) -> SuffixRouteOwner? {
        nil
    }

    /// Returns `nil` only when the helper may safely install a fresh suffix route.
    static func prepareDisposition(
        owner: SuffixRouteOwner?,
        currentGateway: String?,
        desiredGateway: String,
        ownerToken: String
    ) -> SuffixRoutePreparation? {
        if let owner {
            guard owner.gateway == desiredGateway, owner.ownerToken == ownerToken else {
                return .conflict
            }
            if currentGateway == desiredGateway { return .owned }
        }
        return disposition(existingGateway: currentGateway, desiredGateway: desiredGateway)
    }

    static func canRelease(
        ownedGateway: String,
        expectedGateway: String,
        currentGateway: String?
    ) -> Bool {
        ownedGateway == expectedGateway && currentGateway == expectedGateway
    }

    static func canRelease(
        owner: SuffixRouteOwner?,
        expectedGateway: String,
        expectedOwnerToken: String,
        currentGateway: String?
    ) -> Bool {
        guard let owner, owner.ownerToken == expectedOwnerToken else { return false }
        return canRelease(
            ownedGateway: owner.gateway,
            expectedGateway: expectedGateway,
            currentGateway: currentGateway
        )
    }

    /// Parses `route -n get -host` output only when it names this exact host.
    /// A default or wider-prefix route is not an existing suffix host route.
    static func exactGateway(destination: String, desiredGateway: String, routeGetOutput: String) -> String? {
        let fields = Dictionary(uniqueKeysWithValues: routeGetOutput.split(separator: "\n").compactMap { line -> (String, String)? in
            let pieces = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard pieces.count == 2 else { return nil }
            return (pieces[0].trimmingCharacters(in: .whitespaces), pieces[1].trimmingCharacters(in: .whitespaces))
        })
        guard fields["destination"] == destination else { return nil }
        if desiredGateway.hasPrefix("iface:"), let interface = fields["interface"], !interface.isEmpty {
            return "iface:\(interface)"
        }
        return fields["gateway"]
    }
}

/// The bundle ID for the privileged helper tool
let kHelperToolMachServiceName = "com.geiserx.vpnbypass.helper"

/// Protocol for the helper tool - defines what privileged operations it can perform
@objc(HelperProtocol)
protocol HelperProtocol {
    
    /// Add a route to bypass VPN
    /// - Parameters:
    ///   - destination: IP address or CIDR range
    ///   - gateway: Gateway to route through
    ///   - isNetwork: Whether destination is a network (CIDR) or host
    ///   - reply: Callback with success status and optional error message
    func addRoute(
        destination: String,
        gateway: String,
        isNetwork: Bool,
        withReply reply: @escaping (Bool, String?) -> Void
    )

    /// Atomically prepare a suffix-DNS host route without replacing any pre-existing route.
    /// Reply value is a `SuffixRoutePreparation` raw value.
    func prepareSuffixRoute(
        destination: String,
        gateway: String,
        ownerToken: String,
        withReply reply: @escaping (Int, String?) -> Void
    )

    /// Delete only a route that the helper recorded as owned by this suffix DNS session
    /// and whose current exact gateway still matches the expected value.
    func releaseSuffixRoute(
        destination: String,
        gateway: String,
        ownerToken: String,
        withReply reply: @escaping (Bool, String?) -> Void
    )
    
    /// Remove a route
    /// - Parameters:
    ///   - destination: IP address or CIDR range to remove
    ///   - reply: Callback with success status and optional error message
    func removeRoute(
        destination: String,
        withReply reply: @escaping (Bool, String?) -> Void
    )
    
    /// Add multiple routes in batch (faster for startup/VPN connect)
    /// - Parameters:
    ///   - routes: Array of dictionaries with "destination", "gateway", and "isNetwork" keys
    ///   - reply: Callback with success count, failure count, failed destinations, and optional error message
    func addRoutesBatch(
        routes: [[String: Any]],
        withReply reply: @escaping (Int, Int, [String], String?) -> Void
    )

    /// Remove multiple routes in batch (faster for cleanup/VPN disconnect)
    /// - Parameters:
    ///   - destinations: Array of IP addresses or CIDR ranges to remove
    ///   - reply: Callback with success count, failure count, failed destinations, and optional error message
    func removeRoutesBatch(
        destinations: [String],
        withReply reply: @escaping (Int, Int, [String], String?) -> Void
    )
    
    /// Update the hosts file with VPN bypass entries
    /// - Parameters:
    ///   - entries: Array of dictionaries with "domain" and "ip" keys
    ///   - reply: Callback with success status and optional error message
    func updateHostsFile(
        entries: [[String: String]],
        withReply reply: @escaping (Bool, String?) -> Void
    )
    
    /// Flush DNS cache after hosts file changes
    /// - Parameter reply: Callback with success status
    func flushDNSCache(withReply reply: @escaping (Bool) -> Void)

    /// Synchronize marker-owned scoped resolver files for suffix-direct DNS.
    /// The helper validates suffixes and port again at the privilege boundary.
    func syncResolverFiles(
        suffixes: [String],
        port: Int,
        withReply reply: @escaping (Bool, String?) -> Void
    )

    /// Install the runtime embedded in the already-authenticated caller's
    /// application bundle. The caller never supplies a filesystem path.
    func installBundledOpenConnectRuntime(
        withReply reply: @escaping (Bool, String?) -> Void
    )

    /// Return only a bounded, sanitized runtime status payload.
    func getOpenConnectRuntimeStatus(
        withReply reply: @escaping (Data?, String?) -> Void
    )

    /// Start a helper-managed OpenConnect process from bounded JSON request
    /// data and opaque password bytes. Only the helper may turn the request
    /// into a command-launch capability after caller authorization.
    func startOpenConnect(
        requestData: Data,
        passwordData: Data,
        withReply reply: @escaping (Data?, String?) -> Void
    )

    /// Extend the app-owned lease for a managed OpenConnect session.
    func renewOpenConnectLease(
        requestData: Data,
        withReply reply: @escaping (Bool, String?) -> Void
    )

    /// Return bounded, sanitized managed OpenConnect session status. A nil
    /// request means "current session if any".
    func getOpenConnectStatus(
        requestData: Data?,
        withReply reply: @escaping (Data?, String?) -> Void
    )

    /// Stop a helper-managed OpenConnect session after identity verification.
    func stopOpenConnect(
        requestData: Data,
        withReply reply: @escaping (Data?, String?) -> Void
    )
    
    /// Get the installed helper version
    /// - Parameter reply: Callback with version string
    func getVersion(withReply reply: @escaping (String) -> Void)
}

// MARK: - Helper Constants

struct HelperConstants {
    // 1.6.0: helper pins the installing app's cdhash (Helper/HelperTool.swift) so a
    // locally forged binary that merely claims our identifier under ad-hoc signing can
    // no longer drive the root helper. Bumped from 1.5.0 so installed helpers update.
    // 1.7.0: helper verifies XPC callers by the kernel AUDIT TOKEN instead of the reusable,
    // race-prone PID (closes a PID-reuse window where a forged process could momentarily
    // impersonate the app). This code shipped in app 3.1.0 but helperVersion was NOT bumped,
    // so installed 1.6.0 helpers never reinstalled and never received it; bumping to 1.7.0
    // makes existing installs detect the mismatch, reinstall, and actually get the hardening.
    // 1.8.0: helper is FAIL-CLOSED on the cdhash pin — it REJECTS every caller when the
    // pin is absent/malformed instead of falling back to the (forgeable under ad-hoc
    // signing) identifier-only requirement. To keep that from bricking the real app, the
    // installer now GUARANTEES the pin (modern path verifies it and falls back to the
    // atomic legacy install; legacy fails rather than install pin-less), and readiness
    // self-heals a missing/stale pin by reinstalling. Bumped from 1.7.0 so existing
    // (possibly pin-less, identifier-only) helpers detect the mismatch and reinstall to
    // the fail-closed + guaranteed-pin build.
    // 1.11.0: all legacy and suffix-DNS route mutations coordinate ownership, so an
    // installed helper cannot let an old suffix lease delete a subsequently rewritten route.
    // 1.10.0: suffix DNS prepares host routes without replacing another owner’s route.
    // 1.9.0: helper owns scoped /etc/resolver files for suffix-direct DNS,
    // validates every suffix again at the privilege boundary, and removes only
    // files carrying its exact marker.
    // 2.0.0: bundled OpenConnect runtime installation/status RPCs require a
    // pinned audit-token caller context.
    // 2.1.0: helper-managed OpenConnect process RPCs use bounded Data-only
    // payloads and require the same pinned audit-token caller context.
    static let helperVersion = "2.1.0"
    static let bundleID = "com.geiserx.vpnbypass.helper"
    static let hostMarkerStart = "# VPN-BYPASS-MANAGED - START"
    static let hostMarkerEnd = "# VPN-BYPASS-MANAGED - END"
    static let resolverMarker = "# com.geiserx.vpnbypass suffix-direct"
    static let suffixDNSPort = 53_535

    /// The main app's code-signing identifier (ad-hoc). Under ad-hoc signing this string
    /// alone is forgeable (`codesign -s - -i com.geiserx.vpn-bypass`), so as of 1.8.0 the
    /// helper requires this identifier AND the pinned cdhash below — never the identifier
    /// alone. See HelperAuthPolicy.
    static let appSigningIdentifier = "com.geiserx.vpn-bypass"

    /// Root-only file (root:wheel 644) holding the installing app's cdhash as lowercase
    /// hex. Written in the SAME admin operation that installs/updates the helper, read
    /// per-connection by the helper's caller check. As of 1.8.0 this pin is MANDATORY:
    /// absent/!valid-hex ⇒ the helper rejects the caller (fail-closed), and the installer
    /// guarantees the pin so a correctly-installed helper always has it. A missing/stale
    /// pin is recovered by reinstall (readiness gate), never accepted as identifier-only.
    static let cdhashPinPath = "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.helper.cdhash"
}

enum HelperProtocolXPCInterface {
    static func makeInterface() -> NSXPCInterface {
        let interface = NSXPCInterface(with: HelperProtocol.self)
        configureOpenConnectProcessMethods(on: interface)
        return interface
    }

    private static func configureOpenConnectProcessMethods(on interface: NSXPCInterface) {
        let dataClasses = classSet([NSData.self])
        let stringClasses = classSet([NSString.self])

        interface.setClasses(stringClasses, for: #selector(HelperProtocol.installBundledOpenConnectRuntime(withReply:)), argumentIndex: 1, ofReply: true)

        setDataReply(0, selector: #selector(HelperProtocol.getOpenConnectRuntimeStatus(withReply:)), on: interface)
        interface.setClasses(stringClasses, for: #selector(HelperProtocol.getOpenConnectRuntimeStatus(withReply:)), argumentIndex: 1, ofReply: true)

        setDataArgument(0, selector: #selector(HelperProtocol.startOpenConnect(requestData:passwordData:withReply:)), on: interface)
        setDataArgument(1, selector: #selector(HelperProtocol.startOpenConnect(requestData:passwordData:withReply:)), on: interface)
        setDataReply(0, selector: #selector(HelperProtocol.startOpenConnect(requestData:passwordData:withReply:)), on: interface)
        interface.setClasses(stringClasses, for: #selector(HelperProtocol.startOpenConnect(requestData:passwordData:withReply:)), argumentIndex: 1, ofReply: true)

        setDataArgument(0, selector: #selector(HelperProtocol.renewOpenConnectLease(requestData:withReply:)), on: interface)
        interface.setClasses(stringClasses, for: #selector(HelperProtocol.renewOpenConnectLease(requestData:withReply:)), argumentIndex: 1, ofReply: true)

        interface.setClasses(dataClasses, for: #selector(HelperProtocol.getOpenConnectStatus(requestData:withReply:)), argumentIndex: 0, ofReply: false)
        setDataReply(0, selector: #selector(HelperProtocol.getOpenConnectStatus(requestData:withReply:)), on: interface)
        interface.setClasses(stringClasses, for: #selector(HelperProtocol.getOpenConnectStatus(requestData:withReply:)), argumentIndex: 1, ofReply: true)

        setDataArgument(0, selector: #selector(HelperProtocol.stopOpenConnect(requestData:withReply:)), on: interface)
        setDataReply(0, selector: #selector(HelperProtocol.stopOpenConnect(requestData:withReply:)), on: interface)
        interface.setClasses(stringClasses, for: #selector(HelperProtocol.stopOpenConnect(requestData:withReply:)), argumentIndex: 1, ofReply: true)
    }

    private static func setDataArgument(_ index: Int, selector: Selector, on interface: NSXPCInterface) {
        interface.setClasses(classSet([NSData.self]), for: selector, argumentIndex: index, ofReply: false)
    }

    private static func setDataReply(_ index: Int, selector: Selector, on interface: NSXPCInterface) {
        interface.setClasses(classSet([NSData.self]), for: selector, argumentIndex: index, ofReply: true)
    }

    private static func classSet(_ classes: [AnyClass]) -> Set<AnyHashable> {
        NSSet(array: classes) as! Set<AnyHashable>
    }
}

enum ResolverFilePolicy {
    static func isAllowedPort(_ port: Int) -> Bool {
        port == HelperConstants.suffixDNSPort
    }

    static func isValidSuffix(_ suffix: String) -> Bool {
        guard suffix == suffix.lowercased(),
              !suffix.isEmpty,
              suffix.utf8.count <= 253,
              suffix != "local",
              suffix != "localhost",
              !suffix.contains("*"),
              !suffix.contains(":"),
              !suffix.contains("/"),
              !suffix.contains("\\") else {
            return false
        }

        let labels = suffix.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty,
              labels.allSatisfy({ label in
                  guard !label.isEmpty,
                        label.utf8.count <= 63,
                        label.first != "-",
                        label.last != "-" else {
                      return false
                  }
                  return label.utf8.allSatisfy {
                      ($0 >= 97 && $0 <= 122)
                          || ($0 >= 48 && $0 <= 57)
                          || $0 == 45
                  }
              }) else {
            return false
        }

        if labels.count == 4,
           labels.allSatisfy({
               guard !$0.isEmpty,
                     $0.allSatisfy(\.isNumber),
                     let octet = Int($0) else {
                   return false
               }
               return (0...255).contains(octet)
           }) {
            return false
        }
        return true
    }
}

// MARK: - Helper Authorization Policy (pure, testable seam)

/// Pure authorization-policy decisions for the privileged helper. Lives in this file on
/// purpose: `HelperProtocol.swift` is the ONE source file compiled BOTH into the standalone
/// helper binary (`make build-helper` uses an explicit file list) AND into the VPNBypassCore
/// module, so the helper can enforce these decisions and the test target can exercise them
/// without duplicating logic or touching the helper build's file list.
enum HelperAuthPolicy {

    enum CallerAuthorization: Equatable, Sendable {
        case pinnedAuditToken
        case pinnedPIDFallback
    }

    struct VerifiedCallerContext: Equatable, Sendable {
        let authorization: CallerAuthorization
        let signingIdentifier: String
        let cdhash: Data
        let appBundleURL: URL?
    }

    static func canPerformSensitiveOpenConnectOperation(
        auditTokenPresent: Bool,
        cdhashMatched: Bool
    ) -> Bool {
        auditTokenPresent && cdhashMatched
    }

    /// The code-signing requirement the helper must enforce on an XPC caller, or `nil` when
    /// the caller MUST be rejected outright.
    ///
    /// FAIL-CLOSED: under ad-hoc signing the `identifier` predicate alone is forgeable by any
    /// local binary, so identifier-only is NOT a safe authorization. When the root-only cdhash
    /// pin is absent/malformed (`pinnedCDHash == nil`) this returns `nil` → the helper rejects
    /// the caller rather than accepting a forgeable identity. When the pin is present it binds
    /// to it — `identifier "<id>" and cdhash H"<pin>"` — which a forged binary cannot
    /// reproduce. The installer guarantees the pin (see HelperManager), so a correctly
    /// installed helper always has one and the real app is never rejected.
    static func requirementString(pinnedCDHash: String?, appSigningIdentifier: String) -> String? {
        guard let pin = pinnedCDHash else { return nil }
        return "identifier \"\(appSigningIdentifier)\" and cdhash H\"\(pin)\""
    }

    /// Validate raw pin-file contents into a canonical lowercase-hex cdhash, or `nil` if the
    /// content isn't a whole cdhash. `kSecCodeInfoUnique` is a 20-byte code-directory hash
    /// (40 hex chars); the SHA-256 form is 32 bytes (64 hex). A partial/truncated write
    /// (e.g. "ab") is even-length valid hex but is not a real cdhash, so treat it as "no
    /// valid pin" — under the fail-closed model the helper then rejects (and the readiness
    /// gate reinstalls to restore a good pin) rather than pinning an unsatisfiable value.
    static func validatedCDHash(fromRawPinFileContents raw: String?) -> String? {
        guard let raw = raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let isValidCDHash = (trimmed.count == 40 || trimmed.count == 64)
            && trimmed.allSatisfy { $0.isHexDigit }
        return isValidCDHash ? trimmed : nil
    }
}
