import Foundation

/// Fixed limits for the small JSON messages exchanged with the managed
/// OpenConnect helper.  These limits are part of the wire protocol: callers
/// may ask a test to use a smaller bound, but can never enlarge a production
/// bound.
enum OpenConnectIPC {
    static let maximumStartBytes = 8_192
    static let maximumStatusBytes = 65_536
    static let maximumLeaseStopBytes = 1_024
    static let maximumCredentialBytes = 4_096

    // Readable aliases for callers that do not need to depend on the wire
    // category names.
    static let maximumLeaseBytes = maximumLeaseStopBytes
    static let maximumStopBytes = maximumLeaseStopBytes

    static func checkedLimit(_ requested: Int?, fixed: Int) throws -> Int {
        guard let requested else { return fixed }
        guard requested > 0, requested <= fixed else {
            throw OpenConnectIPCError.invalidLimit
        }
        return requested
    }

    static func checkedData(_ data: Data, limit: Int) throws {
        guard data.count <= limit else {
            throw OpenConnectIPCError.payloadTooLarge(limit: limit, actual: data.count)
        }
    }

    static func validateCredential(_ data: Data) throws -> Data {
        guard !data.isEmpty else { throw OpenConnectIPCError.invalidCredential }
        try checkedData(data, limit: maximumCredentialBytes)
        guard !data.contains(where: { $0 == 0 || $0 == 10 || $0 == 13 }) else {
            throw OpenConnectIPCError.invalidCredential
        }
        // Credentials are deliberately treated as opaque bytes.  In
        // particular, do not turn them into a String just to validate them.
        return data
    }
}

enum OpenConnectIPCError: Error, Equatable, Sendable {
    case invalidLimit
    case payloadTooLarge(limit: Int, actual: Int)
    case invalidField(String)
    case invalidCredential
    case unconfirmedCertificatePin
    case malformedPayload
}

private enum OpenConnectIPCValidation {
    static let controls = CharacterSet.controlCharacters

    static func nonEmptyASCIIIdentifier(
        _ value: String,
        field: String,
        maximumBytes: Int
    ) throws {
        guard value.utf8.count >= 1, value.utf8.count <= maximumBytes,
              value.unicodeScalars.allSatisfy({
                  switch $0.value {
                  case 45, 48...57, 65...90, 95, 97...122: return true
                  default: return false
                  }
              }) else {
            throw OpenConnectIPCError.invalidField(field)
        }
    }

    static func username(_ value: String) throws {
        guard !value.isEmpty, value.utf8.count <= 256,
              value.rangeOfCharacter(from: controls) == nil else {
            throw OpenConnectIPCError.invalidField("username")
        }
    }

    static func optionalSessionID(_ value: String?, field: String = "sessionID") throws {
        if let value {
            try nonEmptyASCIIIdentifier(value, field: field, maximumBytes: 128)
        }
    }

    static func certificatePin(_ value: String?) throws {
        guard let value else { return }
        guard value.range(
            of: #"^pin-sha256:[A-Za-z0-9+/]{43}=$"#,
            options: .regularExpression
        ) != nil else {
            throw OpenConnectIPCError.invalidField("serverCertificatePin")
        }
    }

    static func endpoint(_ endpoint: String) throws -> String {
        guard !endpoint.isEmpty, endpoint.utf8.count <= 2_048,
              endpoint.rangeOfCharacter(from: controls) == nil,
              let percentDecoded = endpoint.removingPercentEncoding,
              percentDecoded.rangeOfCharacter(from: controls) == nil,
              let components = URLComponents(string: endpoint),
              components.scheme?.lowercased() == "https",
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil,
              let host = components.host,
              !host.isEmpty,
              host.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              host.rangeOfCharacter(from: controls) == nil else {
            throw OpenConnectIPCError.invalidField("endpoint")
        }
        if let port = components.port, !(1...65_535).contains(port) {
            throw OpenConnectIPCError.invalidField("endpoint")
        }
        guard components.percentEncodedPath.removingPercentEncoding != nil else {
            throw OpenConnectIPCError.invalidField("endpoint")
        }

        // Rebuild from parsed components so that the helper never receives
        // userinfo, a query/fragment, or a non-HTTPS spelling.  Lower-casing
        // the host and scheme gives all callers one canonical endpoint.
        var canonical = URLComponents()
        canonical.scheme = "https"
        canonical.host = host.lowercased()
        canonical.port = components.port
        canonical.percentEncodedPath = components.percentEncodedPath
        guard let url = canonical.url else {
            throw OpenConnectIPCError.invalidField("endpoint")
        }
        let result = url.absoluteString
        guard result.utf8.count <= 2_048 else {
            throw OpenConnectIPCError.invalidField("endpoint")
        }
        return result
    }

    static func ipv4(_ value: String, field: String) throws {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { throw OpenConnectIPCError.invalidField(field) }
        for part in parts {
            guard !part.isEmpty,
                  part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  (part.count == 1 || part.first != "0"),
                  let number = Int(part), number <= 255 else {
                throw OpenConnectIPCError.invalidField(field)
            }
        }
    }

    static func route(_ route: ManagedServerRouteSnapshot) throws {
        try ipv4(route.address, field: "serverPhysicalRoutes.address")

        guard !route.interface.isEmpty, route.interface.utf8.count <= 15,
              route.interface.unicodeScalars.allSatisfy({ $0.value < 128 }),
              route.interface.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              route.interface.rangeOfCharacter(from: controls) == nil,
              !route.interface.contains("/") ,
              !route.interface.lowercased().hasPrefix("utun") else {
            throw OpenConnectIPCError.invalidField("serverPhysicalRoutes.interface")
        }

        if route.gateway.hasPrefix("link#") {
            let suffix = route.gateway.dropFirst(5)
            guard !suffix.isEmpty,
                  suffix.allSatisfy({ $0.isASCII && $0.isNumber }),
                  UInt64(suffix).map({ $0 <= UInt64(UInt32.max) }) == true else {
                throw OpenConnectIPCError.invalidField("serverPhysicalRoutes.gateway")
            }
        } else {
            try ipv4(route.gateway, field: "serverPhysicalRoutes.gateway")
        }
    }

    static func statusMessage(_ value: String?) throws {
        guard let value else { return }
        var disallowedControls = CharacterSet.controlCharacters
        disallowedControls.remove(charactersIn: "\n")
        guard value.utf8.count <= 4_096,
              value.rangeOfCharacter(from: disallowedControls) == nil else {
            throw OpenConnectIPCError.invalidField("sanitizedMessage")
        }
    }
}

struct ManagedServerRouteSnapshot: Codable, Equatable, Sendable {
    private enum CodingKeys: String, CodingKey {
        case address, interface, gateway
    }
    let address: String
    let interface: String
    let gateway: String

    init(address: String, interface: String, gateway: String) {
        self.address = address
        self.interface = interface
        self.gateway = gateway
    }

    func validated() throws -> Self {
        try OpenConnectIPCValidation.route(self)
        return self
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            address: try container.decode(String.self, forKey: .address),
            interface: try container.decode(String.self, forKey: .interface),
            gateway: try container.decode(String.self, forKey: .gateway)
        )
        _ = try validated()
    }

    func encode(to encoder: Encoder) throws {
        _ = try validated()
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(address, forKey: .address)
        try container.encode(interface, forKey: .interface)
        try container.encode(gateway, forKey: .gateway)
    }
}

struct OpenConnectStartRequest: Codable, Equatable, Sendable {
    private enum CodingKeys: String, CodingKey {
        case sessionID, endpoint, username, compatibilityPreset, serverCertificatePin, serverPhysicalRoutes
    }
    let sessionID: String
    let endpoint: String
    let username: String
    let compatibilityPreset: OpenConnectCompatibilityPreset
    let serverCertificatePin: String?
    let serverPhysicalRoutes: [ManagedServerRouteSnapshot]

    init(
        sessionID: String,
        endpoint: String,
        username: String,
        compatibilityPreset: OpenConnectCompatibilityPreset,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot] = []
    ) {
        self.init(
            sessionID: sessionID,
            endpoint: endpoint,
            username: username,
            compatibilityPreset: compatibilityPreset,
            serverCertificatePin: nil,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    private init(
        sessionID: String,
        endpoint: String,
        username: String,
        compatibilityPreset: OpenConnectCompatibilityPreset,
        serverCertificatePin: String?,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot]
    ) {
        self.sessionID = sessionID
        self.endpoint = endpoint
        self.username = username
        self.compatibilityPreset = compatibilityPreset
        self.serverCertificatePin = serverCertificatePin
        self.serverPhysicalRoutes = serverPhysicalRoutes
    }

    init(
        sessionID: String,
        validatedProfile: ValidatedOpenConnectProfile,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot] = []
    ) {
        self.init(
            sessionID: sessionID,
            endpoint: validatedProfile.url.absoluteString,
            username: validatedProfile.username,
            compatibilityPreset: validatedProfile.compatibilityPreset,
            serverCertificatePin: validatedProfile.serverCertificatePin,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    init(
        validatedProfile: ValidatedOpenConnectProfile,
        sessionID: String,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot] = []
    ) {
        self.init(
            sessionID: sessionID,
            validatedProfile: validatedProfile,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    init(
        validatedProfile: ValidatedOpenConnectProfile,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot] = []
    ) {
        self.init(
            sessionID: validatedProfile.id.uuidString,
            validatedProfile: validatedProfile,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    func validated() throws -> Self {
        try OpenConnectIPCValidation.nonEmptyASCIIIdentifier(
            sessionID,
            field: "sessionID",
            maximumBytes: 128
        )
        let canonicalEndpoint = try OpenConnectIPCValidation.endpoint(endpoint)
        try OpenConnectIPCValidation.username(username)
        try OpenConnectIPCValidation.certificatePin(serverCertificatePin)
        guard (1...16).contains(serverPhysicalRoutes.count) else {
            throw OpenConnectIPCError.invalidField("serverPhysicalRoutes")
        }
        var addresses = Set<String>()
        for route in serverPhysicalRoutes {
            _ = try route.validated()
            guard addresses.insert(route.address).inserted else {
                throw OpenConnectIPCError.invalidField("serverPhysicalRoutes")
            }
        }
        return Self(
            sessionID: sessionID,
            endpoint: canonicalEndpoint,
            username: username,
            compatibilityPreset: compatibilityPreset,
            serverCertificatePin: serverCertificatePin,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    func encoded(maxBytes: Int? = nil) throws -> Data {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumStartBytes)
        let value = try validated()
        let data = try JSONEncoder().encode(value)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return data
    }

    static func decode(_ data: Data, maxBytes: Int? = nil) throws -> Self {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumStartBytes)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return try JSONDecoder().decode(Self.self, from: data).validated()
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let decoded = Self(
            sessionID: try container.decode(String.self, forKey: .sessionID),
            endpoint: try container.decode(String.self, forKey: .endpoint),
            username: try container.decode(String.self, forKey: .username),
            compatibilityPreset: try container.decode(OpenConnectCompatibilityPreset.self, forKey: .compatibilityPreset),
            serverCertificatePin: try container.decodeIfPresent(String.self, forKey: .serverCertificatePin),
            serverPhysicalRoutes: try container.decode([ManagedServerRouteSnapshot].self, forKey: .serverPhysicalRoutes)
        )
        self = try decoded.validated()
    }

    func encode(to encoder: Encoder) throws {
        let value = try validated()
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(value.sessionID, forKey: .sessionID)
        try container.encode(value.endpoint, forKey: .endpoint)
        try container.encode(value.username, forKey: .username)
        try container.encode(value.compatibilityPreset, forKey: .compatibilityPreset)
        try container.encodeIfPresent(value.serverCertificatePin, forKey: .serverCertificatePin)
        try container.encode(value.serverPhysicalRoutes, forKey: .serverPhysicalRoutes)
    }

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.sessionID == rhs.sessionID &&
            lhs.endpoint == rhs.endpoint &&
            lhs.username == rhs.username &&
            lhs.compatibilityPreset == rhs.compatibilityPreset &&
            lhs.serverCertificatePin == rhs.serverCertificatePin &&
            lhs.serverPhysicalRoutes == rhs.serverPhysicalRoutes
    }
}

/// A command-launch capability that cannot be produced by decoding a wire
/// request.  The public constructor only accepts a profile that has already
/// passed `OpenConnectProfile.validated()`.  Helper-side caller authorization
/// can create one from an authenticated wire request through the internal
/// `init(authorizedRequest:)` initializer; keeping that initializer internal
/// makes the authorization step explicit at the process-service boundary
/// without pretending that a Codable payload authenticates itself.
struct OpenConnectAuthenticatedStartRequest: Sendable {
    let wireRequest: OpenConnectStartRequest

    init(
        sessionID: String,
        validatedProfile: ValidatedOpenConnectProfile,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot] = []
    ) {
        self.wireRequest = OpenConnectStartRequest(
            sessionID: sessionID,
            validatedProfile: validatedProfile,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    init(
        validatedProfile: ValidatedOpenConnectProfile,
        sessionID: String,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot] = []
    ) {
        self.init(
            sessionID: sessionID,
            validatedProfile: validatedProfile,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    init(
        validatedProfile: ValidatedOpenConnectProfile,
        serverPhysicalRoutes: [ManagedServerRouteSnapshot] = []
    ) {
        self.init(
            sessionID: validatedProfile.id.uuidString,
            validatedProfile: validatedProfile,
            serverPhysicalRoutes: serverPhysicalRoutes
        )
    }

    /// Internal on purpose: only the authenticated Helper process-service
    /// boundary should call this for a request received over IPC.
    init(authorizedRequest request: OpenConnectStartRequest) throws {
        self.wireRequest = try request.validated()
    }
}

/// Future Task 8 caller-authentication implementations return this capability
/// only after checking the XPC audit token and pinned cdhash.  A decoded
/// `OpenConnectStartRequest` remains data, not authority.
protocol OpenConnectStartRequestAuthorizing: Sendable {
    func authorize(_ request: OpenConnectStartRequest) throws -> OpenConnectAuthenticatedStartRequest
}

enum ManagedOpenConnectPhase: String, Codable, Equatable, Sendable {
    case starting
    case cstpConnected
    case stopping
    case stopped
    case failed
}

struct ManagedOpenConnectStatus: Codable, Equatable, Sendable {
    private enum CodingKeys: String, CodingKey {
        case sessionID, phase, pid, tunnelAddress, sanitizedMessage, failure
    }
    let sessionID: String?
    let phase: ManagedOpenConnectPhase
    let pid: Int32?
    let tunnelAddress: String?
    let sanitizedMessage: String?
    let failure: OpenConnectFailure?

    init(
        sessionID: String? = nil,
        phase: ManagedOpenConnectPhase,
        pid: Int32? = nil,
        tunnelAddress: String? = nil,
        sanitizedMessage: String? = nil,
        failure: OpenConnectFailure? = nil
    ) {
        self.sessionID = sessionID
        self.phase = phase
        self.pid = pid
        self.tunnelAddress = tunnelAddress
        self.sanitizedMessage = sanitizedMessage
        self.failure = failure
    }

    func validated() throws -> Self {
        try OpenConnectIPCValidation.optionalSessionID(sessionID)
        if let pid { guard pid > 0 else { throw OpenConnectIPCError.invalidField("pid") } }
        if let tunnelAddress {
            try OpenConnectIPCValidation.ipv4(tunnelAddress, field: "tunnelAddress")
        }
        try OpenConnectIPCValidation.statusMessage(sanitizedMessage)
        if phase == .failed {
            guard failure != nil else { throw OpenConnectIPCError.invalidField("failure") }
        } else if failure != nil {
            throw OpenConnectIPCError.invalidField("failure")
        }
        return self
    }

    func encoded(maxBytes: Int? = nil) throws -> Data {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumStatusBytes)
        let value = try validated()
        let data = try JSONEncoder().encode(value)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return data
    }

    static func decode(_ data: Data, maxBytes: Int? = nil) throws -> Self {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumStatusBytes)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return try JSONDecoder().decode(Self.self, from: data).validated()
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            sessionID: try container.decodeIfPresent(String.self, forKey: .sessionID),
            phase: try container.decode(ManagedOpenConnectPhase.self, forKey: .phase),
            pid: try container.decodeIfPresent(Int32.self, forKey: .pid),
            tunnelAddress: try container.decodeIfPresent(String.self, forKey: .tunnelAddress),
            sanitizedMessage: try container.decodeIfPresent(String.self, forKey: .sanitizedMessage),
            failure: try container.decodeIfPresent(OpenConnectFailure.self, forKey: .failure)
        )
        _ = try validated()
    }

    func encode(to encoder: Encoder) throws {
        _ = try validated()
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(sessionID, forKey: .sessionID)
        try container.encode(phase, forKey: .phase)
        try container.encodeIfPresent(pid, forKey: .pid)
        try container.encodeIfPresent(tunnelAddress, forKey: .tunnelAddress)
        try container.encodeIfPresent(sanitizedMessage, forKey: .sanitizedMessage)
        try container.encodeIfPresent(failure, forKey: .failure)
    }
}

struct OpenConnectStatusRequest: Codable, Equatable, Sendable {
    private enum CodingKeys: String, CodingKey {
        case sessionID
    }
    let sessionID: String?

    init(sessionID: String? = nil) {
        self.sessionID = sessionID
    }

    func validated() throws -> Self {
        try OpenConnectIPCValidation.optionalSessionID(sessionID)
        return self
    }

    func encoded(maxBytes: Int? = nil) throws -> Data {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumLeaseStopBytes)
        let value = try validated()
        let data = try JSONEncoder().encode(value)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return data
    }

    static func decode(_ data: Data, maxBytes: Int? = nil) throws -> Self {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumLeaseStopBytes)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return try JSONDecoder().decode(Self.self, from: data).validated()
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(sessionID: try container.decodeIfPresent(String.self, forKey: .sessionID))
        _ = try validated()
    }

    func encode(to encoder: Encoder) throws {
        _ = try validated()
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(sessionID, forKey: .sessionID)
    }
}

struct OpenConnectLeaseRequest: Codable, Equatable, Sendable {
    private enum CodingKeys: String, CodingKey {
        case sessionID, generation
    }
    let sessionID: String
    let generation: UInt64

    init(sessionID: String, generation: UInt64) {
        self.sessionID = sessionID
        self.generation = generation
    }

    func validated() throws -> Self {
        try OpenConnectIPCValidation.nonEmptyASCIIIdentifier(sessionID, field: "sessionID", maximumBytes: 128)
        guard generation > 0 else { throw OpenConnectIPCError.invalidField("generation") }
        return self
    }

    func encoded(maxBytes: Int? = nil) throws -> Data {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumLeaseStopBytes)
        let value = try validated()
        let data = try JSONEncoder().encode(value)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return data
    }

    static func decode(_ data: Data, maxBytes: Int? = nil) throws -> Self {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumLeaseStopBytes)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return try JSONDecoder().decode(Self.self, from: data).validated()
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            sessionID: try container.decode(String.self, forKey: .sessionID),
            generation: try container.decode(UInt64.self, forKey: .generation)
        )
        _ = try validated()
    }

    func encode(to encoder: Encoder) throws {
        _ = try validated()
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(sessionID, forKey: .sessionID)
        try container.encode(generation, forKey: .generation)
    }
}

enum OpenConnectStopReason: String, Codable, Equatable, Sendable {
    case user
    case appTermination
    case supersededAttempt
    case leaseExpired
    case helperRecovery
}

struct OpenConnectStopRequest: Codable, Equatable, Sendable {
    private enum CodingKeys: String, CodingKey {
        case sessionID, reason
    }
    let sessionID: String
    let reason: OpenConnectStopReason

    init(sessionID: String, reason: OpenConnectStopReason) {
        self.sessionID = sessionID
        self.reason = reason
    }

    func validated() throws -> Self {
        try OpenConnectIPCValidation.nonEmptyASCIIIdentifier(sessionID, field: "sessionID", maximumBytes: 128)
        return self
    }

    func encoded(maxBytes: Int? = nil) throws -> Data {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumLeaseStopBytes)
        let value = try validated()
        let data = try JSONEncoder().encode(value)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return data
    }

    static func decode(_ data: Data, maxBytes: Int? = nil) throws -> Self {
        let bound = try OpenConnectIPC.checkedLimit(maxBytes, fixed: OpenConnectIPC.maximumLeaseStopBytes)
        try OpenConnectIPC.checkedData(data, limit: bound)
        return try JSONDecoder().decode(Self.self, from: data).validated()
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            sessionID: try container.decode(String.self, forKey: .sessionID),
            reason: try container.decode(OpenConnectStopReason.self, forKey: .reason)
        )
        _ = try validated()
    }

    func encode(to encoder: Encoder) throws {
        _ = try validated()
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(sessionID, forKey: .sessionID)
        try container.encode(reason, forKey: .reason)
    }
}
