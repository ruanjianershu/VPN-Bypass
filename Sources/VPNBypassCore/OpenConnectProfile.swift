import Foundation

enum OpenConnectCompatibilityPreset: String, Codable, CaseIterable, Sendable {
    case ciscoSecureClient5Mac

    var userAgent: String {
        "Cisco AnyConnect VPN Agent for Mac OS X 5.0.01242"
    }

    var osIdentity: String {
        "mac-intel"
    }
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
    var id: UUID
    var displayName: String
    var serverURL: String
    var username: String
    var compatibilityPreset: OpenConnectCompatibilityPreset
    var serverCertificatePin: String?
    var confirmedServerCertificatePin: String?
    var autoConnectAtLogin: Bool
    var autoReconnect: Bool
    var enabled: Bool

    init(
        id: UUID = UUID(),
        displayName: String = "Managed VPN",
        serverURL: String = "",
        username: String = "",
        compatibilityPreset: OpenConnectCompatibilityPreset = .ciscoSecureClient5Mac,
        serverCertificatePin: String? = nil,
        confirmedServerCertificatePin: String? = nil,
        autoConnectAtLogin: Bool = true,
        autoReconnect: Bool = true,
        enabled: Bool = false
    ) {
        self.id = id
        self.displayName = displayName
        self.serverURL = serverURL
        self.username = username
        self.compatibilityPreset = compatibilityPreset
        self.serverCertificatePin = serverCertificatePin
        self.confirmedServerCertificatePin = confirmedServerCertificatePin
        self.autoConnectAtLogin = autoConnectAtLogin
        self.autoReconnect = autoReconnect
        self.enabled = enabled
    }

    func validated() throws -> ValidatedOpenConnectProfile {
        let controls = CharacterSet.controlCharacters

        guard !serverURL.isEmpty, serverURL.utf8.count <= 2_048 else {
            throw OpenConnectProfileError.invalidURL
        }
        guard serverURL.rangeOfCharacter(from: controls) == nil else {
            throw OpenConnectProfileError.invalidEndpointCharacters
        }
        guard let components = URLComponents(string: serverURL),
              components.url != nil else {
            throw OpenConnectProfileError.invalidURL
        }
        guard components.scheme != nil else {
            throw OpenConnectProfileError.invalidURL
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
        guard let decodedPath = components.percentEncodedPath.removingPercentEncoding,
              decodedPath.rangeOfCharacter(from: controls) == nil else {
            throw OpenConnectProfileError.invalidEndpointCharacters
        }
        guard let host = components.host,
              !host.isEmpty,
              host.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              host.rangeOfCharacter(from: controls) == nil else {
            throw OpenConnectProfileError.invalidHost
        }
        if let port = components.port, !(1...65_535).contains(port) {
            throw OpenConnectProfileError.invalidURL
        }
        guard !displayName.isEmpty,
              displayName.utf8.count <= 128,
              displayName.rangeOfCharacter(from: controls) == nil else {
            throw OpenConnectProfileError.invalidDisplayName
        }
        guard !username.isEmpty,
              username.utf8.count <= 256,
              username.rangeOfCharacter(from: controls) == nil else {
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

        var canonical = URLComponents()
        canonical.scheme = "https"
        canonical.host = host
        canonical.port = components.port
        canonical.percentEncodedPath = components.percentEncodedPath
        guard let canonicalURL = canonical.url else {
            throw OpenConnectProfileError.invalidURL
        }

        return ValidatedOpenConnectProfile(
            id: id,
            displayName: displayName,
            url: canonicalURL,
            username: username,
            compatibilityPreset: compatibilityPreset,
            serverCertificatePin: serverCertificatePin
        )
    }

    mutating func confirmCurrentCertificatePin() {
        confirmedServerCertificatePin = serverCertificatePin
    }
}
