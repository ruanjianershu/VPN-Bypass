import Foundation

enum OpenConnectCommandPolicyError: Error, Equatable, Sendable {
    case invalidRuntimeRoot
    case invalidRequest
}

struct OpenConnectCommand: Equatable, Sendable {
    let executable: URL
    let arguments: [String]
    let environment: [String: String]
    let workingDirectory: URL
}

enum OpenConnectCommandPolicy {
    static let sessionDirectory = "/var/run/vpn-bypass-openconnect"
    static let fixedPATH = "/usr/bin:/bin:/usr/sbin:/sbin"

    /// Builds only from the validated/canonical request fields.  The managed
    /// app should obtain requests through
    /// `OpenConnectStartRequest(validatedProfile:serverPhysicalRoutes:)`; the
    /// helper's authenticated caller boundary is added by the process-service
    /// layer, not by accepting arbitrary command-line input here.  A pinned
    /// request decoded from wire is therefore only valid at this boundary
    /// after Task 8 caller authentication has succeeded.
    static func build(
        request: OpenConnectStartRequest,
        runtimeRoot: String
    ) throws -> OpenConnectCommand {
        let validatedRequest: OpenConnectStartRequest
        do {
            validatedRequest = try request.validated()
        } catch {
            throw OpenConnectCommandPolicyError.invalidRequest
        }
        let root = try validatedRuntimeRoot(runtimeRoot)
        let caFile = root.appendingPathComponent("etc/ca-bundle.pem")
        let script = root.appendingPathComponent("libexec/vpn-bypass-vpnc-adapter")
        let executable = root.appendingPathComponent("bin/openconnect")

        var arguments = [
            "--protocol=anyconnect",
            "--non-inter",
            "--user=\(validatedRequest.username)",
            "--passwd-on-stdin",
            "--useragent=\(validatedRequest.compatibilityPreset.userAgent)",
            "--os=\(validatedRequest.compatibilityPreset.osIdentity)",
            "--cafile=\(caFile.path)",
        ]
        if let pin = validatedRequest.serverCertificatePin {
            arguments.append("--servercert=\(pin)")
        }
        arguments.append("--script=\(script.path)")
        arguments.append(validatedRequest.endpoint)

        // Every environment value is a literal allow-list entry.  Nothing is
        // copied from ProcessInfo.processInfo.environment, so DYLD/LD/proxy
        // and credential variables cannot leak into the privileged process.
        let environment = [
            "PATH": fixedPATH,
            "HOME": "/var/empty",
            "LC_ALL": "C",
            "LANG": "C",
            "VPNBYPASS_SESSION_DIR": sessionDirectory,
            "SSL_CERT_FILE": caFile.path,
        ]
        return OpenConnectCommand(
            executable: executable,
            arguments: arguments,
            environment: environment,
            workingDirectory: URL(fileURLWithPath: sessionDirectory, isDirectory: true)
        )
    }

    private static func validatedRuntimeRoot(_ value: String) throws -> URL {
        guard !value.isEmpty,
              value.utf8.first == 47,
              value.rangeOfCharacter(from: .controlCharacters) == nil else {
            throw OpenConnectCommandPolicyError.invalidRuntimeRoot
        }

        // Reject traversal before URL normalisation.  A canonical absolute
        // path is derived only after each lexical component has been checked.
        let components = value.split(separator: "/", omittingEmptySubsequences: true)
        guard !components.contains(where: { $0 == ".." || $0 == "." }) else {
            throw OpenConnectCommandPolicyError.invalidRuntimeRoot
        }
        let url = URL(fileURLWithPath: value, isDirectory: true).standardizedFileURL
        guard url.path.hasPrefix("/"), url.path == value || value.hasSuffix("/") && url.path + "/" == value else {
            throw OpenConnectCommandPolicyError.invalidRuntimeRoot
        }
        return url
    }
}
