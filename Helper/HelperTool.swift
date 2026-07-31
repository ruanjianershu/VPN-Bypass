// HelperTool.swift
// Privileged helper tool implementation that runs as root.

import Foundation
import Security

// MARK: - XPC Listener Delegate

class HelperToolDelegate: NSObject, NSXPCListenerDelegate {

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        // Verify the connecting process is the real VPN Bypass app (by kernel audit token — race-free)
        // and retain the result for per-method privilege decisions.
        guard let callerContext = verifiedCallerContext(newConnection) else {
            return false
        }

        newConnection.exportedInterface = HelperProtocolXPCInterface.makeInterface()
        newConnection.exportedObject = HelperTool(context: callerContext)

        newConnection.invalidationHandler = {
            // Connection was invalidated
        }

        newConnection.interruptionHandler = {
            // Connection was interrupted
        }

        newConnection.resume()
        return true
    }

    /// Verify the calling process is the real VPN Bypass app.
    ///
    /// Prefer the connection's kernel-issued AUDIT TOKEN (`kSecGuestAttributeAudit`): it names the
    /// exact process on the other end and cannot be reused mid-connection. Validating by PID
    /// instead is subject to a PID-reuse race — a local process can grab the app's recycled PID in
    /// the window between exit and this check, so the helper's "who is PID X?" question is answered
    /// by the wrong process, satisfying even the pinned cdhash. The audit token closes that race.
    ///
    /// Anti-brick: if no usable audit token is present (it always is on a live XPC connection) we
    /// fall back to the previous PID check, so a missing/removed private API can never lock out the
    /// real app. See Helper/NSXPCConnection+AuditToken.h.
    private func verifiedCallerContext(_ connection: NSXPCConnection) -> HelperAuthPolicy.VerifiedCallerContext? {
        var token = connection.auditToken
        let tokenIsZero = withUnsafeBytes(of: token) { $0.allSatisfy { $0 == 0 } }
        if !tokenIsZero {
            let tokenData = Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)
            return verifyCallerCode(
                attribute: kSecGuestAttributeAudit,
                value: tokenData as CFData,
                authorization: .pinnedAuditToken
            )
        }
        return verifyCallerCode(
            attribute: kSecGuestAttributePid,
            value: connection.processIdentifier as CFNumber,
            authorization: .pinnedPIDFallback
        )
    }

    /// Build the caller's `SecCode` from a guest attribute (audit token or PID) and check it against
    /// our authorization requirement. Under ad-hoc signing the signing identifier alone is forgeable
    /// by any local binary (`codesign -s - -i com.geiserx.vpn-bypass /tmp/evil`), so identifier-only
    /// is NOT sufficient — HelperAuthPolicy binds the requirement to the root-only pinned cdhash,
    /// which a forged binary cannot reproduce.
    ///
    /// FAIL-CLOSED (1.8.0): when the pin is absent/malformed, `HelperAuthPolicy.requirementString`
    /// returns nil and we REJECT the caller rather than falling back to the forgeable identifier-only
    /// requirement. Anti-brick invariant: this cannot lock out the real app because the installer
    /// GUARANTEES a matching pin at install time and the readiness gate self-heals a missing/stale
    /// pin by reinstalling (see HelperManager). A correctly installed helper always has a matching
    /// pin, so only forged/unauthorized callers are rejected.
    private func verifyCallerCode(
        attribute: CFString,
        value: CFTypeRef,
        authorization: HelperAuthPolicy.CallerAuthorization
    ) -> HelperAuthPolicy.VerifiedCallerContext? {
        var code: SecCode?
        let attrs = [attribute: value] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess,
              let callerCode = code else {
            return nil
        }

        // No valid pin ⇒ reject (fail-closed). Never fall back to identifier-only.
        guard let requirementString = HelperAuthPolicy.requirementString(
            pinnedCDHash: Self.readPinnedCDHash(),
            appSigningIdentifier: HelperConstants.appSigningIdentifier
        ) else {
            return nil
        }

        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(requirementString as CFString, [], &requirement) == errSecSuccess,
              let req = requirement else {
            return nil
        }

        guard SecCodeCheckValidity(callerCode, [], req) == errSecSuccess,
              let identity = signingIdentity(for: callerCode) else {
            return nil
        }

        var staticCode: SecStaticCode?
        let appBundleURL: URL?
        if SecCodeCopyStaticCode(callerCode, [], &staticCode) == errSecSuccess,
           let staticCode {
            var pathRef: CFURL?
            if SecCodeCopyPath(staticCode, [], &pathRef) == errSecSuccess,
               let pathRef {
                appBundleURL = containingAppBundle(URL(fileURLWithPath: (pathRef as URL).path))
            } else {
                appBundleURL = nil
            }
        } else {
            appBundleURL = nil
        }

        return HelperAuthPolicy.VerifiedCallerContext(
            authorization: authorization,
            signingIdentifier: identity.identifier,
            cdhash: identity.cdhash,
            appBundleURL: authorization == .pinnedAuditToken ? appBundleURL : nil
        )
    }

    private struct SigningIdentity {
        let identifier: String
        let cdhash: Data
    }

    private func signingIdentity(for code: SecCode) -> SigningIdentity? {
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let staticCode else { return nil }
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, [], &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any],
              let identifier = info[kSecCodeInfoIdentifier as String] as? String,
              let cdhash = info[kSecCodeInfoUnique as String] as? Data,
              !identifier.isEmpty,
              !cdhash.isEmpty else { return nil }
        return SigningIdentity(identifier: identifier, cdhash: cdhash)
    }

    private func containingAppBundle(_ executableURL: URL) -> URL? {
        var candidate = executableURL.standardizedFileURL
        while candidate.path != "/" {
            if candidate.pathExtension == "app" { return candidate }
            candidate.deleteLastPathComponent()
        }
        return nil
    }

    /// The pinned app cdhash (lowercase hex) if the root-only pin file holds a well-formed
    /// value, else nil. Validation is delegated to the shared, testable
    /// `HelperAuthPolicy.validatedCDHash` so the helper and the tests agree on exactly what
    /// counts as a valid pin (a whole 40- or 64-hex cdhash). Read fresh each call so a
    /// rewritten pin (app update) takes effect without restarting the helper. A nil result
    /// makes `verifyCallerCode` fail-closed (reject); because the installer and readiness
    /// gate guarantee a valid pin for the real app, nil means "no authorized caller present",
    /// not "brick the real app".
    private static func readPinnedCDHash() -> String? {
        guard let data = FileManager.default.contents(atPath: HelperConstants.cdhashPinPath),
              let raw = String(data: data, encoding: .utf8) else { return nil }
        return HelperAuthPolicy.validatedCDHash(fromRawPinFileContents: raw)
    }
}

// MARK: - Helper Tool Implementation

class HelperTool: NSObject, HelperProtocol {
    private let callerContext: HelperAuthPolicy.VerifiedCallerContext

    init(context: HelperAuthPolicy.VerifiedCallerContext) {
        self.callerContext = context
        super.init()
    }

    private static let suffixRouteLock = NSLock()
    private static var suffixOwnedRoutes: [String: SuffixRouteOwner] = [:]
    
    // MARK: - Route Management
    
    func addRoute(destination: String, gateway: String, isNetwork: Bool, withReply reply: @escaping (Bool, String?) -> Void) {
        // Validate inputs
        guard isValidDestination(destination), isValidGateway(gateway) else {
            reply(false, "Invalid destination or gateway format")
            return
        }

        let result = withGenericRouteMutation(destination: destination) {
            // First try to delete existing route (ignore result)
            _ = executeRoute(args: ["-n", "delete", destination])
            return executeRoute(args: buildRouteAddArgs(destination: destination, gateway: gateway, isNetwork: isNetwork))
        }
        reply(result.success, result.error)
    }

    func prepareSuffixRoute(destination: String, gateway: String, ownerToken: String, withReply reply: @escaping (Int, String?) -> Void) {
        guard isValidIP(destination), isValidGateway(gateway), isValidSuffixOwnerToken(ownerToken) else {
            reply(SuffixRoutePreparation.conflict.rawValue, "Invalid suffix route request")
            return
        }
        Self.suffixRouteLock.lock()
        defer { Self.suffixRouteLock.unlock() }
        let current = exactHostRouteGateway(destination: destination, desiredGateway: gateway)
        if let preparation = SuffixRouteOwnership.prepareDisposition(
            owner: Self.suffixOwnedRoutes[destination],
            currentGateway: current,
            desiredGateway: gateway,
            ownerToken: ownerToken
        ) {
            reply(preparation.rawValue, preparation == .conflict ? "Existing suffix route has a different owner or gateway" : nil)
            return
        }
        Self.suffixOwnedRoutes[destination] = nil
        let add = executeRoute(args: buildRouteAddArgs(destination: destination, gateway: gateway, isNetwork: false))
        if add.success {
            Self.suffixOwnedRoutes[destination] = SuffixRouteOwner(gateway: gateway, ownerToken: ownerToken)
            reply(SuffixRoutePreparation.owned.rawValue, nil)
            return
        }
        if let existing = exactHostRouteGateway(destination: destination, desiredGateway: gateway),
           SuffixRouteOwnership.afterAddFailure(existingGateway: existing, desiredGateway: gateway) == .borrowed {
            reply(SuffixRoutePreparation.borrowed.rawValue, nil)
        } else {
            reply(SuffixRoutePreparation.conflict.rawValue, add.error)
        }
    }

    func releaseSuffixRoute(destination: String, gateway: String, ownerToken: String, withReply reply: @escaping (Bool, String?) -> Void) {
        guard isValidIP(destination), isValidGateway(gateway), isValidSuffixOwnerToken(ownerToken) else {
            reply(false, "Invalid suffix route release")
            return
        }
        Self.suffixRouteLock.lock()
        defer { Self.suffixRouteLock.unlock() }
        guard let owned = Self.suffixOwnedRoutes[destination], owned.gateway == gateway, owned.ownerToken == ownerToken else {
            reply(true, nil)
            return
        }
        let current = exactHostRouteGateway(destination: destination, desiredGateway: gateway)
        guard SuffixRouteOwnership.canRelease(owner: owned, expectedGateway: gateway, expectedOwnerToken: ownerToken, currentGateway: current) else {
            Self.suffixOwnedRoutes[destination] = nil
            reply(true, nil)
            return
        }
        let result = executeRoute(args: buildSuffixRouteDeleteArgs(destination: destination, gateway: gateway))
        if result.success { Self.suffixOwnedRoutes[destination] = nil }
        reply(result.success, result.error)
    }
    
    func removeRoute(destination: String, withReply reply: @escaping (Bool, String?) -> Void) {
        guard isValidDestination(destination) else {
            reply(false, "Invalid destination format")
            return
        }
        
        let result = withGenericRouteMutation(destination: destination) {
            executeRoute(args: ["-n", "delete", destination])
        }
        reply(result.success, result.error)
    }
    
    // MARK: - Batch Route Management (for startup/stop performance)
    
    func addRoutesBatch(routes: [[String: Any]], withReply reply: @escaping (Int, Int, [String], String?) -> Void) {
        var successCount = 0
        var failureCount = 0
        var failedDestinations: [String] = []
        var lastError: String?

        for route in routes {
            guard let destination = route["destination"] as? String,
                  let gateway = route["gateway"] as? String else {
                failureCount += 1
                continue
            }

            let isNetwork = route["isNetwork"] as? Bool ?? false

            // Validate inputs
            guard isValidDestination(destination), isValidGateway(gateway) else {
                failureCount += 1
                failedDestinations.append(destination)
                continue
            }

            let result = withGenericRouteMutation(destination: destination) {
                // First try to delete existing route (ignore result)
                _ = executeRoute(args: ["-n", "delete", destination])
                return executeRoute(args: buildRouteAddArgs(destination: destination, gateway: gateway, isNetwork: isNetwork))
            }
            if result.success {
                successCount += 1
            } else {
                failureCount += 1
                failedDestinations.append(destination)
                lastError = result.error
            }
        }

        reply(successCount, failureCount, failedDestinations, lastError)
    }

    func removeRoutesBatch(destinations: [String], withReply reply: @escaping (Int, Int, [String], String?) -> Void) {
        var successCount = 0
        var failureCount = 0
        var failedDestinations: [String] = []
        var lastError: String?

        for destination in destinations {
            guard isValidDestination(destination) else {
                failureCount += 1
                failedDestinations.append(destination)
                continue
            }

            let result = withGenericRouteMutation(destination: destination) {
                executeRoute(args: ["-n", "delete", destination])
            }
            if result.success {
                successCount += 1
            } else {
                failureCount += 1
                failedDestinations.append(destination)
                lastError = result.error
            }
        }

        reply(successCount, failureCount, failedDestinations, lastError)
    }
    
    private func executeRoute(args: [String]) -> (success: Bool, error: String?) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/sbin/route")
        process.arguments = args
        
        let errorPipe = Pipe()
        process.standardOutput = FileHandle.nullDevice
        process.standardError = errorPipe
        
        do {
            try process.run()
            process.waitUntilExit()
            
            if process.terminationStatus == 0 {
                return (true, nil)
            } else {
                let errorData = errorPipe.fileHandleForReading.readDataToEndOfFile()
                let errorString = String(data: errorData, encoding: .utf8) ?? "Unknown error"
                return (false, errorString.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        } catch {
            return (false, error.localizedDescription)
        }
    }

    private func withGenericRouteMutation<T>(destination: String, _ body: () -> T) -> T {
        Self.suffixRouteLock.lock()
        defer { Self.suffixRouteLock.unlock() }
        Self.suffixOwnedRoutes[destination] = SuffixRouteOwnership.ownerAfterGenericMutation(
            Self.suffixOwnedRoutes[destination]
        )
        return body()
    }

    private func exactHostRouteGateway(destination: String, desiredGateway: String) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/sbin/route")
        process.arguments = ["-n", "get", "-host", destination]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
            guard process.terminationStatus == 0,
                  let text = String(data: output.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) else { return nil }
            return SuffixRouteOwnership.exactGateway(
                destination: destination,
                desiredGateway: desiredGateway,
                routeGetOutput: text
            )
        } catch {
            return nil
        }
    }
    
    // MARK: - Hosts File Management
    
    func updateHostsFile(entries: [[String: String]], withReply reply: @escaping (Bool, String?) -> Void) {
        let hostsPath = "/etc/hosts"
        
        // Read current hosts file
        guard let currentContent = try? String(contentsOfFile: hostsPath, encoding: .utf8) else {
            reply(false, "Could not read /etc/hosts")
            return
        }
        
        // Remove existing VPN-BYPASS section
        var lines = currentContent.components(separatedBy: "\n")
        var inSection = false
        lines = lines.filter { line in
            if line.contains(HelperConstants.hostMarkerStart) {
                inSection = true
                return false
            }
            if line.contains(HelperConstants.hostMarkerEnd) {
                inSection = false
                return false
            }
            return !inSection
        }
        
        // Remove trailing empty lines
        while lines.last?.isEmpty == true {
            lines.removeLast()
        }
        
        // Collect domains already managed by other tools (outside our block)
        let externalDomains: Set<String> = Set(lines.flatMap { line -> [String] in
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { return [] }
            var fields = trimmed.split(whereSeparator: { $0.isWhitespace })
            guard fields.count >= 2 else { return [] }
            fields.removeFirst() // drop IP
            if let commentIdx = fields.firstIndex(where: { $0.hasPrefix("#") }) {
                fields = Array(fields[..<commentIdx])
            }
            return fields.map { String($0).lowercased() }
        })

        // Add new section if we have entries (skip domains managed by other tools)
        if !entries.isEmpty {
            var managedEntries: [String] = []
            for entry in entries {
                if let domain = entry["domain"], let ip = entry["ip"] {
                    if isValidIP(ip) && isValidDomain(domain) {
                        if externalDomains.contains(domain.lowercased()) {
                            continue
                        }
                        managedEntries.append("\(ip) \(domain)")
                    }
                }
            }
            if !managedEntries.isEmpty {
                lines.append("")
                lines.append(HelperConstants.hostMarkerStart)
                lines.append(contentsOf: managedEntries)
                lines.append(HelperConstants.hostMarkerEnd)
            }
        }
        
        // Write back
        let newContent = lines.joined(separator: "\n") + "\n"
        
        do {
            try newContent.write(toFile: hostsPath, atomically: true, encoding: .utf8)
            reply(true, nil)
        } catch {
            reply(false, "Failed to write hosts file: \(error.localizedDescription)")
        }
    }
    
    func flushDNSCache(withReply reply: @escaping (Bool) -> Void) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/dscacheutil")
        process.arguments = ["-flushcache"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        
        do {
            try process.run()
            process.waitUntilExit()
            
            // Also run killall -HUP mDNSResponder for good measure
            let mdnsProcess = Process()
            mdnsProcess.executableURL = URL(fileURLWithPath: "/usr/bin/killall")
            mdnsProcess.arguments = ["-HUP", "mDNSResponder"]
            mdnsProcess.standardOutput = FileHandle.nullDevice
            mdnsProcess.standardError = FileHandle.nullDevice
            try? mdnsProcess.run()
            mdnsProcess.waitUntilExit()
            
            reply(true)
        } catch {
            reply(false)
        }
    }

    // MARK: - Scoped Resolver Management

    func syncResolverFiles(
        suffixes: [String],
        port: Int,
        withReply reply: @escaping (Bool, String?) -> Void
    ) {
        guard ResolverFilePolicy.isAllowedPort(port),
              suffixes.count <= 512,
              suffixes.allSatisfy(ResolverFilePolicy.isValidSuffix) else {
            reply(false, "Invalid resolver suffix or port")
            return
        }

        let desired = Set(suffixes)
        let directory = "/etc/resolver"
        let fileManager = FileManager.default
        let content = """
        \(HelperConstants.resolverMarker)
        nameserver 127.0.0.1
        port \(port)
        timeout 1

        """

        do {
            if !fileManager.fileExists(atPath: directory) {
                if desired.isEmpty {
                    reply(true, nil)
                    return
                }
                try fileManager.createDirectory(
                    atPath: directory,
                    withIntermediateDirectories: true,
                    attributes: [
                        .posixPermissions: 0o755,
                        .ownerAccountID: 0,
                        .groupOwnerAccountID: 0
                    ]
                )
            }

            let filenames = try fileManager.contentsOfDirectory(atPath: directory)
            var existing: [String: String] = [:]
            var regularFiles: Set<String> = []
            for filename in filenames {
                guard ResolverFilePolicy.isValidSuffix(filename) else { continue }
                let path = (directory as NSString).appendingPathComponent(filename)
                let attributes = try? fileManager.attributesOfItem(atPath: path)
                guard attributes?[.type] as? FileAttributeType == .typeRegular,
                      let current = try? String(contentsOfFile: path, encoding: .utf8) else {
                    continue
                }
                regularFiles.insert(filename)
                existing[filename] = current
            }

            // Never replace another tool's resolver file. Report the collision
            // before mutating anything so the operation is all-or-nothing.
            for suffix in desired {
                if regularFiles.contains(suffix),
                   let current = existing[suffix],
                   current != content,
                   !current.hasPrefix(HelperConstants.resolverMarker + "\n") {
                    reply(false, "Resolver file collision: /etc/resolver/\(suffix)")
                    return
                }
            }

            var changed = false
            for (filename, current) in existing
                where current.hasPrefix(HelperConstants.resolverMarker + "\n")
                    && !desired.contains(filename) {
                let path = (directory as NSString).appendingPathComponent(filename)
                try fileManager.removeItem(atPath: path)
                changed = true
            }

            for suffix in desired where existing[suffix] != content {
                let path = (directory as NSString).appendingPathComponent(suffix)
                try content.write(toFile: path, atomically: true, encoding: .utf8)
                try fileManager.setAttributes(
                    [
                        .posixPermissions: 0o644,
                        .ownerAccountID: 0,
                        .groupOwnerAccountID: 0
                    ],
                    ofItemAtPath: path
                )
                changed = true
            }

            if changed {
                flushDNSCache(withReply: { _ in reply(true, nil) })
            } else {
                reply(true, nil)
            }
        } catch {
            reply(false, "Failed to synchronize /etc/resolver: \(error.localizedDescription)")
        }
    }
    
    // MARK: - Version

    func installBundledOpenConnectRuntime(withReply reply: @escaping (Bool, String?) -> Void) {
        guard canPerformSensitiveOpenConnectOperation,
              let appBundleURL = callerContext.appBundleURL else {
            reply(false, "Unauthorized OpenConnect runtime operation")
            return
        }

        do {
            _ = try OpenConnectRuntimeInstaller().install(
                fromAppBundle: appBundleURL,
                sessionState: .idle
            )
            reply(true, nil)
        } catch {
            // Do not return filesystem paths, source details, or raw root errors over XPC.
            reply(false, "OpenConnect runtime installation failed")
        }
    }

    func getOpenConnectRuntimeStatus(withReply reply: @escaping (Data?, String?) -> Void) {
        guard canPerformSensitiveOpenConnectOperation else {
            reply(nil, "Unauthorized OpenConnect runtime operation")
            return
        }
        let status = OpenConnectRuntimeInstaller().status()
        guard let data = status.encodedData() else {
            reply(nil, "OpenConnect runtime status unavailable")
            return
        }
        reply(data, nil)
    }

    func startOpenConnect(
        requestData: Data,
        passwordData: Data,
        withReply reply: @escaping (Data?, String?) -> Void
    ) {
        guard canPerformSensitiveOpenConnectOperation else {
            reply(nil, "Unauthorized OpenConnect process operation")
            return
        }
        let request: OpenConnectStartRequest
        let password: Data
        do {
            request = try OpenConnectStartRequest.decode(requestData)
            password = try OpenConnectIPC.validateCredential(passwordData)
        } catch {
            reply(nil, "Invalid OpenConnect start request")
            return
        }

        Task {
            let result = await OpenConnectProcessService.shared.start(
                request: request,
                password: password
            )
            switch result {
            case .success(let status):
                replyEncodedStatus(status, reply: reply)
            case .failure(let failure):
                replyEncodedStatus(
                    ManagedOpenConnectStatus(
                        sessionID: request.sessionID,
                        phase: .failed,
                        sanitizedMessage: "OpenConnect start failed",
                        failure: failure
                    ),
                    reply: reply
                )
            }
        }
    }

    func renewOpenConnectLease(
        requestData: Data,
        withReply reply: @escaping (Bool, String?) -> Void
    ) {
        guard canPerformSensitiveOpenConnectOperation else {
            reply(false, "Unauthorized OpenConnect process operation")
            return
        }
        let request: OpenConnectLeaseRequest
        do {
            request = try OpenConnectLeaseRequest.decode(requestData)
        } catch {
            reply(false, "Invalid OpenConnect lease request")
            return
        }

        Task {
            let renewed = await OpenConnectProcessService.shared.renewLease(request)
            reply(renewed, renewed ? nil : "OpenConnect lease rejected")
        }
    }

    func getOpenConnectStatus(
        requestData: Data?,
        withReply reply: @escaping (Data?, String?) -> Void
    ) {
        guard canPerformSensitiveOpenConnectOperation else {
            reply(nil, "Unauthorized OpenConnect process operation")
            return
        }
        let request: OpenConnectStatusRequest
        do {
            if let requestData {
                request = try OpenConnectStatusRequest.decode(requestData)
            } else {
                request = OpenConnectStatusRequest()
            }
        } catch {
            reply(nil, "Invalid OpenConnect status request")
            return
        }

        Task {
            let status = await OpenConnectProcessService.shared.status(sessionID: request.sessionID)
            replyEncodedStatus(status, reply: reply)
        }
    }

    func stopOpenConnect(
        requestData: Data,
        withReply reply: @escaping (Data?, String?) -> Void
    ) {
        guard canPerformSensitiveOpenConnectOperation else {
            reply(nil, "Unauthorized OpenConnect process operation")
            return
        }
        let request: OpenConnectStopRequest
        do {
            request = try OpenConnectStopRequest.decode(requestData)
        } catch {
            reply(nil, "Invalid OpenConnect stop request")
            return
        }

        Task {
            let status = await OpenConnectProcessService.shared.stop(
                sessionID: request.sessionID,
                reason: request.reason
            )
            replyEncodedStatus(status, reply: reply)
        }
    }

    func getVersion(withReply reply: @escaping (String) -> Void) {
        reply(HelperConstants.helperVersion)
    }

    private func replyEncodedStatus(
        _ status: ManagedOpenConnectStatus,
        reply: @escaping (Data?, String?) -> Void
    ) {
        do {
            reply(try status.encoded(), nil)
        } catch {
            reply(nil, "OpenConnect status unavailable")
        }
    }

    private var canPerformSensitiveOpenConnectOperation: Bool {
        HelperAuthPolicy.canPerformSensitiveOpenConnectOperation(
            auditTokenPresent: callerContext.authorization == .pinnedAuditToken,
            cdhashMatched: !callerContext.cdhash.isEmpty &&
                callerContext.signingIdentifier == HelperConstants.appSigningIdentifier &&
                callerContext.appBundleURL != nil
        )
    }
    
    // MARK: - Validation
    
    private func isValidGateway(_ gateway: String) -> Bool {
        if gateway.hasPrefix("iface:") {
            return isValidInterfaceName(String(gateway.dropFirst(6)))
        }
        return isValidIP(gateway)
    }

    private func isValidSuffixOwnerToken(_ token: String) -> Bool {
        token.count == 36 && token.allSatisfy { $0.isHexDigit || $0 == "-" }
    }

    private func isValidInterfaceName(_ name: String) -> Bool {
        let validPrefixes = ["utun", "ipsec", "ppp", "gpd", "tun", "tap", "feth", "zt"]
        guard validPrefixes.contains(where: { name.hasPrefix($0) }) else { return false }
        return name.allSatisfy { $0.isLetter || $0.isNumber } && name.count <= 16
    }

    private func buildRouteAddArgs(destination: String, gateway: String, isNetwork: Bool) -> [String] {
        var args = ["-n", "add"]
        args.append(isNetwork ? "-net" : "-host")
        args.append(destination)
        if gateway.hasPrefix("iface:") {
            args.append(contentsOf: ["-interface", String(gateway.dropFirst(6))])
        } else {
            args.append(gateway)
        }
        return args
    }

    private func buildSuffixRouteDeleteArgs(destination: String, gateway: String) -> [String] {
        var args = ["-n", "delete", "-host", destination]
        if gateway.hasPrefix("iface:") {
            args.append(contentsOf: ["-interface", String(gateway.dropFirst(6))])
        } else {
            args.append(gateway)
        }
        return args
    }

    private func isValidIP(_ string: String) -> Bool {
        let parts = string.components(separatedBy: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy {
            guard let num = Int($0), num >= 0, num <= 255 else { return false }
            // Reject leading zeros (e.g., "010") — route interprets them as octal
            return String(num) == $0
        }
    }
    
    private func isValidDestination(_ string: String) -> Bool {
        // Can be IP or CIDR notation
        if string.contains("/") {
            let parts = string.components(separatedBy: "/")
            guard parts.count == 2,
                  isValidIP(parts[0]),
                  let mask = Int(parts[1]),
                  mask >= 0 && mask <= 32 else {
                return false
            }
            return true
        }
        return isValidIP(string)
    }
    
    private func isValidDomain(_ string: String) -> Bool {
        // Basic domain validation
        let domainRegex = #"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$"#
        return string.range(of: domainRegex, options: .regularExpression) != nil
    }
}
