import Foundation
import VPNBypassCore

#if canImport(Darwin)
import Darwin
#endif

@main
struct VPNBypassVpncAdapter {
    private static let sessionRoot = "/var/run/vpn-bypass-openconnect"
    private static let stateSuffix = ".teardown.json"

    static func main() {
        do {
            try run(arguments: Array(CommandLine.arguments.dropFirst()), environment: ProcessInfo.processInfo.environment)
        } catch {
            FileHandle.standardError.write(Data("vpnc adapter: operation refused\n".utf8))
            Foundation.exit(1)
        }
    }

    static func run(arguments: [String], environment: [String: String]) throws {
        let recovery = arguments == ["--recover-disconnect"]
        guard arguments.isEmpty || recovery else { throw AdapterError.invalidArguments }

        let sessionID = try requireSessionID(environment)
        let sessionDirectory = try validatedSessionDirectory(environment["VPNBYPASS_SESSION_DIR"])
        let stateURL = sessionDirectory.appendingPathComponent(sessionID + stateSuffix, isDirectory: false)
        let scriptURL = try scriptURL()

        // OpenConnect invokes the vpnc-script for setup and reconnect lifecycle
        // phases before/after the durable connect state exists. These phases
        // must be delegated with the same bounded environment, but must not
        // overwrite or create teardown state.
        let transientReasons: Set<String> = ["pre-init", "attempt-reconnect", "reconnect"]
        if let transientReason = environment["reason"], transientReasons.contains(transientReason) {
            var transientEnvironment = environment.filter {
                ManagedVpncTeardownState.isAllowedEnvironmentKey($0.key)
            }
            transientEnvironment["reason"] = transientReason
            try ManagedVpncTeardownState.validateEnvironment(
                transientEnvironment,
                requireLifecycleReason: false
            )
            let exitCode = try invokeScript(at: scriptURL, environment: transientEnvironment)
            guard exitCode == 0 else { throw AdapterError.scriptFailed(exitCode) }
            return
        }

        let state: ManagedVpncTeardownState
        let reason: String
        if recovery {
            let data = try Data(contentsOf: stateURL, options: [.mappedIfSafe])
            var recovered = try ManagedVpncTeardownState.decode(data)
            guard recovered.sessionID == sessionID else { throw AdapterError.invalidState }
            recovered.environment["reason"] = "disconnect"
            state = try recovered.validated()
            reason = "disconnect"
        } else if environment["reason"] == "disconnect", FileManager.default.fileExists(atPath: stateURL.path) {
            let data = try Data(contentsOf: stateURL, options: [.mappedIfSafe])
            var existing = try ManagedVpncTeardownState.decode(data)
            guard existing.sessionID == sessionID else { throw AdapterError.invalidState }
            existing.environment["reason"] = "disconnect"
            state = try existing.validated()
            reason = "disconnect"
        } else {
            var captured = environment.filter { ManagedVpncTeardownState.isAllowedEnvironmentKey($0.key) }
            captured["reason"] = environment["reason"] ?? "connect"
            // vpnc-script derives its route/DNS backup names from VPNPID (or
            // the parent PID when VPNPID is absent).  Persist a stable numeric
            // identifier so disconnect/recovery addresses exactly the same
            // files after the OpenConnect process has exited.
            captured["VPNPID"] = environment["VPNPID"] ?? stableVPNPID(for: sessionID)
            state = try ManagedVpncTeardownState(
                sessionID: sessionID,
                environment: captured,
                defaultRouteSnapshot: environment["VPNBYPASS_DEFAULT_ROUTE_SNAPSHOT"],
                dnsSnapshot: environment["VPNBYPASS_DNS_SNAPSHOT"]
            ).validated()
            reason = state.environment["reason"] ?? "connect"
        }

        if reason == "connect" {
            try persist(state, at: stateURL)
            do {
                let exitCode = try invokeScript(at: scriptURL, environment: state.environment)
                guard exitCode == 0 else { throw AdapterError.scriptFailed(exitCode) }
            } catch {
                // A failed connect must not leave replayable state behind.  A
                // process crash before this catch remains recoverable because
                // the state was fsync'd before invoking vpnc-script.
                try? removeState(at: stateURL)
                throw error
            }
        } else {
            let exitCode = try invokeScript(at: scriptURL, environment: state.environment)
            guard exitCode == 0 else { throw AdapterError.scriptFailed(exitCode) }
            try removeState(at: stateURL)
        }
    }

    private static func requireSessionID(_ environment: [String: String]) throws -> String {
        guard let value = environment["VPNBYPASS_SESSION_ID"], !value.isEmpty,
              value.utf8.count <= 128,
              value.unicodeScalars.allSatisfy({
                  switch $0.value {
                  case 45, 48...57, 65...90, 95, 97...122: return true
                  default: return false
                  }
              }) else {
            throw AdapterError.invalidSession
        }
        return value
    }

    private static func validatedSessionDirectory(_ raw: String?) throws -> URL {
        guard let raw, raw.hasPrefix(sessionRoot + "/"), raw.utf8.count <= 512,
              !raw.contains(".."), !raw.contains("//"),
              let rootURL = URL(string: "file://" + raw), rootURL.path == raw else {
            throw AdapterError.invalidSessionDirectory
        }
        var statInfo = stat()
        guard lstat(raw, &statInfo) == 0,
              (statInfo.st_mode & S_IFMT) == S_IFDIR,
              statInfo.st_uid == 0,
              (statInfo.st_mode & 0o777) == 0o700 else {
            throw AdapterError.invalidSessionDirectory
        }
        return URL(fileURLWithPath: raw, isDirectory: true)
    }

    private static func scriptURL() throws -> URL {
        var rootInfo = stat()
        guard lstat(OpenConnectRuntimeLocation.installedRoot, &rootInfo) == 0,
              (rootInfo.st_mode & S_IFMT) == S_IFDIR,
              rootInfo.st_uid == 0,
              (rootInfo.st_mode & 0o022) == 0 else {
            throw AdapterError.invalidScript
        }
        let script = URL(fileURLWithPath: OpenConnectRuntimeLocation.installedRoot, isDirectory: true)
            .appendingPathComponent("libexec/vpnc-script")
        var libexecInfo = stat()
        let libexecPath = script.deletingLastPathComponent().path
        guard lstat(libexecPath, &libexecInfo) == 0,
              (libexecInfo.st_mode & S_IFMT) == S_IFDIR,
              libexecInfo.st_uid == 0,
              (libexecInfo.st_mode & 0o022) == 0 else {
            throw AdapterError.invalidScript
        }
        var info = stat()
        guard lstat(script.path, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == 0,
              (info.st_mode & 0o022) == 0 else {
            throw AdapterError.invalidScript
        }
        return script
    }

    private static func invokeScript(at scriptURL: URL, environment: [String: String]) throws -> Int32 {
        let process = Process()
        process.executableURL = scriptURL
        process.arguments = []
        var scriptEnvironment = environment
        scriptEnvironment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
        scriptEnvironment["VPNBYPASS_SESSION_ID"] = environment["VPNBYPASS_SESSION_ID"]
        process.environment = scriptEnvironment
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus
    }

    private static func stableVPNPID(for sessionID: String) -> String {
        var hash: UInt64 = 1469598103934665603
        for byte in sessionID.utf8 {
            hash ^= UInt64(byte)
            hash &*= 1099511628211
        }
        // Keep the value in the positive 31-bit PID domain while retaining
        // enough entropy that two session IDs do not share vpnc-script's
        // `/var/run/vpnc/*.<VPNPID>` backup files in normal operation.
        return String(Int(hash & 0x7fff_ffff) == 0 ? 1 : Int(hash & 0x7fff_ffff))
    }

    private static func persist(_ state: ManagedVpncTeardownState, at destination: URL) throws {
        let data = try state.encodedData()
        let temporary = destination.deletingLastPathComponent()
            .appendingPathComponent(".\(destination.lastPathComponent).tmp-\(getpid())")
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw AdapterError.persistFailed }
        var needsClose = true
        defer {
            if needsClose { _ = close(fd) }
        }
        let written = data.withUnsafeBytes { buffer -> Int in
            guard let baseAddress = buffer.baseAddress else { return 0 }
            return Darwin.write(fd, baseAddress, buffer.count)
        }
        guard written == data.count, fsync(fd) == 0 else { throw AdapterError.persistFailed }
        guard fchmod(fd, 0o600) == 0 else { throw AdapterError.persistFailed }
        guard close(fd) == 0 else { throw AdapterError.persistFailed }
        needsClose = false
        guard rename(temporary.path, destination.path) == 0 else { throw AdapterError.persistFailed }
    }

    private static func removeState(at url: URL) throws {
        guard unlink(url.path) == 0 || errno == ENOENT else { throw AdapterError.persistFailed }
    }

    private enum AdapterError: Error {
        case invalidArguments
        case invalidSession
        case invalidSessionDirectory
        case invalidScript
        case invalidState
        case persistFailed
        case scriptFailed(Int32)
    }
}
