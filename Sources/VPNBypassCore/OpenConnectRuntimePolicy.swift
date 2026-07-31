import Foundation

#if canImport(Darwin)
import Darwin
#endif

/// Canonical installation location for the helper-owned OpenConnect runtime.
/// Keep this in the shared core target so command construction, installation,
/// and the vpnc adapter cannot silently drift to different roots.
public enum OpenConnectRuntimeLocation {
    public static let installedRoot = "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime"
}

struct OpenConnectRuntimeInstallationPolicy: Sendable {
    enum SessionState: Equatable, Sendable {
        case idle
        case liveSession
        case stoppingSession
        case recoverableJournalPresent
    }

    enum Error: Swift.Error, Equatable, Sendable {
        case replacementRequiresCleanSession
    }

    let sessionState: SessionState

    func authorizeReplacement() throws {
        guard sessionState == .idle else { throw Error.replacementRequiresCleanSession }
    }
}

/// The small, signed description of the OpenConnect runtime shipped with the
/// helper.  The manifest is data only; all trust decisions are made by
/// `OpenConnectRuntimePolicy` against metadata read through the inspector.
struct OpenConnectRuntimeManifest: Codable, Equatable, Sendable {
    struct FileEntry: Codable, Equatable, Sendable {
        enum Kind: String, Codable, Sendable {
            case executable
            case dylib
            case script
            case certificate
            case notice
        }

        var path: String
        var kind: Kind
        var sha256: String
        var mode: UInt16
        var architectures: [String]?
        var installName: String?
        var dependencies: [String]?

        init(
            path: String,
            kind: Kind,
            sha256: String,
            mode: UInt16,
            architectures: [String]?,
            installName: String?,
            dependencies: [String]?
        ) {
            self.path = path
            self.kind = kind
            self.sha256 = sha256
            self.mode = mode
            self.architectures = architectures
            self.installName = installName
            self.dependencies = dependencies
        }
    }

    var version: Int
    var openConnectVersion: String
    var architectures: [String]
    var files: [FileEntry]

    init(
        version: Int,
        openConnectVersion: String,
        architectures: [String],
        files: [FileEntry]
    ) {
        self.version = version
        self.openConnectVersion = openConnectVersion
        self.architectures = architectures
        self.files = files
    }
}

enum RuntimeFileType: Equatable, Sendable {
    case regular
    case directory
    case symbolicLink
    case other
}

struct RuntimeFileMetadata: Equatable, Sendable {
    var type: RuntimeFileType
    var ownerUID: uid_t
    var groupGID: gid_t
    var mode: UInt16
    var sha256: String

    init(
        type: RuntimeFileType,
        ownerUID: uid_t,
        groupGID: gid_t,
        mode: UInt16,
        sha256: String
    ) {
        self.type = type
        self.ownerUID = ownerUID
        self.groupGID = groupGID
        self.mode = mode
        self.sha256 = sha256
    }
}

/// POSIX inspection is intentionally behind this seam.  The helper's
/// production implementation can use openat/fstatat and anchored file
/// descriptors, while tests supply a deterministic metadata map.
protocol OpenConnectRuntimeInspecting {
    func metadataForRootAndDirectories() throws -> [String: RuntimeFileMetadata]
    func metadata(forRelativePath path: String) throws -> RuntimeFileMetadata
}

enum OpenConnectRuntimePolicyError: Error, Equatable, Sendable, CustomStringConvertible {
    case invalidManifest(String)
    case missingRequiredFile(String)
    case missingMetadata(String)
    case unsafeMetadata(String)
    case hashMismatch(String)
    case duplicateInstallName(String)
    case unresolvedDependency(String)
    case ambiguousDependency(String)

    var description: String {
        switch self {
        case .invalidManifest(let field):
            return "Invalid OpenConnect runtime manifest: \(field)"
        case .missingRequiredFile(let path):
            return "OpenConnect runtime is missing required file: \(path)"
        case .missingMetadata(let path):
            return "OpenConnect runtime metadata is missing: \(path)"
        case .unsafeMetadata(let path):
            return "OpenConnect runtime metadata is unsafe: \(path)"
        case .hashMismatch(let path):
            return "OpenConnect runtime hash mismatch: \(path)"
        case .duplicateInstallName(let name):
            return "OpenConnect runtime has duplicate dylib install name: \(name)"
        case .unresolvedDependency(let dependency):
            return "OpenConnect runtime dependency is not declared: \(dependency)"
        case .ambiguousDependency(let dependency):
            return "OpenConnect runtime dependency resolves ambiguously: \(dependency)"
        }
    }
}

enum OpenConnectRuntimePolicy {
    static let expectedArchitectures = ["arm64", "x86_64"]

    static func validate(
        _ manifest: OpenConnectRuntimeManifest,
        inspector: OpenConnectRuntimeInspecting
    ) throws {
        try validateHeader(manifest)

        var entriesByPath: [String: OpenConnectRuntimeManifest.FileEntry] = [:]
        var dylibInstallNames: [String: String] = [:]
        for entry in manifest.files {
            let path = try normalizedRelativePath(entry.path)
            guard path == entry.path else {
                throw OpenConnectRuntimePolicyError.invalidManifest("path:\(entry.path)")
            }
            guard entriesByPath[path] == nil else {
                throw OpenConnectRuntimePolicyError.invalidManifest("duplicate path:\(path)")
            }
            guard isSHA256(entry.sha256) else {
                throw OpenConnectRuntimePolicyError.invalidManifest("sha256:\(path)")
            }
            try validateKindShape(entry)

            if entry.kind == .dylib {
                guard let installName = entry.installName,
                      isSafeDylibInstallName(installName, forRelativePath: path) else {
                    throw OpenConnectRuntimePolicyError.invalidManifest("installName:\(path)")
                }
                guard dylibInstallNames[installName] == nil else {
                    throw OpenConnectRuntimePolicyError.duplicateInstallName(installName)
                }
                dylibInstallNames[installName] = path
            } else if entry.installName != nil {
                throw OpenConnectRuntimePolicyError.invalidManifest("installName:\(path)")
            }

            if entry.path.hasPrefix("lib/") && entry.path.hasSuffix(".dylib") {
                guard entry.kind == .dylib else {
                    throw OpenConnectRuntimePolicyError.invalidManifest("lib dylib kind:\(path)")
                }
            }

            entriesByPath[path] = entry
        }

        let directoryMetadata = try inspector.metadataForRootAndDirectories()
        try validateDirectories(for: entriesByPath.keys, metadata: directoryMetadata)

        for (path, entry) in entriesByPath {
            let metadata: RuntimeFileMetadata
            do {
                metadata = try inspector.metadata(forRelativePath: path)
            } catch {
                throw OpenConnectRuntimePolicyError.missingMetadata(path)
            }
            try validateFileMetadata(metadata, entry: entry, path: path)
        }

        try validateRequiredFiles(entriesByPath)
        try validateDependencies(entriesByPath, dylibInstallNames: dylibInstallNames)
    }

    private static func validateHeader(_ manifest: OpenConnectRuntimeManifest) throws {
        guard manifest.version == 1 else {
            throw OpenConnectRuntimePolicyError.invalidManifest("version")
        }
        guard !manifest.openConnectVersion.isEmpty,
              manifest.openConnectVersion.utf8.count <= 64,
              isSafeString(manifest.openConnectVersion) else {
            throw OpenConnectRuntimePolicyError.invalidManifest("openConnectVersion")
        }
        guard manifest.architectures == expectedArchitectures else {
            throw OpenConnectRuntimePolicyError.invalidManifest("architectures")
        }
        guard !manifest.files.isEmpty else {
            throw OpenConnectRuntimePolicyError.invalidManifest("files")
        }
    }

    private static func validateKindShape(
        _ entry: OpenConnectRuntimeManifest.FileEntry
    ) throws {
        switch entry.kind {
        case .executable, .dylib:
            guard entry.architectures == expectedArchitectures else {
                throw OpenConnectRuntimePolicyError.invalidManifest("architectures:\(entry.path)")
            }
        case .script, .certificate, .notice:
            guard entry.architectures == nil else {
                throw OpenConnectRuntimePolicyError.invalidManifest("architectures:\(entry.path)")
            }
            guard entry.dependencies == nil || entry.dependencies?.isEmpty == true else {
                throw OpenConnectRuntimePolicyError.invalidManifest("dependencies:\(entry.path)")
            }
        }

        guard entry.mode & ~UInt16(0o777) == 0,
              entry.mode & UInt16(0o022) == 0 else {
            throw OpenConnectRuntimePolicyError.invalidManifest("mode:\(entry.path)")
        }

        if let dependencies = entry.dependencies {
            for dependency in dependencies {
                guard !dependency.isEmpty,
                      isSafeString(dependency),
                      isSafeDependencyReference(dependency) else {
                    throw OpenConnectRuntimePolicyError.invalidManifest("dependency:\(entry.path)")
                }
            }
        }
    }

    private static func validateDirectories(
        for paths: Dictionary<String, OpenConnectRuntimeManifest.FileEntry>.Keys,
        metadata: [String: RuntimeFileMetadata]
    ) throws {
        var requiredDirectories: Set<String> = [""]
        for path in paths {
            let components = path.split(separator: "/")
            guard components.count >= 2 else { continue }
            for index in 1..<components.count {
                requiredDirectories.insert(components[..<index].joined(separator: "/"))
            }
        }

        for directory in requiredDirectories {
            guard let value = metadata[directory] else {
                throw OpenConnectRuntimePolicyError.missingMetadata(directory.isEmpty ? "." : directory)
            }
            guard value.type == .directory,
                  value.ownerUID == 0,
                  value.groupGID == 0,
                  value.mode & ~UInt16(0o755) == 0,
                  value.mode & UInt16(0o022) == 0 else {
                throw OpenConnectRuntimePolicyError.unsafeMetadata(directory.isEmpty ? "." : directory)
            }
        }
    }

    private static func validateFileMetadata(
        _ metadata: RuntimeFileMetadata,
        entry: OpenConnectRuntimeManifest.FileEntry,
        path: String
    ) throws {
        guard metadata.type == .regular,
              metadata.ownerUID == 0,
              metadata.groupGID == 0,
              metadata.mode == entry.mode,
              metadata.mode & ~UInt16(0o777) == 0,
              metadata.mode & UInt16(0o022) == 0 else {
            throw OpenConnectRuntimePolicyError.unsafeMetadata(path)
        }
        guard metadata.sha256 == entry.sha256 else {
            throw OpenConnectRuntimePolicyError.hashMismatch(path)
        }
    }

    private static func validateRequiredFiles(
        _ entries: [String: OpenConnectRuntimeManifest.FileEntry]
    ) throws {
        let requiredKinds: [String: OpenConnectRuntimeManifest.FileEntry.Kind] = [
            "bin/openconnect": .executable,
            "libexec/vpn-bypass-vpnc-adapter": .executable,
            "libexec/vpnc-script": .script,
            "etc/ca-bundle.pem": .certificate
        ]
        for (path, kind) in requiredKinds {
            guard entries[path]?.kind == kind else {
                throw OpenConnectRuntimePolicyError.missingRequiredFile(path)
            }
        }

        guard entries.keys.contains(where: {
            ($0.hasPrefix("lib/") && $0.split(separator: "/").count == 2 && $0.hasSuffix(".dylib"))
        }) else {
            throw OpenConnectRuntimePolicyError.missingRequiredFile("lib/*.dylib")
        }
        guard entries.contains(where: {
            ($0.key.hasPrefix("licenses/") || $0.key.hasPrefix("notices/")) && $0.value.kind == .notice
        }) else {
            throw OpenConnectRuntimePolicyError.missingRequiredFile("licenses or notices")
        }
    }

    private static func validateDependencies(
        _ entries: [String: OpenConnectRuntimeManifest.FileEntry],
        dylibInstallNames: [String: String]
    ) throws {
        let dylibs = entries.values.filter { $0.kind == .dylib }
        for entry in entries.values {
            for dependency in entry.dependencies ?? [] {
                if isSystemDependency(dependency) { continue }
                var candidates = Set<String>()
                if let path = dylibInstallNames[dependency] { candidates.insert(path) }
                for dylib in dylibs where dylib.path == dependency {
                    candidates.insert(dylib.path)
                }
                guard !candidates.isEmpty else {
                    throw OpenConnectRuntimePolicyError.unresolvedDependency(dependency)
                }
                guard candidates.count == 1 else {
                    throw OpenConnectRuntimePolicyError.ambiguousDependency(dependency)
                }
            }
        }
    }

    private static func isSystemDependency(_ dependency: String) -> Bool {
        guard let components = canonicalAbsolutePathComponents(dependency) else {
            return false
        }

        // `/usr/lib/**` is the approved system-library subtree. In
        // particular, do not use a raw prefix check: `/usr/lib/../..` must
        // not be treated as a system library. The canonical component walk
        // above also rejects empty, `.` and `..` components, so nested paths
        // such as `/usr/lib/swift/libswiftCore.dylib` are safe to accept.
        if components.count >= 4,
           components[1] == "usr",
           components[2] == "lib" {
            return true
        }

        // Frameworks and private frameworks live below /System/Library.  A
        // canonical component walk intentionally permits nested framework
        // paths but rejects empty, `.` and `..` components.
        return components.count >= 4 &&
            components[1] == "System" &&
            components[2] == "Library"
    }

    private static func isSafeDylibInstallName(
        _ installName: String,
        forRelativePath path: String
    ) -> Bool {
        guard installName.hasPrefix("@rpath/"),
              let basename = path.split(separator: "/").last,
              basename != ".", basename != "..",
              String(basename).hasSuffix(".dylib"),
              installName == "@rpath/\(basename)",
              isSafeDylibBasename(String(basename)) else {
            return false
        }
        return true
    }

    private static func isSafeDependencyReference(_ dependency: String) -> Bool {
        if isSystemDependency(dependency) {
            return true
        }

        if dependency.hasPrefix("@rpath/") {
            return isSafeDylibBasename(String(dependency.dropFirst("@rpath/".count)))
        }

        // Keep support for a relative manifest path, but require the exact
        // `lib/<basename>.dylib` shape so a dependency cannot escape the
        // trusted runtime through an absolute or loader/executable path.
        guard let normalized = try? normalizedRelativePath(dependency),
              normalized == dependency,
              normalized.hasPrefix("lib/"),
              normalized.split(separator: "/").count == 2,
              let basename = normalized.split(separator: "/").last else {
            return false
        }
        return isSafeDylibBasename(String(basename))
    }

    private static func isSafeDylibBasename(_ basename: String) -> Bool {
        !basename.isEmpty &&
            basename.hasSuffix(".dylib") &&
            !basename.contains("/") &&
            basename != "." &&
            basename != ".." &&
            isSafeString(basename)
    }

    private static func canonicalAbsolutePathComponents(_ path: String) -> [String]? {
        guard !path.isEmpty,
              isSafeString(path),
              !path.contains("\\") else {
            return nil
        }

        let components = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard components.count >= 2,
              components.first == "",
              components.dropFirst().allSatisfy({
                  !$0.isEmpty && $0 != "." && $0 != ".."
              }),
              components.joined(separator: "/") == path else {
            return nil
        }
        return components
    }

    private static func normalizedRelativePath(_ path: String) throws -> String {
        guard !path.isEmpty,
              path.utf8.count <= 1_024,
              isSafeString(path),
              !path.contains("\\") else {
            throw OpenConnectRuntimePolicyError.invalidManifest("path:\(path)")
        }
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard !components.isEmpty,
              components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw OpenConnectRuntimePolicyError.invalidManifest("path:\(path)")
        }
        let normalized = components.joined(separator: "/")
        guard !normalized.hasPrefix("/"), normalized == path else {
            throw OpenConnectRuntimePolicyError.invalidManifest("path:\(path)")
        }
        return normalized
    }

    private static func isSHA256(_ value: String) -> Bool {
        value.utf8.count == 64 && value.unicodeScalars.allSatisfy {
            switch $0.value {
            case 48...57, 97...102: return true
            default: return false
            }
        }
    }

    private static func isSafeString(_ value: String) -> Bool {
        value.rangeOfCharacter(from: .controlCharacters) == nil &&
            value.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
    }
}
