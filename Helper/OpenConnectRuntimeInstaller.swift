// OpenConnectRuntimeInstaller.swift
// Root-owned, atomic installation and bounded status inspection for the
// bundled OpenConnect runtime.

import CryptoKit
import Darwin
import Foundation

private enum OpenConnectRuntimeInstallerError: Error {
    case unauthorizedSource
    case sourceMissing
    case sourceLayout
    case manifestTooLarge
    case manifestHashMismatch
    case invalidManifest
    case fileTooLarge
    case fileHashMismatch
    case invalidRuntime
    case lockFailed
    case swapFailed
}

/// Installs only the runtime carried by the already-authenticated app bundle.
/// No caller-provided path is accepted, and all writes happen in a private
/// staging directory before a same-filesystem rename.
final class OpenConnectRuntimeInstaller {
    private static let maxManifestBytes = 256 * 1024
    fileprivate static let maxRuntimeFileBytes: off_t = 512 * 1024 * 1024
    private static let lockPath = "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime.lock"
    private static let parentPath = "/Library/PrivilegedHelperTools"

    private let fileManager = FileManager.default

    func install(
        fromAppBundle appBundleURL: URL,
        sessionState: OpenConnectRuntimeInstallationPolicy.SessionState
    ) throws -> OpenConnectRuntimeStatus {
        guard appBundleURL.pathExtension == "app",
              appBundleURL.isFileURL else {
            throw OpenConnectRuntimeInstallerError.unauthorizedSource
        }

        return try withGlobalLock {
            try OpenConnectRuntimeInstallationPolicy(sessionState: sessionState).authorizeReplacement()

            // Refuse replacement before opening any bundle content when a
            // live process or recoverable teardown journal is present.
            let observedState = currentManagedSessionState()
            try OpenConnectRuntimeInstallationPolicy(sessionState: observedState).authorizeReplacement()

            let sourceRoot = appBundleURL
                .appendingPathComponent("Contents", isDirectory: true)
                .appendingPathComponent("Resources", isDirectory: true)
                .appendingPathComponent("OpenConnectRuntime", isDirectory: true)
            let (manifest, manifestData) = try readAndVerifyManifest(at: sourceRoot)
            try validateManifestShape(manifest)
            try validateSourceLayout(sourceRoot, manifest: manifest)

            let parentURL = URL(fileURLWithPath: Self.parentPath, isDirectory: true)
            try ensureDirectory(parentURL, mode: 0o755)
            let stagingURL = try createStagingDirectory(in: parentURL)
            var keepStaging = true
            defer {
                if keepStaging { try? fileManager.removeItem(at: stagingURL) }
            }

            try copyManifestEntries(manifest, from: sourceRoot, to: stagingURL)
            let stagedManifestURL = stagingURL.appendingPathComponent("manifest.json")
            try manifestData.write(to: stagedManifestURL, options: [.atomic])
            try setOwnershipAndMode(stagedManifestURL, mode: 0o444)
            try setOwnershipAndMode(stagingURL, mode: 0o755)

            try validateRuntimeRoot(stagingURL, expectedManifestHash: ExpectedOpenConnectRuntime.manifestSHA256)

            let installedURL = URL(fileURLWithPath: OpenConnectRuntimeLocation.installedRoot, isDirectory: true)
            try atomicallyReplace(installedURL, with: stagingURL, parent: parentURL)
            keepStaging = false

            return try statusOrThrow(at: installedURL)
        }
    }

    func status() -> OpenConnectRuntimeStatus {
        let root = URL(fileURLWithPath: OpenConnectRuntimeLocation.installedRoot, isDirectory: true)
        var info = stat()
        guard lstat(root.path, &info) == 0 else {
            return OpenConnectRuntimeStatus(state: .missing)
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            return OpenConnectRuntimeStatus(state: .integrityFailure, sanitizedMessage: "Runtime integrity check failed")
        }

        do {
            let (manifest, _) = try readAndVerifyManifest(at: root)
            try validateRuntimeRoot(root, expectedManifestHash: ExpectedOpenConnectRuntime.manifestSHA256)
            return OpenConnectRuntimeStatus(
                state: .valid,
                openConnectVersion: manifest.openConnectVersion,
                manifestSHA256: ExpectedOpenConnectRuntime.manifestSHA256
            )
        } catch OpenConnectRuntimeInstallerError.manifestHashMismatch {
            return OpenConnectRuntimeStatus(state: .stale, sanitizedMessage: "Runtime update required")
        } catch {
            return OpenConnectRuntimeStatus(state: .integrityFailure, sanitizedMessage: "Runtime integrity check failed")
        }
    }

    // MARK: - Locking and installation

    private func withGlobalLock<T>(_ body: () throws -> T) throws -> T {
        try ensureDirectory(URL(fileURLWithPath: Self.parentPath, isDirectory: true), mode: 0o755)
        let fd = open(Self.lockPath, O_RDWR | O_CREAT | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw OpenConnectRuntimeInstallerError.lockFailed }
        defer { close(fd) }
        guard flock(fd, LOCK_EX) == 0 else { throw OpenConnectRuntimeInstallerError.lockFailed }
        defer { _ = flock(fd, LOCK_UN) }
        return try body()
    }

    private func createStagingDirectory(in parentURL: URL) throws -> URL {
        for _ in 0..<8 {
            let url = parentURL.appendingPathComponent(
                ".openconnect-runtime-stage-\(UUID().uuidString)",
                isDirectory: true
            )
            do {
                try fileManager.createDirectory(
                    at: url,
                    withIntermediateDirectories: false,
                    attributes: [.posixPermissions: 0o700, .ownerAccountID: 0, .groupOwnerAccountID: 0]
                )
                return url
            } catch { continue }
        }
        throw OpenConnectRuntimeInstallerError.swapFailed
    }

    private func atomicallyReplace(_ installedURL: URL, with stagingURL: URL, parent: URL) throws {
        var existingInfo = stat()
        let existing = lstat(installedURL.path, &existingInfo) == 0
        if existing && (existingInfo.st_mode & S_IFMT) == S_IFLNK {
            throw OpenConnectRuntimeInstallerError.swapFailed
        }

        let oldURL = parent.appendingPathComponent(
            ".openconnect-runtime-old-\(UUID().uuidString)",
            isDirectory: true
        )
        var movedOld = false
        do {
            if existing {
                try fileManager.moveItem(at: installedURL, to: oldURL)
                movedOld = true
            }
            try fileManager.moveItem(at: stagingURL, to: installedURL)
            if movedOld { try? fileManager.removeItem(at: oldURL) }
        } catch {
            if movedOld {
                try? fileManager.moveItem(at: oldURL, to: installedURL)
            }
            throw OpenConnectRuntimeInstallerError.swapFailed
        }
    }

    private func copyManifestEntries(
        _ manifest: OpenConnectRuntimeManifest,
        from sourceRoot: URL,
        to stagingRoot: URL
    ) throws {
        let directories = requiredDirectories(for: manifest)
            .sorted { ($0.split(separator: "/").count, $0) < ($1.split(separator: "/").count, $1) }
        for relative in directories where !relative.isEmpty {
            let directory = stagingRoot.appendingPathComponent(relative, isDirectory: true)
            try fileManager.createDirectory(
                at: directory,
                withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o755, .ownerAccountID: 0, .groupOwnerAccountID: 0]
            )
            try setOwnershipAndMode(directory, mode: 0o755)
        }

        for entry in manifest.files.sorted(by: { $0.path < $1.path }) {
            let source = sourceRoot.appendingPathComponent(entry.path)
            let destination = stagingRoot.appendingPathComponent(entry.path)
            let data = try readRegularFile(source)
            guard sha256(data) == entry.sha256 else {
                throw OpenConnectRuntimeInstallerError.fileHashMismatch
            }
            try data.write(to: destination, options: [.atomic])
            try setOwnershipAndMode(destination, mode: entry.mode)
        }
    }

    // MARK: - Manifest and validation

    private func readAndVerifyManifest(
        at root: URL
    ) throws -> (OpenConnectRuntimeManifest, Data) {
        guard isDirectoryWithoutSymlink(root) else { throw OpenConnectRuntimeInstallerError.sourceMissing }
        let manifestURL = root.appendingPathComponent("manifest.json")
        let data = try readRegularFile(manifestURL, maximumBytes: Self.maxManifestBytes)
        guard sha256(data) == ExpectedOpenConnectRuntime.manifestSHA256 else {
            throw OpenConnectRuntimeInstallerError.manifestHashMismatch
        }
        guard let manifest = try? JSONDecoder().decode(OpenConnectRuntimeManifest.self, from: data),
              manifest.files.count <= 4_096 else {
            throw OpenConnectRuntimeInstallerError.invalidManifest
        }
        return (manifest, data)
    }

    private func validateManifestShape(_ manifest: OpenConnectRuntimeManifest) throws {
        guard manifest.version == 1,
              !manifest.openConnectVersion.isEmpty,
              manifest.openConnectVersion.utf8.count <= 64,
              manifest.architectures == OpenConnectRuntimePolicy.expectedArchitectures,
              !manifest.files.isEmpty else {
            throw OpenConnectRuntimeInstallerError.invalidManifest
        }

        var paths = Set<String>()
        for entry in manifest.files {
            guard isSafeRelativePath(entry.path), paths.insert(entry.path).inserted,
                  entry.sha256.utf8.count == 64,
                  entry.sha256.allSatisfy(\.isHexDigit),
                  entry.sha256 == entry.sha256.lowercased() else {
                throw OpenConnectRuntimeInstallerError.invalidManifest
            }

            let expectedMode: UInt16
            switch entry.kind {
            case .executable, .dylib, .script:
                expectedMode = 0o555
            case .certificate, .notice:
                expectedMode = 0o444
            }
            guard entry.mode == expectedMode else {
                throw OpenConnectRuntimeInstallerError.invalidManifest
            }

            switch entry.kind {
            case .executable, .dylib:
                guard entry.architectures == OpenConnectRuntimePolicy.expectedArchitectures else {
                    throw OpenConnectRuntimeInstallerError.invalidManifest
                }
            case .script, .certificate, .notice:
                guard entry.architectures == nil,
                      entry.dependencies == nil || entry.dependencies?.isEmpty == true else {
                    throw OpenConnectRuntimeInstallerError.invalidManifest
                }
            }
        }
    }

    private func isSafeRelativePath(_ value: String) -> Bool {
        guard !value.isEmpty,
              value.utf8.count <= 1_024,
              !value.contains("\\"),
              value.rangeOfCharacter(from: .controlCharacters) == nil,
              value.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            return false
        }
        let components = value.split(separator: "/", omittingEmptySubsequences: false)
        return !value.hasPrefix("/") &&
            components.allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    private func currentManagedSessionState() -> OpenConnectRuntimeInstallationPolicy.SessionState {
        let sessionRoot = URL(fileURLWithPath: "/var/run/vpn-bypass-openconnect", isDirectory: true)
        var rootInfo = stat()
        guard lstat(sessionRoot.path, &rootInfo) == 0 else {
            return .idle
        }
        guard (rootInfo.st_mode & S_IFMT) == S_IFDIR,
              rootInfo.st_uid == 0,
              rootInfo.st_gid == 0,
              (rootInfo.st_mode & 0o777) == 0o700 else {
            return .recoverableJournalPresent
        }

        if let enumerator = fileManager.enumerator(at: sessionRoot, includingPropertiesForKeys: nil) {
            for case let url as URL in enumerator {
                var info = stat()
                guard lstat(url.path, &info) == 0 else { return .recoverableJournalPresent }
                let type = info.st_mode & S_IFMT
                if type == S_IFLNK { return .recoverableJournalPresent }
                if type == S_IFREG && url.pathExtension == "json" {
                    return .recoverableJournalPresent
                }
            }
        } else {
            return .recoverableJournalPresent
        }

        // A live process may be between the adapter's pre-init and durable
        // journal writes.  Refuse replacement until it exits; a false
        // positive is a safe retry, whereas replacing an in-use runtime is not.
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        process.arguments = ["-f", OpenConnectRuntimeLocation.installedRoot + "/bin/openconnect"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
            if process.terminationStatus == 0 { return .liveSession }
        } catch {
            return .recoverableJournalPresent
        }
        return .idle
    }

    private func validateSourceLayout(
        _ root: URL,
        manifest: OpenConnectRuntimeManifest
    ) throws {
        let layout = try collectLayout(root)
        var expectedFiles = Set(manifest.files.map(\.path))
        expectedFiles.insert("manifest.json")
        guard layout.files == expectedFiles,
              layout.directories == Set(requiredDirectories(for: manifest)) else {
            throw OpenConnectRuntimeInstallerError.sourceLayout
        }
        for entry in manifest.files {
            let source = root.appendingPathComponent(entry.path)
            _ = try readRegularFile(source)
        }
    }

    private func validateRuntimeRoot(_ root: URL, expectedManifestHash: String) throws {
        let (manifest, manifestData) = try readAndVerifyManifest(at: root)
        guard sha256(manifestData) == expectedManifestHash else {
            throw OpenConnectRuntimeInstallerError.manifestHashMismatch
        }
        let layout = try collectLayout(root)
        var expectedFiles = Set(manifest.files.map(\.path))
        expectedFiles.insert("manifest.json")
        guard layout.files == expectedFiles,
              layout.directories == Set(requiredDirectories(for: manifest)) else {
            throw OpenConnectRuntimeInstallerError.invalidRuntime
        }

        let inspector = RuntimeFilesystemInspector(root: root)
        do {
            let directoryMetadata = try inspector.metadataForRootAndDirectories()
            for directory in requiredDirectories(for: manifest) {
                guard let metadata = directoryMetadata[directory],
                      metadata.type == .directory,
                      metadata.ownerUID == 0,
                      metadata.groupGID == 0,
                      metadata.mode == 0o755 else {
                    throw OpenConnectRuntimeInstallerError.invalidRuntime
                }
            }
            let manifestMetadata = try inspector.metadata(forRelativePath: "manifest.json")
            guard manifestMetadata.type == .regular,
                  manifestMetadata.ownerUID == 0,
                  manifestMetadata.groupGID == 0,
                  manifestMetadata.mode == 0o444,
                  manifestMetadata.sha256 == expectedManifestHash else {
                throw OpenConnectRuntimeInstallerError.invalidRuntime
            }
            try OpenConnectRuntimePolicy.validate(manifest, inspector: inspector)
        } catch {
            throw OpenConnectRuntimeInstallerError.invalidRuntime
        }
        try validateMachOClosure(manifest, root: root)
    }

    private func statusOrThrow(at root: URL) throws -> OpenConnectRuntimeStatus {
        let (manifest, data) = try readAndVerifyManifest(at: root)
        try validateRuntimeRoot(root, expectedManifestHash: ExpectedOpenConnectRuntime.manifestSHA256)
        return OpenConnectRuntimeStatus(
            state: .valid,
            openConnectVersion: manifest.openConnectVersion,
            manifestSHA256: sha256(data)
        )
    }

    private func validateMachOClosure(
        _ manifest: OpenConnectRuntimeManifest,
        root: URL
    ) throws {
        for entry in manifest.files where entry.kind == .executable || entry.kind == .dylib {
            let data = try readRegularFile(root.appendingPathComponent(entry.path))
            let report = try MachODependencyScanner.scan(data)
            guard report.architectures == (entry.architectures ?? []).sorted(),
                  report.installName == entry.installName,
                  Set(report.dependencies) == Set(entry.dependencies ?? []) else {
                throw OpenConnectRuntimeInstallerError.invalidRuntime
            }
        }
    }

    // MARK: - Filesystem primitives

    private struct Layout {
        var files: Set<String>
        var directories: Set<String>
    }

    private func collectLayout(_ root: URL) throws -> Layout {
        var files = Set<String>()
        var directories: Set<String> = [""]
        guard let enumerator = fileManager.enumerator(at: root, includingPropertiesForKeys: nil) else {
            throw OpenConnectRuntimeInstallerError.sourceLayout
        }
        for case let url as URL in enumerator {
            let relative = try relativePath(url, under: root)
            var info = stat()
            guard lstat(url.path, &info) == 0 else { throw OpenConnectRuntimeInstallerError.sourceLayout }
            let kind = info.st_mode & S_IFMT
            if kind == S_IFLNK { throw OpenConnectRuntimeInstallerError.sourceLayout }
            if kind == S_IFDIR {
                directories.insert(relative)
            } else if kind == S_IFREG {
                files.insert(relative)
            } else {
                throw OpenConnectRuntimeInstallerError.sourceLayout
            }
        }
        return Layout(files: files, directories: directories)
    }

    private func relativePath(_ url: URL, under root: URL) throws -> String {
        let prefix = root.standardizedFileURL.path.hasSuffix("/")
            ? root.standardizedFileURL.path
            : root.standardizedFileURL.path + "/"
        guard url.standardizedFileURL.path.hasPrefix(prefix) else {
            throw OpenConnectRuntimeInstallerError.sourceLayout
        }
        let relative = String(url.standardizedFileURL.path.dropFirst(prefix.count))
        guard !relative.isEmpty, !relative.contains("/../"), !relative.hasPrefix("../") else {
            throw OpenConnectRuntimeInstallerError.sourceLayout
        }
        return relative
    }

    private func requiredDirectories(for manifest: OpenConnectRuntimeManifest) -> [String] {
        var result: Set<String> = [""]
        for path in manifest.files.map(\.path) {
            let components = path.split(separator: "/")
            guard components.count > 1 else { continue }
            for index in 1..<components.count {
                result.insert(components[..<index].joined(separator: "/"))
            }
        }
        return Array(result)
    }

    private func isDirectoryWithoutSymlink(_ url: URL) -> Bool {
        var info = stat()
        return lstat(url.path, &info) == 0 &&
            (info.st_mode & S_IFMT) == S_IFDIR &&
            (info.st_mode & 0o022) == 0
    }

    private func ensureDirectory(_ url: URL, mode: UInt16) throws {
        var info = stat()
        if lstat(url.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFDIR,
                  info.st_uid == 0,
                  info.st_gid == 0,
                  (info.st_mode & 0o022) == 0 else {
                throw OpenConnectRuntimeInstallerError.swapFailed
            }
            return
        }
        try fileManager.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: mode, .ownerAccountID: 0, .groupOwnerAccountID: 0]
        )
        try setOwnershipAndMode(url, mode: mode)
    }

    private func setOwnershipAndMode(_ url: URL, mode: UInt16) throws {
        try fileManager.setAttributes(
            [.posixPermissions: mode, .ownerAccountID: 0, .groupOwnerAccountID: 0],
            ofItemAtPath: url.path
        )
    }

    private func readRegularFile(_ url: URL, maximumBytes: Int? = nil) throws -> Data {
        let byteLimit = maximumBytes ?? Int(Self.maxRuntimeFileBytes)
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { throw OpenConnectRuntimeInstallerError.sourceMissing }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size >= 0,
              info.st_size <= off_t(byteLimit) else {
            throw OpenConnectRuntimeInstallerError.sourceLayout
        }

        var result = Data()
        result.reserveCapacity(Int(info.st_size))
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { bytes in
                read(fd, bytes.baseAddress, bytes.count)
            }
            if count < 0 { throw OpenConnectRuntimeInstallerError.sourceMissing }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(Int(count)))
            if result.count > byteLimit { throw OpenConnectRuntimeInstallerError.fileTooLarge }
        }
        return result
    }

    private func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

private struct RuntimeFilesystemInspector: OpenConnectRuntimeInspecting {
    let root: URL
    private let fileManager = FileManager.default

    func metadataForRootAndDirectories() throws -> [String: RuntimeFileMetadata] {
        var result: [String: RuntimeFileMetadata] = [:]
        result[""] = try metadata(at: root, relativePath: "")
        guard let enumerator = fileManager.enumerator(at: root, includingPropertiesForKeys: nil) else { return result }
        for case let url as URL in enumerator {
            var info = stat()
            guard lstat(url.path, &info) == 0 else { throw OpenConnectRuntimeInstallerError.invalidRuntime }
            guard (info.st_mode & S_IFMT) == S_IFDIR else { continue }
            let relative = relativePath(url)
            result[relative] = try metadata(at: url, relativePath: relative)
        }
        return result
    }

    func metadata(forRelativePath path: String) throws -> RuntimeFileMetadata {
        try metadata(at: root.appendingPathComponent(path), relativePath: path)
    }

    private func metadata(at url: URL, relativePath: String) throws -> RuntimeFileMetadata {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { throw OpenConnectRuntimeInstallerError.invalidRuntime }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw OpenConnectRuntimeInstallerError.invalidRuntime }
        let type: RuntimeFileType
        switch info.st_mode & S_IFMT {
        case S_IFREG: type = .regular
        case S_IFDIR: type = .directory
        case S_IFLNK: type = .symbolicLink
        default: type = .other
        }
        let hash: String
        if type == .regular {
            let data = try readAll(fd: fd, size: info.st_size)
            hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        } else {
            hash = ""
        }
        return RuntimeFileMetadata(
            type: type,
            ownerUID: info.st_uid,
            groupGID: info.st_gid,
            mode: UInt16(info.st_mode & 0o777),
            sha256: hash
        )
    }

    private func relativePath(_ url: URL) -> String {
        let prefix = root.standardizedFileURL.path + "/"
        return String(url.standardizedFileURL.path.dropFirst(prefix.count))
    }

    private func readAll(fd: Int32, size: off_t) throws -> Data {
        guard size >= 0, size <= OpenConnectRuntimeInstaller.maxRuntimeFileBytes else {
            throw OpenConnectRuntimeInstallerError.fileTooLarge
        }
        guard lseek(fd, 0, SEEK_SET) >= 0 else { throw OpenConnectRuntimeInstallerError.invalidRuntime }
        var result = Data()
        result.reserveCapacity(Int(size))
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { bytes in
                read(fd, bytes.baseAddress, bytes.count)
            }
            if count < 0 { throw OpenConnectRuntimeInstallerError.invalidRuntime }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(Int(count)))
        }
        guard result.count == Int(size) else { throw OpenConnectRuntimeInstallerError.invalidRuntime }
        return result
    }
}
