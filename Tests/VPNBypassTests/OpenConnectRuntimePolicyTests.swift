import Foundation
import XCTest
@testable import VPNBypassCore

final class OpenConnectRuntimePolicyTests: XCTestCase {
    private let architectures = ["arm64", "x86_64"]

    private func file(
        _ path: String,
        kind: OpenConnectRuntimeManifest.FileEntry.Kind,
        hash: String,
        mode: UInt16,
        architectures: [String]? = ["arm64", "x86_64"],
        installName: String? = nil,
        dependencies: [String]? = nil
    ) -> OpenConnectRuntimeManifest.FileEntry {
        .init(
            path: path,
            kind: kind,
            sha256: hash,
            mode: mode,
            architectures: architectures,
            installName: installName,
            dependencies: dependencies
        )
    }

    private func validManifest() -> OpenConnectRuntimeManifest {
        OpenConnectRuntimeManifest(
            version: 1,
            openConnectVersion: "9.21",
            architectures: architectures,
            files: [
                file(
                    "bin/openconnect",
                    kind: .executable,
                    hash: String(repeating: "a", count: 64),
                    mode: 0o555,
                    dependencies: ["@rpath/libopenconnect.5.dylib"]
                ),
                file(
                    "lib/libopenconnect.5.dylib",
                    kind: .dylib,
                    hash: String(repeating: "b", count: 64),
                    mode: 0o444,
                    installName: "@rpath/libopenconnect.5.dylib"
                ),
                file(
                    "libexec/vpn-bypass-vpnc-adapter",
                    kind: .executable,
                    hash: String(repeating: "c", count: 64),
                    mode: 0o555
                ),
                file(
                    "libexec/vpnc-script",
                    kind: .script,
                    hash: String(repeating: "d", count: 64),
                    mode: 0o555,
                    architectures: nil
                ),
                file(
                    "etc/ca-bundle.pem",
                    kind: .certificate,
                    hash: String(repeating: "e", count: 64),
                    mode: 0o444,
                    architectures: nil
                ),
                file(
                    "licenses/NOTICE.md",
                    kind: .notice,
                    hash: String(repeating: "f", count: 64),
                    mode: 0o444,
                    architectures: nil
                )
            ]
        )
    }

    private func validInspector(for manifest: OpenConnectRuntimeManifest) -> FakeRuntimeInspector {
        var directories: Set<String> = [""]
        for entry in manifest.files {
            let components = entry.path.split(separator: "/")
            guard components.count >= 2 else { continue }
            for index in 1..<components.count {
                directories.insert(components[..<index].joined(separator: "/"))
            }
        }
        var metadata: [String: RuntimeFileMetadata] = [:]
        for directory in directories {
            metadata[directory] = RuntimeFileMetadata(
                type: .directory,
                ownerUID: 0,
                groupGID: 0,
                mode: 0o755,
                sha256: ""
            )
        }
        for entry in manifest.files {
            metadata[entry.path] = RuntimeFileMetadata(
                type: .regular,
                ownerUID: 0,
                groupGID: 0,
                mode: entry.mode,
                sha256: entry.sha256
            )
        }
        return FakeRuntimeInspector(metadata: metadata)
    }

    func testManifestAcceptsNestedNoticeDirectories() {
        var manifest = validManifest()
        manifest.files.append(file(
            "licenses/gmp/COPYING",
            kind: .notice,
            hash: String(repeating: "1", count: 64),
            mode: 0o444,
            architectures: nil
        ))
        XCTAssertNoThrow(try OpenConnectRuntimePolicy.validate(
            manifest,
            inspector: validInspector(for: manifest)
        ))

        let unsafeDirectory = validInspector(for: manifest)
        unsafeDirectory.metadata["licenses/gmp"]?.type = .symbolicLink
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            manifest,
            inspector: unsafeDirectory
        ))
    }

    func testValidRootOwnedManifestPassesInjectedMetadataChecks() throws {
        let manifest = validManifest()
        XCTAssertNoThrow(try OpenConnectRuntimePolicy.validate(
            manifest,
            inspector: validInspector(for: manifest)
        ))

        let data = try JSONEncoder().encode(manifest)
        XCTAssertEqual(try JSONDecoder().decode(OpenConnectRuntimeManifest.self, from: data), manifest)
    }

    func testManifestRejectsTraversalDuplicateAndUnnormalizedPaths() {
        let paths = ["../escape", "bin/../openconnect", "", "bin//openconnect", "/absolute", "bin/./openconnect", "bin\\openconnect"]
        for path in paths {
            var manifest = validManifest()
            manifest.files[0] = file(
                path,
                kind: .executable,
                hash: String(repeating: "a", count: 64),
                mode: 0o555,
                dependencies: ["@rpath/libopenconnect.5.dylib"]
            )
            XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
                manifest,
                inspector: validInspector(for: validManifest())
            ), "accepted unsafe path: \(path)")
        }

        var duplicate = validManifest()
        duplicate.files.append(duplicate.files[0])
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            duplicate,
            inspector: validInspector(for: validManifest())
        ))
    }

    func testManifestRejectsSymlinkRootDirectoryAndFile() {
        let manifest = validManifest()
        let inspector = validInspector(for: manifest)

        inspector.metadata[""]?.type = .symbolicLink
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: inspector))

        let directoryInspector = validInspector(for: manifest)
        directoryInspector.metadata["lib"]?.type = .symbolicLink
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: directoryInspector))

        let fileInspector = validInspector(for: manifest)
        fileInspector.metadata["bin/openconnect"]?.type = .symbolicLink
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: fileInspector))
    }

    func testManifestRejectsWrongOwnershipWritableModesAndHashMismatch() {
        let manifest = validManifest()

        let uidInspector = validInspector(for: manifest)
        uidInspector.metadata["bin/openconnect"]?.ownerUID = 501
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: uidInspector))

        let gidInspector = validInspector(for: manifest)
        gidInspector.metadata["bin/openconnect"]?.groupGID = 20
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: gidInspector))

        let fileModeInspector = validInspector(for: manifest)
        fileModeInspector.metadata["bin/openconnect"]?.mode = 0o775
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: fileModeInspector))

        let directoryModeInspector = validInspector(for: manifest)
        directoryModeInspector.metadata["lib"]?.mode = 0o775
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: directoryModeInspector))

        let hashInspector = validInspector(for: manifest)
        hashInspector.metadata["bin/openconnect"]?.sha256 = String(repeating: "0", count: 64)
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(manifest, inspector: hashInspector))

        var badHash = manifest
        badHash.files[0] = file(
            "bin/openconnect",
            kind: .executable,
            hash: String(repeating: "A", count: 64),
            mode: 0o555,
            dependencies: ["@rpath/libopenconnect.5.dylib"]
        )
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            badHash,
            inspector: validInspector(for: manifest)
        ))
    }

    func testManifestRejectsMissingRequiredFilesAndMetadata() {
        let requiredPaths = [
            "bin/openconnect",
            "libexec/vpn-bypass-vpnc-adapter",
            "libexec/vpnc-script",
            "etc/ca-bundle.pem",
            "licenses/NOTICE.md",
            "lib/libopenconnect.5.dylib"
        ]
        for requiredPath in requiredPaths {
            var manifest = validManifest()
            manifest.files.removeAll { $0.path == requiredPath }
            XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
                manifest,
                inspector: validInspector(for: validManifest())
            ), "accepted missing required path: \(requiredPath)")
        }

        let missingMetadata = validInspector(for: validManifest())
        missingMetadata.metadata.removeValue(forKey: "libexec")
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            validManifest(),
            inspector: missingMetadata
        ))
    }

    func testManifestRequiresArchitectureAndKindShape() {
        let manifest = validManifest()

        var wrongTopLevel = manifest
        wrongTopLevel.architectures = ["x86_64", "arm64"]
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            wrongTopLevel,
            inspector: validInspector(for: manifest)
        ))

        var wrongExecutableArch = manifest
        wrongExecutableArch.files[0] = file(
            "bin/openconnect",
            kind: .executable,
            hash: String(repeating: "a", count: 64),
            mode: 0o555,
            architectures: ["arm64"],
            dependencies: ["@rpath/libopenconnect.5.dylib"]
        )
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            wrongExecutableArch,
            inspector: validInspector(for: manifest)
        ))

        var scriptWithArch = manifest
        scriptWithArch.files[3] = file(
            "libexec/vpnc-script",
            kind: .script,
            hash: String(repeating: "d", count: 64),
            mode: 0o555,
            architectures: ["arm64"]
        )
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            scriptWithArch,
            inspector: validInspector(for: manifest)
        ))

        var wrongKind = manifest
        wrongKind.files[4] = file(
            "etc/ca-bundle.pem",
            kind: .notice,
            hash: String(repeating: "e", count: 64),
            mode: 0o444,
            architectures: nil
        )
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            wrongKind,
            inspector: validInspector(for: manifest)
        ))
    }

    func testManifestRejectsDependencyResolutionAndDuplicateInstallName() {
        var unresolved = validManifest()
        unresolved.files[0] = file(
            "bin/openconnect",
            kind: .executable,
            hash: String(repeating: "a", count: 64),
            mode: 0o555,
            dependencies: ["@rpath/not-declared.dylib"]
        )
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            unresolved,
            inspector: validInspector(for: validManifest())
        ))

        var duplicateName = validManifest()
        duplicateName.files.append(file(
            "lib/libduplicate.dylib",
            kind: .dylib,
            hash: String(repeating: "1", count: 64),
            mode: 0o444,
            installName: "@rpath/libopenconnect.5.dylib"
        ))
        let duplicateInspector = validInspector(for: validManifest())
        duplicateInspector.metadata["lib/libduplicate.dylib"] = RuntimeFileMetadata(
            type: .regular,
            ownerUID: 0,
            groupGID: 0,
            mode: 0o444,
            sha256: String(repeating: "1", count: 64)
        )
        XCTAssertThrowsError(try OpenConnectRuntimePolicy.validate(
            duplicateName,
            inspector: duplicateInspector
        ))
    }

    func testManifestRejectsTraversalHiddenBehindApprovedSystemDependencyPrefix() {
        for dependency in [
            "/usr/lib/../../tmp/evil.dylib",
            "/System/Library/../../tmp/evil.dylib",
            "/usr/lib//tmp/evil.dylib",
            "/System//tmp/evil.dylib"
        ] {
            var manifest = validManifest()
            manifest.files[0] = file(
                "bin/openconnect",
                kind: .executable,
                hash: String(repeating: "a", count: 64),
                mode: 0o555,
                dependencies: [dependency]
            )
            XCTAssertThrowsError(
                try OpenConnectRuntimePolicy.validate(
                    manifest,
                    inspector: validInspector(for: validManifest())
                ),
                "accepted unsafe system dependency: \(dependency)"
            )
        }
    }

    func testManifestAcceptsCanonicalNestedSystemDependencies() {
        for dependency in [
            "/usr/lib/swift/libswiftCore.dylib",
            "/System/Library/Frameworks/Security.framework/Versions/A/Security"
        ] {
            var manifest = validManifest()
            manifest.files[0] = file(
                "bin/openconnect",
                kind: .executable,
                hash: String(repeating: "a", count: 64),
                mode: 0o555,
                dependencies: [dependency]
            )
            XCTAssertNoThrow(
                try OpenConnectRuntimePolicy.validate(
                    manifest,
                    inspector: validInspector(for: validManifest())
                ),
                "rejected canonical system dependency: \(dependency)"
            )
        }
    }

    func testManifestRejectsDylibInstallNameAndDependencyPathEscapes() {
        for escapedName in [
            "/tmp/evil.dylib",
            "@executable_path/../../tmp/evil.dylib",
            "@loader_path/../../tmp/evil.dylib",
            "@rpath/../tmp/evil.dylib",
            "@rpath/lib/../evil.dylib"
        ] {
            var manifest = validManifest()
            manifest.files[0] = file(
                "bin/openconnect",
                kind: .executable,
                hash: String(repeating: "a", count: 64),
                mode: 0o555,
                dependencies: [escapedName]
            )
            manifest.files[1] = file(
                "lib/libopenconnect.5.dylib",
                kind: .dylib,
                hash: String(repeating: "b", count: 64),
                mode: 0o444,
                installName: escapedName
            )
            XCTAssertThrowsError(
                try OpenConnectRuntimePolicy.validate(
                    manifest,
                    inspector: validInspector(for: validManifest())
                ),
                "accepted dylib path escape: \(escapedName)"
            )
        }

        var validRPath = validManifest()
        validRPath.files[0] = file(
            "bin/openconnect",
            kind: .executable,
            hash: String(repeating: "a", count: 64),
            mode: 0o555,
            dependencies: ["@rpath/libopenconnect.5.dylib"]
        )
        validRPath.files[1] = file(
            "lib/libopenconnect.5.dylib",
            kind: .dylib,
            hash: String(repeating: "b", count: 64),
            mode: 0o444,
            installName: "@rpath/libopenconnect.5.dylib"
        )
        XCTAssertNoThrow(
            try OpenConnectRuntimePolicy.validate(
                validRPath,
                inspector: validInspector(for: validRPath)
            )
        )
    }
}

private final class FakeRuntimeInspector: OpenConnectRuntimeInspecting {
    var metadata: [String: RuntimeFileMetadata]

    init(metadata: [String: RuntimeFileMetadata]) {
        self.metadata = metadata
    }

    func metadataForRootAndDirectories() throws -> [String: RuntimeFileMetadata] {
        metadata.filter { $0.key.isEmpty || !$0.key.contains("/") || $0.value.type == .directory }
    }

    func metadata(forRelativePath path: String) throws -> RuntimeFileMetadata {
        guard let value = metadata[path] else {
            throw NSError(domain: "FakeRuntimeInspector", code: 1)
        }
        return value
    }
}
