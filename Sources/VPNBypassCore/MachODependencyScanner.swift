import Foundation

/// A load-command report produced without invoking developer tools on the
/// user's Mac. The helper uses this report before it ever executes a bundled
/// runtime binary.
struct MachODependencyReport: Equatable, Sendable {
    let architectures: [String]
    let minimumMacOSVersions: [String]
    let installName: String?
    let rpaths: [String]
    let dependencies: [String]
}

enum MachODependencyScannerError: Error, Equatable, Sendable {
    case truncated
    case invalidHeader
    case invalidLoadCommand
    case unknownArchitecture(UInt32)
    case duplicateArchitecture(String)
    case unsupportedMinimumOS(String)
    case forbiddenRPath(String)
    case forbiddenDependency(String)
    case inconsistentInstallName
}

enum MachODependencyScanner {
    private static let allowedRPath = "@executable_path/../lib"
    private static let fatMagic: Set<UInt32> = [0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca]
    private static let thinMagic: Set<UInt32> = [0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe]

    static func scan(_ data: Data) throws -> MachODependencyReport {
        guard data.count >= 4 else { throw MachODependencyScannerError.truncated }
        let rawMagic = readUInt32(data, at: 0, endian: .little)
        if fatMagic.contains(rawMagic) {
            return try scanFat(data, bigEndian: rawMagic == 0xbebafeca || rawMagic == 0xbfbafeca)
        }
        guard thinMagic.contains(rawMagic) else { throw MachODependencyScannerError.invalidHeader }
        let slice = try scanSlice(data, offset: 0, size: data.count, endianIsBig: rawMagic == 0xcefaedfe || rawMagic == 0xcffaedfe)
        return try report(from: [slice])
    }

    private enum Endian { case little, big }

    private struct SliceReport {
        var architecture: String
        var minimumMacOSVersion: String?
        var installName: String?
        var rpaths: [String] = []
        var dependencies: [String] = []
    }

    private static func scanFat(_ data: Data, bigEndian: Bool) throws -> MachODependencyReport {
        let endian: Endian = bigEndian ? .big : .little
        guard data.count >= 8 else { throw MachODependencyScannerError.truncated }
        let count = Int(try readUInt32Checked(data, at: 4, endian: endian))
        guard count > 0, count <= 32 else { throw MachODependencyScannerError.invalidHeader }
        let is64 = readUInt32(data, at: 0, endian: endian) == 0xcafebabf ||
            readUInt32(data, at: 0, endian: endian) == 0xbfbafeca
        let entrySize = is64 ? 32 : 20
        guard 8 + count * entrySize <= data.count else { throw MachODependencyScannerError.truncated }

        var slices: [SliceReport] = []
        var seenArchitectures = Set<String>()
        for index in 0..<count {
            let base = 8 + index * entrySize
            let cpu = try readUInt32Checked(data, at: base, endian: endian)
            let architecture = try architectureName(cpu)
            guard seenArchitectures.insert(architecture).inserted else {
                throw MachODependencyScannerError.duplicateArchitecture(architecture)
            }
            let offset: Int
            let size: Int
            if is64 {
                offset = try checkedInt(readUInt64Checked(data, at: base + 8, endian: endian))
                size = try checkedInt(readUInt64Checked(data, at: base + 16, endian: endian))
            } else {
                offset = Int(try readUInt32Checked(data, at: base + 8, endian: endian))
                size = Int(try readUInt32Checked(data, at: base + 12, endian: endian))
            }
            guard offset >= 0, size > 0, offset <= data.count, size <= data.count - offset else {
                throw MachODependencyScannerError.truncated
            }
            let magic = readUInt32(data, at: offset, endian: .little)
            guard thinMagic.contains(magic) else { throw MachODependencyScannerError.invalidHeader }
            let slice = try scanSlice(
                data,
                offset: offset,
                size: size,
                endianIsBig: magic == 0xcefaedfe || magic == 0xcffaedfe
            )
            guard slice.architecture == architecture else { throw MachODependencyScannerError.invalidHeader }
            slices.append(slice)
        }
        return try report(from: slices)
    }

    private static func scanSlice(
        _ data: Data,
        offset: Int,
        size: Int,
        endianIsBig: Bool
    ) throws -> SliceReport {
        let endian: Endian = endianIsBig ? .big : .little
        let headerSize = readUInt32(data, at: offset, endian: endian) == 0xfeedfacf ||
            readUInt32(data, at: offset, endian: endian) == 0xcffaedfe ? 32 : 28
        guard size >= headerSize else { throw MachODependencyScannerError.truncated }
        let cpu = try readUInt32Checked(data, at: offset + 4, endian: endian)
        var result = SliceReport(architecture: try architectureName(cpu))
        let commandCount = Int(try readUInt32Checked(data, at: offset + 16, endian: endian))
        let commandBytes = Int(try readUInt32Checked(data, at: offset + 20, endian: endian))
        guard commandCount <= 4096, commandBytes <= size - headerSize else {
            throw MachODependencyScannerError.invalidLoadCommand
        }
        var cursor = offset + headerSize
        let end = cursor + commandBytes
        guard end <= offset + size else { throw MachODependencyScannerError.truncated }
        for _ in 0..<commandCount {
            guard cursor + 8 <= end else { throw MachODependencyScannerError.truncated }
            let command = try readUInt32Checked(data, at: cursor, endian: endian)
            let commandSize = Int(try readUInt32Checked(data, at: cursor + 4, endian: endian))
            guard commandSize >= 8, commandSize % 4 == 0, cursor + commandSize <= end else {
                throw MachODependencyScannerError.invalidLoadCommand
            }
            switch command & 0x7fff_ffff {
            case 0x0c, 0x18, 0x1f, 0x23:
                let nameOffset = Int(try readUInt32Checked(data, at: cursor + 8, endian: endian))
                let name = try loadCommandString(data, commandOffset: cursor, commandSize: commandSize, stringOffset: nameOffset)
                try validateDependency(name)
                result.dependencies.append(name)
            case 0x0d:
                let nameOffset = Int(try readUInt32Checked(data, at: cursor + 8, endian: endian))
                let name = try loadCommandString(data, commandOffset: cursor, commandSize: commandSize, stringOffset: nameOffset)
                result.installName = name
            case 0x1c:
                let pathOffset = Int(try readUInt32Checked(data, at: cursor + 8, endian: endian))
                let path = try loadCommandString(data, commandOffset: cursor, commandSize: commandSize, stringOffset: pathOffset)
                guard path == allowedRPath else { throw MachODependencyScannerError.forbiddenRPath(path) }
                result.rpaths.append(path)
            case 0x32:
                guard commandSize >= 24 else { throw MachODependencyScannerError.invalidLoadCommand }
                let version = try readUInt32Checked(data, at: cursor + 12, endian: endian)
                let formatted = formatVersion(version)
                try validateMinimumOS(formatted)
                result.minimumMacOSVersion = formatted
            case 0x24:
                guard commandSize >= 16 else { throw MachODependencyScannerError.invalidLoadCommand }
                let version = try readUInt32Checked(data, at: cursor + 8, endian: endian)
                let formatted = formatVersion(version)
                try validateMinimumOS(formatted)
                result.minimumMacOSVersion = formatted
            default:
                break
            }
            cursor += commandSize
        }
        guard cursor == end else { throw MachODependencyScannerError.invalidLoadCommand }
        return result
    }

    private static func report(from slices: [SliceReport]) throws -> MachODependencyReport {
        guard !slices.isEmpty else { throw MachODependencyScannerError.invalidHeader }
        let names = slices.compactMap(\.installName)
        if let first = names.first, names.dropFirst().contains(where: { $0 != first }) {
            throw MachODependencyScannerError.inconsistentInstallName
        }
        return MachODependencyReport(
            architectures: Array(Set(slices.map(\.architecture))).sorted(),
            minimumMacOSVersions: Array(Set(slices.compactMap(\.minimumMacOSVersion))).sorted(),
            installName: names.first,
            rpaths: Array(Set(slices.flatMap(\.rpaths))).sorted(),
            dependencies: Array(Set(slices.flatMap(\.dependencies))).sorted()
        )
    }

    private static func architectureName(_ cpu: UInt32) throws -> String {
        switch cpu {
        case 0x0100_000c: return "arm64"
        case 0x0100_0007: return "x86_64"
        default: throw MachODependencyScannerError.unknownArchitecture(cpu)
        }
    }

    private static func validateMinimumOS(_ version: String) throws {
        let components = version.split(separator: ".").compactMap { Int($0) }
        guard components.count >= 2, (components[0], components[1]) <= (13, 0) else {
            throw MachODependencyScannerError.unsupportedMinimumOS(version)
        }
    }

    private static func validateDependency(_ dependency: String) throws {
        if isSystemDependency(dependency) { return }
        let basename = String(dependency.dropFirst("@rpath/".count))
        guard dependency.hasPrefix("@rpath/"),
              !basename.isEmpty,
              basename.hasSuffix(".dylib"),
              !basename.contains("/"),
              !dependency.contains("/../"),
              !dependency.contains("//") else {
            throw MachODependencyScannerError.forbiddenDependency(dependency)
        }
    }

    private static func isSystemDependency(_ dependency: String) -> Bool {
        let components = dependency.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard dependency.hasPrefix("/"), components.count >= 4 else {
            return false
        }
        let prefix = Array(components[1...2])
        guard prefix == ["usr", "lib"] || prefix == ["System", "Library"] else {
            return false
        }
        return !components.dropFirst().contains { $0.isEmpty || $0 == "." || $0 == ".." }
    }

    private static func loadCommandString(
        _ data: Data,
        commandOffset: Int,
        commandSize: Int,
        stringOffset: Int
    ) throws -> String {
        guard stringOffset >= 8, stringOffset < commandSize else { throw MachODependencyScannerError.invalidLoadCommand }
        let start = commandOffset + stringOffset
        let end = commandOffset + commandSize
        guard start < end, end <= data.count else { throw MachODependencyScannerError.truncated }
        var cursor = start
        while cursor < end, data[cursor] != 0 { cursor += 1 }
        guard cursor < end, let value = String(data: data[start..<cursor], encoding: .utf8), !value.isEmpty else {
            throw MachODependencyScannerError.invalidLoadCommand
        }
        return value
    }

    private static func formatVersion(_ value: UInt32) -> String {
        let major = value >> 16
        let minor = (value >> 8) & 0xff
        let patch = value & 0xff
        return patch == 0 ? "\(major).\(minor)" : "\(major).\(minor).\(patch)"
    }

    private static func checkedInt(_ value: UInt64) throws -> Int {
        guard value <= UInt64(Int.max) else { throw MachODependencyScannerError.truncated }
        return Int(value)
    }

    private static func readUInt32Checked(_ data: Data, at offset: Int, endian: Endian) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else { throw MachODependencyScannerError.truncated }
        return readUInt32(data, at: offset, endian: endian)
    }

    private static func readUInt64Checked(_ data: Data, at offset: Int, endian: Endian) throws -> UInt64 {
        guard offset >= 0, offset + 8 <= data.count else { throw MachODependencyScannerError.truncated }
        let high = UInt64(readUInt32(data, at: offset + (endian == .big ? 0 : 4), endian: endian))
        let low = UInt64(readUInt32(data, at: offset + (endian == .big ? 4 : 0), endian: endian))
        return endian == .big ? (high << 32) | low : (high << 32) | low
    }

    private static func readUInt32(_ data: Data, at offset: Int, endian: Endian) -> UInt32 {
        let bytes = data[offset..<(offset + 4)].map(UInt32.init)
        if endian == .big {
            return (bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]
        }
        return bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24)
    }
}
