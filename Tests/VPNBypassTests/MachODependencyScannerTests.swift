import Foundation
import XCTest
@testable import VPNBypassCore

final class MachODependencyScannerTests: XCTestCase {
    func testScannerAcceptsUniversalRuntimeAndAllowedRPath() throws {
        let report = try MachODependencyScanner.scan(makeFat(
            makeThin(cpu: 0x0100_000c, dependency: "@rpath/libopenconnect.5.dylib"),
            makeThin(cpu: 0x0100_0007, dependency: "@rpath/libopenconnect.5.dylib")
        ))
        XCTAssertEqual(report.architectures, ["arm64", "x86_64"])
        XCTAssertEqual(report.rpaths, ["@executable_path/../lib"])
        XCTAssertEqual(report.dependencies, ["@rpath/libopenconnect.5.dylib"])
        XCTAssertEqual(report.minimumMacOSVersions, ["13.0"])
    }

    func testScannerRejectsHomebrewAndUnsupportedMinimumOS() {
        XCTAssertThrowsError(try MachODependencyScanner.scan(
            makeThin(cpu: 0x0100_000c, dependency: "/opt/homebrew/lib/libx.dylib")
        ))
        XCTAssertThrowsError(try MachODependencyScanner.scan(
            makeThin(cpu: 0x0100_000c, dependency: "@rpath/libx.dylib", minos: 14 << 16)
        ))
    }

    func testScannerRejectsUnknownArchitectureAndMalformedCommand() {
        XCTAssertThrowsError(try MachODependencyScanner.scan(makeThin(cpu: 0x1234, dependency: "@rpath/libx.dylib")))
        var malformed = makeThin(cpu: 0x0100_000c, dependency: "@rpath/libx.dylib")
        malformed[36] = 0xff
        XCTAssertThrowsError(try MachODependencyScanner.scan(malformed))
    }

    private func makeThin(cpu: UInt32, dependency: String, minos: UInt32 = 13 << 16) -> Data {
        let commands: [Data] = [
            command(type: 0x32, body: uint32(1) + uint32(minos) + uint32(minos) + uint32(0)),
            stringCommand(type: 0x1c, value: "@executable_path/../lib"),
            stringCommand(type: 0x0c, value: dependency)
        ]
        let body = commands.reduce(into: Data()) { $0.append($1) }
        var header = uint32(0xfeedfacf) + uint32(cpu) + uint32(0) + uint32(2)
            + uint32(UInt32(commands.count)) + uint32(UInt32(body.count)) + uint32(0) + uint32(0)
        header.append(body)
        return header
    }

    private func makeFat(_ arm: Data, _ intel: Data) -> Data {
        let headerSize = 8 + 2 * 20
        let armOffset = align(headerSize, to: 0x1000)
        let intelOffset = align(armOffset + arm.count, to: 0x1000)
        var result = uint32BE(0xcafebabe) + uint32BE(2)
        result += uint32BE(0x0100_000c) + uint32BE(0) + uint32BE(UInt32(armOffset))
            + uint32BE(UInt32(arm.count)) + uint32BE(12)
        result += uint32BE(0x0100_0007) + uint32BE(3) + uint32BE(UInt32(intelOffset))
            + uint32BE(UInt32(intel.count)) + uint32BE(12)
        result.append(Data(repeating: 0, count: armOffset - result.count))
        result.append(arm)
        result.append(Data(repeating: 0, count: intelOffset - result.count))
        result.append(intel)
        return result
    }

    private func align(_ value: Int, to alignment: Int) -> Int {
        (value + alignment - 1) & ~(alignment - 1)
    }

    private func command(type: UInt32, body: Data) -> Data {
        let rawSize = 8 + body.count
        let size = align(rawSize, to: 4)
        var data = uint32(type) + uint32(UInt32(size))
        data.append(body)
        data.append(Data(repeating: 0, count: size - rawSize))
        return data
    }

    private func stringCommand(type: UInt32, value: String) -> Data {
        var body = uint32(12)
        body.append(Data(value.utf8)); body.append(0)
        return command(type: type, body: body)
    }

    private func uint32(_ value: UInt32) -> Data {
        var value = value.littleEndian
        return Data(bytes: &value, count: 4)
    }

    private func uint32BE(_ value: UInt32) -> Data {
        var value = value.bigEndian
        return Data(bytes: &value, count: 4)
    }
}
