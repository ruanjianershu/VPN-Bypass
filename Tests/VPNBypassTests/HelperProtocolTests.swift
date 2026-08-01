import XCTest
import Foundation
@testable import VPNBypassCore

final class HelperProtocolConstantsTests: XCTestCase {

    func testHelperVersion() {
        XCTAssertFalse(HelperConstants.helperVersion.isEmpty)
    }

    func testHelperVersionIsSemver() {
        let parts = HelperConstants.helperVersion.split(separator: ".")
        XCTAssertEqual(parts.count, 3)
        for part in parts {
            XCTAssertNotNil(Int(part), "\(part) is not a number")
        }
    }

    func testBundleID() {
        XCTAssertEqual(HelperConstants.bundleID, "com.geiserx.vpnbypass.helper")
    }

    func testHostMarkerStart() {
        XCTAssertTrue(HelperConstants.hostMarkerStart.hasPrefix("#"))
        XCTAssertTrue(HelperConstants.hostMarkerStart.contains("VPN-BYPASS"))
        XCTAssertTrue(HelperConstants.hostMarkerStart.contains("START"))
    }

    func testHostMarkerEnd() {
        XCTAssertTrue(HelperConstants.hostMarkerEnd.hasPrefix("#"))
        XCTAssertTrue(HelperConstants.hostMarkerEnd.contains("VPN-BYPASS"))
        XCTAssertTrue(HelperConstants.hostMarkerEnd.contains("END"))
    }

    func testHostMarkersAreDifferent() {
        XCTAssertNotEqual(HelperConstants.hostMarkerStart, HelperConstants.hostMarkerEnd)
    }

    func testMachServiceName() {
        XCTAssertEqual(kHelperToolMachServiceName, "com.geiserx.vpnbypass.helper")
    }

    func testMachServiceNameMatchesBundleID() {
        XCTAssertEqual(kHelperToolMachServiceName, HelperConstants.bundleID)
    }

    func testOpenConnectProcessSelectorsAreExposedThroughConfiguredXPCInterface() {
        let interface = HelperProtocolXPCInterface.makeInterface()
        XCTAssertNotNil(interface)
        XCTAssertNotNil(#selector(HelperProtocol.installBundledOpenConnectRuntime(withReply:)))
        XCTAssertNotNil(#selector(HelperProtocol.getOpenConnectRuntimeStatus(withReply:)))
        XCTAssertNotNil(#selector(HelperProtocol.startOpenConnect(requestData:passwordData:withReply:)))
        XCTAssertNotNil(#selector(HelperProtocol.renewOpenConnectLease(requestData:withReply:)))
        XCTAssertNotNil(#selector(HelperProtocol.getOpenConnectStatus(requestData:withReply:)))
        XCTAssertNotNil(#selector(HelperProtocol.stopOpenConnect(requestData:withReply:)))
        XCTAssertTrue(interface.replyClasses(for: #selector(HelperProtocol.installBundledOpenConnectRuntime(withReply:)), at: 1).containsClass(NSString.self))
        XCTAssertTrue(interface.replyClasses(for: #selector(HelperProtocol.getOpenConnectRuntimeStatus(withReply:)), at: 0).containsClass(NSData.self))
        XCTAssertTrue(interface.replyClasses(for: #selector(HelperProtocol.getOpenConnectRuntimeStatus(withReply:)), at: 1).containsClass(NSString.self))
    }
}

private extension NSXPCInterface {
    func replyClasses(for selector: Selector, at index: Int) -> Set<AnyHashable> {
        classes(for: selector, argumentIndex: index, ofReply: true)
    }
}

private extension Set where Element == AnyHashable {
    func containsClass(_ expected: AnyClass) -> Bool {
        contains { item in
            guard let actual = item.base as? AnyClass else { return false }
            return ObjectIdentifier(actual) == ObjectIdentifier(expected)
        }
    }
}
