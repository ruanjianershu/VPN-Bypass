import XCTest
@testable import VPNBypassCore

final class SuffixDNSLifecyclePlannerTests: XCTestCase {
    func testBuildsStateOnlyForConnectedReadyDirectSuffixRules() {
        let direct = Route(name: "Direct", egress: .direct)
        let rule = Rule(
            matchType: .suffix,
            pattern: "*.Example.COM",
            routeId: direct.id,
            order: 0
        )

        let state = SuffixDNSLifecyclePlanner.desiredState(
            customRoutingActive: true,
            isVPNConnected: true,
            helperReady: true,
            localGateway: "192.168.1.1",
            rules: [rule],
            routes: [direct],
            detectedDNS: "192.168.1.1",
            fallbackDNS: ["1.1.1.1", "https://dns.google/dns-query", "1.1.1.1"]
        )

        XCTAssertEqual(
            state,
            SuffixDNSLifecyclePlanner.State(
                suffixes: ["example.com"],
                upstreamServers: ["192.168.1.1", "1.1.1.1"],
                localGateway: "192.168.1.1"
            )
        )
    }

    func testDisconnectedMissingHelperOrMissingGatewayReturnsNil() {
        let direct = Route(name: "Direct", egress: .direct)
        let rule = Rule(matchType: .suffix, pattern: "example.com", routeId: direct.id, order: 0)

        for input in [
            (false, true, Optional("192.168.1.1")),
            (true, false, Optional("192.168.1.1")),
            (true, true, nil)
        ] {
            XCTAssertNil(SuffixDNSLifecyclePlanner.desiredState(
                customRoutingActive: true,
                isVPNConnected: input.0,
                helperReady: input.1,
                localGateway: input.2,
                rules: [rule],
                routes: [direct],
                detectedDNS: "192.168.1.1",
                fallbackDNS: ["1.1.1.1"]
            ))
        }
    }

    func testNoDirectSuffixOrNoRawIPv4UpstreamReturnsNil() {
        let vpn = Route(name: "VPN", egress: .vpnDefault)
        let rule = Rule(matchType: .suffix, pattern: "example.com", routeId: vpn.id, order: 0)

        XCTAssertNil(SuffixDNSLifecyclePlanner.desiredState(
            customRoutingActive: true,
            isVPNConnected: true,
            helperReady: true,
            localGateway: "192.168.1.1",
            rules: [rule],
            routes: [vpn],
            detectedDNS: nil,
            fallbackDNS: ["https://dns.google/dns-query"]
        ))
    }

    func testDormantCustomRulesDoNotRunInClassicModes() {
        let direct = Route(name: "Direct", egress: .direct)
        let rule = Rule(matchType: .suffix, pattern: "example.com", routeId: direct.id, order: 0)

        XCTAssertNil(SuffixDNSLifecyclePlanner.desiredState(
            customRoutingActive: false,
            isVPNConnected: true,
            helperReady: true,
            localGateway: "192.168.1.1",
            rules: [rule],
            routes: [direct],
            detectedDNS: "1.1.1.1",
            fallbackDNS: []
        ))
    }

    func testLoopbackAndMalformedDNSAreRejected() {
        XCTAssertEqual(
            SuffixDNSLifecyclePlanner.rawIPv4Servers([
                "127.0.0.1", "01.1.1.1", "8.8.8.8", "8.8.8.8", "256.1.1.1"
            ]),
            ["8.8.8.8"]
        )
    }
}
