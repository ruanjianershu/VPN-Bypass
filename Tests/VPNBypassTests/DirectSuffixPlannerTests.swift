import XCTest
@testable import VPNBypassCore

final class DirectSuffixPlannerTests: XCTestCase {
    func testReturnsEnabledDirectSuffixesInRuleOrder() {
        let direct = Route(name: "Direct", egress: .direct)
        let vpn = Route(name: "VPN", egress: .vpnDefault)
        let rules = [
            Rule(matchType: .suffix, pattern: "*.B.Example.", routeId: direct.id, order: 20),
            Rule(matchType: .suffix, pattern: "a.example", routeId: direct.id, order: 10),
            Rule(matchType: .suffix, pattern: "ignored.example", routeId: vpn.id, order: 0)
        ]

        XCTAssertEqual(
            DirectSuffixPlanner.suffixes(rules: rules, routes: [direct, vpn]),
            ["a.example", "b.example"]
        )
    }

    func testDeduplicatesEquivalentWildcardForms() {
        let direct = Route(name: "Direct", egress: .direct)
        let rules = [
            Rule(matchType: .suffix, pattern: "*.Example.COM", routeId: direct.id, order: 0),
            Rule(matchType: .suffix, pattern: ".example.com.", routeId: direct.id, order: 1),
            Rule(matchType: .suffix, pattern: "example.com", routeId: direct.id, order: 2)
        ]

        XCTAssertEqual(
            DirectSuffixPlanner.suffixes(rules: rules, routes: [direct]),
            ["example.com"]
        )
    }

    func testIgnoresDisabledOrNonDirectRulesAndRoutes() {
        let direct = Route(name: "Direct", egress: .direct)
        let disabledDirect = Route(name: "Disabled Direct", egress: .direct, enabled: false)
        let vpn = Route(name: "VPN", egress: .vpnDefault)
        let missingRouteId = UUID()
        let rules = [
            Rule(matchType: .suffix, pattern: "disabled-rule.example", routeId: direct.id, enabled: false, order: 0),
            Rule(matchType: .suffix, pattern: "disabled-route.example", routeId: disabledDirect.id, order: 1),
            Rule(matchType: .suffix, pattern: "vpn.example", routeId: vpn.id, order: 2),
            Rule(matchType: .suffix, pattern: "missing.example", routeId: missingRouteId, order: 3),
            Rule(matchType: .domain, pattern: "exact.example", routeId: direct.id, order: 4)
        ]

        XCTAssertTrue(
            DirectSuffixPlanner.suffixes(
                rules: rules,
                routes: [direct, disabledDirect, vpn]
            ).isEmpty
        )
    }

    func testAcceptsSingleLabelPublicSuffixes() {
        let direct = Route(name: "Direct", egress: .direct)
        let rules = [
            Rule(matchType: .suffix, pattern: "*.CN", routeId: direct.id, order: 0)
        ]

        XCTAssertEqual(
            DirectSuffixPlanner.suffixes(rules: rules, routes: [direct]),
            ["cn"]
        )
    }

    func testRejectsUnsafeOrMalformedSuffixes() {
        let direct = Route(name: "Direct", egress: .direct)
        let invalid = [
            "", "*", "*cn*", "foo.*.com", "localhost", "*.local",
            "192.168.1.1", "2001:db8::1", "bad..example", "-bad.example",
            "bad-.example", "bad_name.example", String(repeating: "a", count: 64) + ".example"
        ]
        let rules = invalid.enumerated().map {
            Rule(matchType: .suffix, pattern: $0.element, routeId: direct.id, order: $0.offset)
        }

        XCTAssertTrue(
            DirectSuffixPlanner.suffixes(rules: rules, routes: [direct]).isEmpty
        )
    }
}
