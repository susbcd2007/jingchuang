import XCTest
@testable import JingCore

final class FirewallRuleBuilderTests: XCTestCase {
    func testNormalPfRulesArePureAsciiAndLockPhysicalEgress() throws {
        let rules = try FirewallRuleBuilder.buildPfAnchorRules(spec: .init(
            physicalInterface: "en0",
            utunInterface: "utun12",
            gatewayIPv4: "38.147.20.11",
            gatewayPort: 10808,
            stunRelayIPv4: "38.147.20.12",
            stunRelayPort: 45123,
            blackholeMode: false
        ))

        XCTAssertEqual(FirewallRuleBuilder.pfAnchorName, "com.apple/000.jingchuang")
        XCTAssertTrue(rules.unicodeScalars.allSatisfy(\.isASCII))
        XCTAssertTrue(rules.contains("pass quick on lo0 all"))
        XCTAssertTrue(rules.contains("pass quick on utun12 inet all"))
        XCTAssertTrue(rules.contains("block drop quick on utun12 inet6 all"))
        XCTAssertTrue(rules.contains("pass out quick on en0 inet proto tcp to 38.147.20.11 port 10808 flags any keep state"))
        XCTAssertTrue(rules.contains("pass out quick on en0 inet proto udp to 38.147.20.12 port 45123 keep state"))
        XCTAssertTrue(rules.contains("block drop out quick inet6 all"))
        XCTAssertTrue(rules.contains("block drop out quick inet proto { tcp udp } to any port 53"))
        XCTAssertTrue(rules.contains("block drop out quick inet all"))
    }

    func testBlackholePfRulesDropAllNonLoopbackTraffic() throws {
        let rules = try FirewallRuleBuilder.buildPfAnchorRules(spec: .init(
            physicalInterface: "en0",
            utunInterface: "utun12",
            gatewayIPv4: "38.147.20.11",
            gatewayPort: 10808,
            blackholeMode: true
        ))

        XCTAssertEqual(FirewallRuleBuilder.pfAnchorName, "com.apple/000.jingchuang")
        XCTAssertTrue(rules.unicodeScalars.allSatisfy(\.isASCII))
        XCTAssertTrue(rules.contains("pass quick on lo0 all"))
        XCTAssertTrue(rules.contains("block drop quick on utun12 all"))
        XCTAssertFalse(rules.contains("38.147.20.11"))
        XCTAssertTrue(rules.contains("block drop out quick inet all"))
    }

    func testPfBuilderRejectsInjectionAndPrivateGateway() {
        XCTAssertThrowsError(try FirewallRuleBuilder.buildPfAnchorRules(spec: .init(
            physicalInterface: "en0; rm -rf /",
            utunInterface: "utun12",
            gatewayIPv4: "38.147.20.11",
            gatewayPort: 1080
        )))
        XCTAssertThrowsError(try FirewallRuleBuilder.buildPfAnchorRules(spec: .init(
            physicalInterface: "en0",
            utunInterface: "en1",
            gatewayIPv4: "38.147.20.11",
            gatewayPort: 1080
        )))
        XCTAssertThrowsError(try FirewallRuleBuilder.buildPfAnchorRules(spec: .init(
            physicalInterface: "en0",
            utunInterface: "utun12",
            gatewayIPv4: "192.168.1.1",
            gatewayPort: 1080
        )))
    }

    func testHevMacYAMLIsPureAsciiAndBindsLoopback() throws {
        let yaml = try FirewallRuleBuilder.buildHevMacYAML(utunName: "utun14", localSocksPort: 19080)
        XCTAssertTrue(yaml.unicodeScalars.allSatisfy(\.isASCII))
        XCTAssertTrue(yaml.contains("name: utun14"))
        XCTAssertTrue(yaml.contains("port: 19080"))
        XCTAssertTrue(yaml.contains("address: 127.0.0.1"))
        XCTAssertTrue(yaml.contains("udp: 'udp'"))
    }
}
