import XCTest
@testable import JingCore

final class PolicyTests: XCTestCase {
    func testCanonicalPublicIPv4Validation() {
        XCTAssertTrue(Policy.isCanonicalPublicIPv4("1.1.1.1"))
        XCTAssertTrue(Policy.isCanonicalPublicIPv4("38.147.20.11"))
        XCTAssertTrue(Policy.isCanonicalPublicIPv4("8.8.8.8"))

        // 私网、回环、CGNAT、Fake-IP、组播与前导零均应拦截
        let rejected = [
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "100.127.255.254",
            "127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.254",
            "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
            "198.18.0.1", "198.19.255.254", "198.51.100.1", "203.0.113.1",
            "224.0.0.1", "255.255.255.255", "01.1.1.1", "1.1.1.01", "1.1.1", "::1"
        ]
        for ip in rejected {
            XCTAssertFalse(Policy.isCanonicalPublicIPv4(ip), "应当拒绝非公网或非规范地址：\(ip)")
        }
    }

    func testHostValidation() throws {
        XCTAssertEqual(try Policy.validateHost("Claude.AI"), "claude.ai")
        XCTAssertEqual(try Policy.validateHost("stun.l.google.com."), "stun.l.google.com")
        XCTAssertEqual(try Policy.validateHost("1.1.1.1", allowPublicIP: true), "1.1.1.1")

        XCTAssertThrowsError(try Policy.validateHost("1.1.1.1", allowPublicIP: false))
        XCTAssertThrowsError(try Policy.validateHost("192.168.1.1", allowPublicIP: true))
        XCTAssertThrowsError(try Policy.validateHost("localhost"))
        XCTAssertThrowsError(try Policy.validateHost("router.local"))
        XCTAssertThrowsError(try Policy.validateHost("nas.lan"))
        XCTAssertThrowsError(try Policy.validateHost("corp.internal"))
        XCTAssertThrowsError(try Policy.validateHost("bad_host.com"))
    }

    func testBrowserURLValidation() throws {
        let valid1 = try Policy.validateBrowserURL("claude.ai/chats")
        XCTAssertEqual(valid1.absoluteString, "https://claude.ai/chats")
        let valid2 = try Policy.validateBrowserURL("https://ip123.in/zh/claude-ai/")
        XCTAssertEqual(valid2.absoluteString, "https://ip123.in/zh/claude-ai/")

        XCTAssertThrowsError(try Policy.validateBrowserURL("http://claude.ai"))
        XCTAssertThrowsError(try Policy.validateBrowserURL("https://claude.ai:8443/"))
        XCTAssertThrowsError(try Policy.validateBrowserURL("https://1.1.1.1/"))
        XCTAssertThrowsError(try Policy.validateBrowserURL("https://user:pass@claude.ai/"))
        XCTAssertThrowsError(try Policy.validateBrowserURL("https://claude.ai/path with space"))
        XCTAssertThrowsError(try Policy.validateBrowserURL("file:///etc/passwd"))
    }

    func testParseConnectAndHttpProxyRewrite() throws {
        let target = try Policy.parseConnectRequest(
            "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n",
            allowAllPorts: false,
            allowPublicIP: false
        )
        XCTAssertEqual(target, ConnectTarget(host: "claude.ai", port: 443, isIPv4: false))

        // 浏览器严格模式禁止非 443 端口与 IP 字面量
        XCTAssertThrowsError(try Policy.parseConnectRequest(
            "CONNECT claude.ai:8443 HTTP/1.1\r\nHost: claude.ai:8443\r\n\r\n",
            allowAllPorts: false,
            allowPublicIP: false
        ))
        XCTAssertThrowsError(try Policy.parseConnectRequest(
            "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n",
            allowAllPorts: false,
            allowPublicIP: false
        ))

        let (httpTarget, rewritten) = try Policy.parseHttpProxyRequest(
            "GET http://example.org/test?a=1 HTTP/1.1\r\nHost: example.org\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic secret\r\nAccept: */*\r\n\r\n"
        )
        XCTAssertEqual(httpTarget, ConnectTarget(host: "example.org", port: 80, isIPv4: false))
        XCTAssertTrue(rewritten.hasPrefix("GET /test?a=1 HTTP/1.1\r\n"))
        XCTAssertFalse(rewritten.contains("Proxy-Authorization"))
        XCTAssertFalse(rewritten.contains("Proxy-Connection"))
        XCTAssertTrue(rewritten.contains("Accept: */*\r\n"))
    }
}
