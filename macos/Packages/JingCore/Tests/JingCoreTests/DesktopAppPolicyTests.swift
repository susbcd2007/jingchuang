import XCTest
@testable import JingCore

final class DesktopAppPolicyTests: XCTestCase {
    func testChromiumBrowserArgumentsEnforceNoLocalDnsAndCdpPipe() throws {
        let region = try BrowserRegion.parse(
            jsonText: #"{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/Phoenix"}"#
        )
        let args = DesktopAppPolicy.buildChromiumBrowserArguments(
            userDataDir: "/tmp/jing-session-test",
            localRelayPort: 23456,
            region: region,
            useRemoteDebuggingPipe: true,
            initialURL: "https://ip123.in/zh/claude-ai/"
        )

        XCTAssertTrue(args.contains("--user-data-dir=/tmp/jing-session-test"))
        XCTAssertTrue(args.contains("--incognito"))
        XCTAssertTrue(args.contains("--disable-quic"))
        XCTAssertTrue(args.contains("--proxy-server=http://127.0.0.1:23456"))
        XCTAssertTrue(args.contains("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"))
        XCTAssertTrue(args.contains("--proxy-bypass-list=<-loopback>"))
        XCTAssertTrue(args.contains("--remote-debugging-pipe"))
        XCTAssertTrue(args.contains("--lang=en-US"))
        if let idx = args.firstIndex(of: "-AppleLanguages"), idx + 1 < args.count {
            XCTAssertEqual(args[idx + 1], "(\"en-US\")")
        } else {
            XCTFail("macOS Chrome/Edge 参数必须携带 -AppleLanguages")
        }
        XCTAssertEqual(args.last, "about:blank")
    }

    func testIsolatedEnvironmentStripsStaleProxyAndAppliesTimezone() throws {
        let region = try BrowserRegion.parse(
            jsonText: #"{"ip":"38.147.20.11","country_code":"JP","region":"Tokyo","city":"Tokyo","time_zone":"Asia/Tokyo"}"#
        )
        let env = DesktopAppPolicy.buildIsolatedEnvironment(
            base: [
                "PATH": "/usr/bin",
                "HTTP_PROXY": "http://127.0.0.1:7890",
                "all_proxy": "socks5://127.0.0.1:7890"
            ],
            localRelayPort: 24567,
            region: region
        )

        XCTAssertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:24567")
        XCTAssertEqual(env["ALL_PROXY"], "socks5h://127.0.0.1:24567")
        XCTAssertEqual(env["NO_PROXY"], "127.0.0.1,localhost")
        XCTAssertEqual(env["TZ"], "Asia/Tokyo")
        XCTAssertEqual(env["LANG"], "ja_JP.UTF-8")
    }

    func testCdpProtocolCodecFramesAndLocaleCandidates() throws {
        XCTAssertEqual(CdpProtocolCodec.localeCandidates(for: "zh-TW"), ["zh-Hant-TW", "zh-TW", "zh_Hant_TW"])
        XCTAssertEqual(CdpProtocolCodec.localeCandidates(for: "en-US"), ["en-US", "en_US"])

        let frame1 = try CdpProtocolCodec.encodeCommand(id: 1, method: "Target.setAutoAttach", params: CdpProtocolCodec.rootAutoAttachParams())
        let frame2 = try CdpProtocolCodec.encodeCommand(id: 2, method: "Emulation.setTimezoneOverride", params: ["timezoneId": "America/New_York"], sessionId: "S1")
        XCTAssertEqual(frame1.last, 0x00)
        XCTAssertEqual(frame2.last, 0x00)

        var combined = Data()
        combined.append(frame1)
        combined.append(frame2)

        var acc = CdpProtocolCodec.FrameAccumulator()
        let splitIdx = combined.count / 2
        let partA = try acc.append(Data(combined[..<splitIdx]))
        let partB = try acc.append(Data(combined[splitIdx...]))
        let allFrames = partA + partB
        XCTAssertEqual(allFrames.count, 2)

        let obj2 = try JSONSerialization.jsonObject(with: allFrames[1]) as? [String: Any]
        XCTAssertEqual(obj2?["id"] as? Int, 2)
        XCTAssertEqual(obj2?["sessionId"] as? String, "S1")
    }
}
