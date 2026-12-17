import XCTest
import Darwin
@testable import JingCore

final class ProfileStoreAndRelayTests: XCTestCase {
    func testProfileStoreNeverWritesPlaintextPasswordAndEnforcesReentry() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("jing-mac-tests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let memCreds = InMemoryCredentialStore()
        let store = ProfileStore(directoryURL: tempDir, credentials: memCreds)

        let saved = try store.upsertProfile(
            name: "美国住宅 1",
            kind: .residentialSocks5,
            host: "38.147.20.11",
            port: 10808,
            username: "res_user",
            passwordInput: "SuperSecret_999!",
            udpMode: .residentialStun
        )

        let rawJSON = try String(contentsOf: store.workspaceFileURL, encoding: .utf8)
        XCTAssertFalse(rawJSON.contains("SuperSecret_999!"))
        XCTAssertEqual(try store.loadCredentials(for: saved.id)?.password, "SuperSecret_999!")

        _ = try store.upsertProfile(
            existingID: saved.id,
            name: "美国住宅 1（严控）",
            kind: .residentialSocks5,
            host: "38.147.20.11",
            port: 10808,
            username: "res_user",
            passwordInput: "",
            udpMode: .blockAll
        )
        XCTAssertEqual(try store.loadCredentials(for: saved.id)?.password, "SuperSecret_999!")

        XCTAssertThrowsError(try store.upsertProfile(
            existingID: saved.id,
            name: "美国住宅 2",
            kind: .residentialSocks5,
            host: "45.33.12.9",
            port: 10808,
            username: "res_user",
            passwordInput: "",
            udpMode: .residentialStun
        ))

        // 验证自定义桌面应用持久化
        let custom = CustomDesktopApp(displayName: "Cursor", bundlePath: "/Applications/Cursor.app", isChromiumBased: true)
        try store.addCustomApp(custom)
        XCTAssertEqual(store.loadWorkspace().settings.customApps.count, 1)
        try store.removeCustomApp(id: custom.id)
        XCTAssertTrue(store.loadWorkspace().settings.customApps.isEmpty)
    }

    func testSelfCheckRunnerPassesCoreOfflineChecks() {
        let report = SelfCheckRunner.run(credentials: InMemoryCredentialStore())
        // 离线 SwiftPM 单元测试环境没有 .app 打包内嵌助手，也可能无外网硬件网卡，校验 6 项纯离线核心项
        let offlineIDs: Set<String> = ["policy", "doh_codec", "stun_codec", "region_sync", "pf_builder", "keychain"]
        let coreItems = report.items.filter { offlineIDs.contains($0.id) }
        XCTAssertEqual(coreItems.count, 6)
        for item in coreItems {
            XCTAssertTrue(item.passed, "自检项 \(item.title) 未通过：\(item.detail)")
        }
    }

    func testLocalRelayRejectsNon443AndKillSwitchReturns503() async throws {
        let profile = ProxyProfile(
            name: "模拟住宅",
            kind: .residentialSocks5,
            host: "38.147.20.11",
            port: 10808,
            username: "u",
            hasPassword: true,
            udpMode: .blockAll
        )
        let target = try ResolvedProxyTarget(
            profile: profile,
            resolvedIPv4: "38.147.20.11",
            credentials: ProxyCredentials(username: "u", password: "p")
        )
        let dialer = StubDialer(target: target)
        let dns = SecureDnsClient(dialer: dialer)
        let region = try BrowserRegion.parse(jsonText: #"{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/New_York"}"#)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { ("38.147.20.11", "EWR") }
        )
        let relay = LocalRelayServer(
            mode: .browserStrict,
            dialer: dialer,
            dns: dns,
            monitor: monitor,
            stunRelay: nil,
            udpMode: .blockAll
        )
        let port = try await relay.start()
        defer { relay.stop() }

        let client1 = try await RawTcpStream.connect(host: "127.0.0.1", port: port, timeoutSeconds: 4.0)
        defer { client1.close() }
        try await client1.write(Data("CONNECT claude.ai:8443 HTTP/1.1\r\nHost: claude.ai:8443\r\n\r\n".utf8))
        let resp1 = try await client1.readUntil(delimiter: Data([0x0D, 0x0A, 0x0D, 0x0A]), timeoutSeconds: 4.0)
        XCTAssertTrue((String(data: resp1, encoding: .ascii) ?? "").hasPrefix("HTTP/1.1 403"))

        relay.tripKillSwitch(reason: "测试触发熔断")
        let client2 = try await RawTcpStream.connect(host: "127.0.0.1", port: port, timeoutSeconds: 4.0)
        defer { client2.close() }
        try await client2.write(Data("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n".utf8))
        let resp2 = try await client2.readUntil(delimiter: Data([0x0D, 0x0A, 0x0D, 0x0A]), timeoutSeconds: 4.0)
        XCTAssertTrue((String(data: resp2, encoding: .ascii) ?? "").hasPrefix("HTTP/1.1 503"))
    }

    func testPacketTunnelTransparentDnsBlocksDoTAndRejectsSocks5InBrowserStrict() async throws {
        let profile = ProxyProfile(
            name: "模拟全机住宅",
            kind: .residentialSocks5,
            host: "38.147.20.11",
            port: 10808,
            username: "u",
            hasPassword: true,
            udpMode: .blockAll
        )
        let target = try ResolvedProxyTarget(
            profile: profile,
            resolvedIPv4: "38.147.20.11",
            credentials: ProxyCredentials(username: "u", password: "p")
        )
        let dialer = StubDialer(target: target)
        let dns = SecureDnsClient(dialer: dialer) { queryPacket in
            let incoming = try DnsWireCodec.parseIncomingQuery(queryPacket)
            return DnsWireCodec.buildAReply(for: incoming, ipv4: "104.18.32.7", ttl: 30)
        }
        let region = try BrowserRegion.parse(jsonText: #"{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/New_York"}"#)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { ("38.147.20.11", "EWR") }
        )

        // 1. 验证 .browserStrict 拒绝 SOCKS5 (0x05)
        let strictRelay = LocalRelayServer(
            mode: .browserStrict,
            dialer: dialer,
            dns: dns,
            monitor: monitor,
            stunRelay: nil,
            udpMode: .blockAll
        )
        let strictPort = try await strictRelay.start()
        defer { strictRelay.stop() }
        let s5Client = try await RawTcpStream.connect(host: "127.0.0.1", port: strictPort, timeoutSeconds: 4.0)
        defer { s5Client.close() }
        try await s5Client.write(Data([0x05, 0x01, 0x00]))
        let s5Reply = try? await s5Client.readSome(maxBytes: 16, timeoutSeconds: 2.0)
        XCTAssertTrue(s5Reply == nil || s5Reply?.isEmpty == true)

        // 2. 验证 .packetTunnel 阻断 TCP 853 (DoT) 并透明劫持任意外部 IP 的 TCP/UDP 53 端口
        let tunnelRelay = LocalRelayServer(
            mode: .packetTunnel(virtualDnsIP: FirewallRuleBuilder.virtualDnsIP),
            dialer: dialer,
            dns: dns,
            monitor: monitor,
            stunRelay: nil,
            udpMode: .blockAll
        )
        let tunnelPort = try await tunnelRelay.start()
        defer { tunnelRelay.stop() }

        // 2a. 阻断外部 DoT (1.1.1.1:853)
        let dotClient = try await RawTcpStream.connect(host: "127.0.0.1", port: tunnelPort, timeoutSeconds: 4.0)
        defer { dotClient.close() }
        try await dotClient.write(Data([0x05, 0x01, 0x00]))
        let dotGreeting = try await dotClient.readExact(2, timeoutSeconds: 3.0)
        XCTAssertEqual(dotGreeting, Data([0x05, 0x00]))
        // CONNECT 1.1.1.1:853 (0x0355)
        try await dotClient.write(Data([0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x03, 0x55]))
        let dotResp = try await dotClient.readExact(10, timeoutSeconds: 3.0)
        XCTAssertEqual(dotResp[1], 0x02)

        // 2b. 透明劫持 UDP 53（目标 8.8.8.8:53），回包源 IP 伪装为 8.8.8.8:53
        let udpCtrl = try await RawTcpStream.connect(host: "127.0.0.1", port: tunnelPort, timeoutSeconds: 4.0)
        defer { udpCtrl.close() }
        try await udpCtrl.write(Data([0x05, 0x01, 0x00]))
        _ = try await udpCtrl.readExact(2, timeoutSeconds: 3.0)
        try await udpCtrl.write(Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        let assocResp = try await udpCtrl.readExact(10, timeoutSeconds: 3.0)
        XCTAssertEqual(assocResp[1], 0x00)
        let udpPort = (UInt16(assocResp[8]) << 8) | UInt16(assocResp[9])
        XCTAssertGreaterThan(udpPort, 0)

        let query = try DnsWireCodec.buildAQuery(host: "claude.ai")
        guard let wrappedQuery = Socks5UdpPacket.wrap(ipv4: "8.8.8.8", port: 53, payload: query) else {
            XCTFail("无法封装 SOCKS5 UDP DNS 查询")
            return
        }

        let ufd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        XCTAssertGreaterThanOrEqual(ufd, 0)
        defer { Darwin.close(ufd) }
        var tv = timeval(tv_sec: 3, tv_usec: 0)
        _ = withUnsafePointer(to: &tv) {
            Darwin.setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }
        var dest = sockaddr_in()
        dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dest.sin_family = sa_family_t(AF_INET)
        dest.sin_port = udpPort.bigEndian
        dest.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let sent = wrappedQuery.withUnsafeBytes { raw -> Int in
            guard let ptr = raw.baseAddress else { return -1 }
            return withUnsafePointer(to: &dest) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.sendto(ufd, ptr, wrappedQuery.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        XCTAssertEqual(sent, wrappedQuery.count)

        var rbuf = [UInt8](repeating: 0, count: 4096)
        let rbufLen = rbuf.count
        let recvd = Darwin.recv(ufd, &rbuf, rbufLen, 0)
        XCTAssertGreaterThan(recvd, 10)
        if recvd > 10, let unwrapped = Socks5UdpPacket.unwrap(Data(rbuf[0..<recvd])) {
            XCTAssertEqual(unwrapped.address, "8.8.8.8")
            XCTAssertEqual(unwrapped.port, 53)
            let parsed = try DnsWireCodec.parseAResponse(unwrapped.payload, expectedHost: "claude.ai")
            XCTAssertEqual(parsed.ipv4, "104.18.32.7")
        } else {
            XCTFail("未收到透明劫持 DNS 的 SOCKS5 UDP 应答")
        }

        // 2c. 触发熔断后拒绝新的 UDP ASSOCIATE
        tunnelRelay.tripKillSwitch(reason: "测试 UDP 熔断")
        let udpCtrl2 = try await RawTcpStream.connect(host: "127.0.0.1", port: tunnelPort, timeoutSeconds: 4.0)
        defer { udpCtrl2.close() }
        try await udpCtrl2.write(Data([0x05, 0x01, 0x00]))
        _ = try await udpCtrl2.readExact(2, timeoutSeconds: 3.0)
        try await udpCtrl2.write(Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        let assocResp2 = try await udpCtrl2.readExact(10, timeoutSeconds: 3.0)
        XCTAssertEqual(assocResp2[1], 0x02)
    }

    func testSecureDnsClientSlotHandoffAndCancellation() async throws {
        let profile = ProxyProfile(
            name: "槽位测试",
            kind: .residentialSocks5,
            host: "38.147.20.11",
            port: 10808,
            username: "u",
            hasPassword: true,
            udpMode: .blockAll
        )
        let target = try ResolvedProxyTarget(
            profile: profile,
            resolvedIPv4: "38.147.20.11",
            credentials: ProxyCredentials(username: "u", password: "p")
        )
        let dialer = StubDialer(target: target)
        let dns = SecureDnsClient(dialer: dialer) { queryPacket in
            try await Task.sleep(nanoseconds: 50_000_000)
            let incoming = try DnsWireCodec.parseIncomingQuery(queryPacket)
            return DnsWireCodec.buildAReply(for: incoming, ipv4: "104.18.32.7", ttl: 30)
        }

        var tasks: [Task<DnsAnswer, Error>] = []
        for idx in 0..<10 {
            let host = "node\(idx).cloudflare.com"
            tasks.append(Task {
                try await dns.resolvePublicIPv4(host: host)
            })
        }
        // 取消后半段排队任务，验证队列清理且不死锁/不漏槽位
        tasks[7].cancel()
        tasks[8].cancel()

        var succeeded = 0
        for idx in 0..<10 {
            if let ans = try? await tasks[idx].value, ans.ipv4 == "104.18.32.7" {
                succeeded += 1
            }
        }
        XCTAssertGreaterThanOrEqual(succeeded, 8)
    }

    func testWebRtcAuditDistinguishesBlockedVsScriptError() {
        let blocked = ExitAuditRunner.evaluateWebRtcRecord("blocked", expectedBaselineIP: "38.147.20.11")
        XCTAssertTrue(blocked.passed)

        let scriptErr = ExitAuditRunner.evaluateWebRtcRecord("error:WKErrorDomain", expectedBaselineIP: "38.147.20.11")
        XCTAssertFalse(scriptErr.passed)

        let js = ExitAuditRunner.webRtcIceProbeJS
        if let tryIdx = js.range(of: "try {"), let ctorIdx = js.range(of: "new RTCPeerConnection") {
            XCTAssertLessThan(tryIdx.lowerBound, ctorIdx.lowerBound)
        } else {
            XCTFail("webRtcIceProbeJS 必须将 new RTCPeerConnection 置于 try 块内")
        }
    }
}

private final class StubDialer: UpstreamTunnelDialing, @unchecked Sendable {
    let target: ResolvedProxyTarget
    var label: String { "模拟拨号" }
    init(target: ResolvedProxyTarget) { self.target = target }
    func openRawTunnel(toIPv4 ipv4: String, port: UInt16, timeoutSeconds: TimeInterval) async throws -> RawTcpStream {
        throw JingError.destinationRefused("测试桩不建立外网连接")
    }
    func openUdpAssociate(timeoutSeconds: TimeInterval) async throws -> (control: RawTcpStream, relayIPv4: String, relayPort: UInt16) {
        throw JingError.stunUnsupported
    }
}
