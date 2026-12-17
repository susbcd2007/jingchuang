import XCTest
import Network
@testable import JingCore

final class ProfileStoreAndRelayTests: XCTestCase {
    func testProfileStoreNeverWritesPlaintextPasswordAndEnforcesReentry() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("jing-tests-\(UUID().uuidString)", isDirectory: true)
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

        // 验证 JSON 文件不包含明文密码
        let rawJSON = try String(contentsOf: store.workspaceFileURL, encoding: .utf8)
        XCTAssertFalse(rawJSON.contains("SuperSecret_999!"))
        XCTAssertEqual(try store.loadCredentials(for: saved.id)?.password, "SuperSecret_999!")

        // 同网关同账号仅改名称/UDP 策略时，密码留空应安全复用原密码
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

        // 更换网关地址时密码留空必须报错，防止把旧密码误发往新网关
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
    }

    func testSelfCheckRunnerPassesWithInMemoryCredentials() {
        let report = SelfCheckRunner.run(credentials: InMemoryCredentialStore())
        // 离线单元测试环境不强制要求签名 App Group，但核心前 5 项必须全部通过
        let coreItems = report.items.filter { $0.id != "app_group" }
        XCTAssertEqual(coreItems.count, 5)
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

        // 1. 隔离浏览器严格模式下请求非 443 端口应被 403 拒绝
        let client1 = try await RawTcpStream.connect(host: "127.0.0.1", port: port, timeoutSeconds: 4.0)
        defer { client1.close() }
        try await client1.write(Data("CONNECT claude.ai:8443 HTTP/1.1\r\nHost: claude.ai:8443\r\n\r\n".utf8))
        let resp1 = try await client1.readUntil(delimiter: Data([0x0D, 0x0A, 0x0D, 0x0A]), timeoutSeconds: 4.0)
        XCTAssertTrue((String(data: resp1, encoding: .ascii) ?? "").hasPrefix("HTTP/1.1 403"))

        // 2. 隔离浏览器严格模式必须直接拒绝 SOCKS5 (0x05) 握手
        let socksClient = try await RawTcpStream.connect(host: "127.0.0.1", port: port, timeoutSeconds: 4.0)
        defer { socksClient.close() }
        try await socksClient.write(Data([0x05, 0x01, 0x00]))
        let socksReply = try? await socksClient.readSome(maxBytes: 16, timeoutSeconds: 2.0)
        XCTAssertTrue(socksReply == nil || socksReply?.isEmpty == true, "browserStrict 模式不得回复 SOCKS5 握手")

        // 3. 触发黑洞熔断后，合法 443 请求也必须被 503 拦截
        relay.tripKillSwitch(reason: "测试触发熔断")
        let client2 = try await RawTcpStream.connect(host: "127.0.0.1", port: port, timeoutSeconds: 4.0)
        defer { client2.close() }
        try await client2.write(Data("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n".utf8))
        let resp2 = try await client2.readUntil(delimiter: Data([0x0D, 0x0A, 0x0D, 0x0A]), timeoutSeconds: 4.0)
        XCTAssertTrue((String(data: resp2, encoding: .ascii) ?? "").hasPrefix("HTTP/1.1 503"))
    }

    func testPacketTunnelRelayBlocksTcpPort853AndNonVirtualPort53() async throws {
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
            mode: .packetTunnel(virtualDnsIP: "10.8.0.53"),
            dialer: dialer,
            dns: dns,
            monitor: monitor,
            stunRelay: nil,
            udpMode: .blockAll
        )
        let port = try await relay.start()
        defer { relay.stop() }

        // 1. 阻断外部 DoT (TCP 853)
        let c1 = try await RawTcpStream.connect(host: "127.0.0.1", port: port, timeoutSeconds: 4.0)
        defer { c1.close() }
        try await c1.write(Data([0x05, 0x01, 0x00]))
        let greet1 = try await c1.readExact(2, timeoutSeconds: 4.0)
        XCTAssertEqual(greet1, Data([0x05, 0x00]))
        try await c1.write(Data([0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x03, 0x55])) // 1.1.1.1:853
        let rep1 = try await c1.readExact(10, timeoutSeconds: 4.0)
        XCTAssertEqual(rep1[1], 0x02, "TCP 853 (DoT) 应返回规则拒收 0x02")

        // 2. 阻断非虚拟 DNS 的 TCP 53 (如 8.8.8.8:53)
        let c2 = try await RawTcpStream.connect(host: "127.0.0.1", port: port, timeoutSeconds: 4.0)
        defer { c2.close() }
        try await c2.write(Data([0x05, 0x01, 0x00]))
        let greet2 = try await c2.readExact(2, timeoutSeconds: 4.0)
        XCTAssertEqual(greet2, Data([0x05, 0x00]))
        try await c2.write(Data([0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0x00, 0x35])) // 8.8.8.8:53
        let rep2 = try await c2.readExact(10, timeoutSeconds: 4.0)
        XCTAssertEqual(rep2[1], 0x02, "非虚拟 DNS TCP 53 应返回规则拒收 0x02")
    }

    func testAppGroupConfigResignedResolutionAndPrefixExtraction() {
        XCTAssertEqual(AppGroupConfig.extractAppIdentifierPrefix(from: "A1B2C3D4E5.com.jingchuang.ios"), "A1B2C3D4E5.")
        XCTAssertEqual(AppGroupConfig.extractAppIdentifierPrefix(from: "TEAM123456.com.custom.app.shared"), "TEAM123456.")
        XCTAssertNil(AppGroupConfig.extractAppIdentifierPrefix(from: ".com.jingchuang.ios.shared"))
        XCTAssertNil(AppGroupConfig.extractAppIdentifierPrefix(from: "test"))
        XCTAssertNil(AppGroupConfig.extractAppIdentifierPrefix(from: "$(DEVELOPMENT_TEAM).com.jingchuang.ios"))

        // 未签名构建 Info.plist 为 ".com.jingchuang.ios.shared" 时，使用运行时探测前缀拼接改包名后的共享组
        let resolvedUnsigned = AppGroupConfig.resolveKeychainAccessGroup(
            buildFlavor: .full,
            configured: ".com.jingchuang.ios.shared",
            mainBundleID: "com.resigned.app",
            runtimePrefix: { "XYZ9876543." }
        )
        XCTAssertEqual(resolvedUnsigned, "XYZ9876543.com.resigned.app.shared")

        // 重签更换 Team ID 时忽略旧 Team 的 Info.plist 覆盖值
        let resolvedResignedTeam = AppGroupConfig.resolveKeychainAccessGroup(
            buildFlavor: .full,
            configured: "OLDTEAM111.com.jingchuang.ios.shared",
            mainBundleID: "com.resigned.app",
            runtimePrefix: { "NEWTEAM222." }
        )
        XCTAssertEqual(resolvedResignedTeam, "NEWTEAM222.com.resigned.app.shared")

        // 同 Team 的有效自定义覆盖值应予以保留
        let resolvedCustom = AppGroupConfig.resolveKeychainAccessGroup(
            buildFlavor: .full,
            configured: "NEWTEAM222.com.custom.shared",
            mainBundleID: "com.resigned.app",
            runtimePrefix: { "NEWTEAM222." }
        )
        XCTAssertEqual(resolvedCustom, "NEWTEAM222.com.custom.shared")

        // Lite 版不返回共享 Keychain 组
        XCTAssertNil(AppGroupConfig.resolveKeychainAccessGroup(
            buildFlavor: .lite,
            configured: "NEWTEAM222.com.custom.shared",
            mainBundleID: "com.resigned.app.lite",
            runtimePrefix: { "NEWTEAM222." }
        ))

        // tunnelBundleID：仅当以 "<mainBundleID>." 开头时信任 Info.plist，否则回退 "<mainBundleID>.tunnel"
        XCTAssertEqual(
            AppGroupConfig.resolveTunnelBundleID(configured: "com.jingchuang.ios.tunnel", mainBundleID: "com.resigned.app"),
            "com.resigned.app.tunnel"
        )
        XCTAssertEqual(
            AppGroupConfig.resolveTunnelBundleID(configured: "com.resigned.app.pkt", mainBundleID: "com.resigned.app"),
            "com.resigned.app.pkt"
        )

        // appGroupID：配置容器不存在时自动回退至 "group.<mainBundleID>"
        XCTAssertEqual(
            AppGroupConfig.resolveAppGroupID(
                configured: "group.com.jingchuang.ios",
                mainBundleID: "com.resigned.app",
                containerExists: { _ in false }
            ),
            "group.com.resigned.app"
        )
        XCTAssertEqual(
            AppGroupConfig.resolveAppGroupID(
                configured: "group.com.shared.valid",
                mainBundleID: "com.resigned.app",
                containerExists: { $0 == "group.com.shared.valid" }
            ),
            "group.com.shared.valid"
        )
    }

    func testLoopbackIPv4ValidationIgnoresInterfaceScope() throws {
        let port = try XCTUnwrap(NWEndpoint.Port(rawValue: 8080))
        XCTAssertTrue(RawTcpStream.isLoopbackIPv4(.hostPort(host: .ipv4(.loopback), port: port)))
        XCTAssertTrue(RawTcpStream.isLoopbackIPv4(.hostPort(host: .name("127.0.0.1", nil), port: port)))
        XCTAssertTrue(RawTcpStream.isLoopbackIPv4(.hostPort(host: .name("127.0.0.1%lo0", nil), port: port)))
        if let scopedAddr = IPv4Address("127.0.0.1%lo0") {
            XCTAssertTrue(RawTcpStream.isLoopbackIPv4(.hostPort(host: .ipv4(scopedAddr), port: port)))
        }
        let otherLoopback = try XCTUnwrap(IPv4Address("127.0.0.2"))
        XCTAssertFalse(RawTcpStream.isLoopbackIPv4(.hostPort(host: .ipv4(otherLoopback), port: port)))
        XCTAssertFalse(RawTcpStream.isLoopbackIPv4(.hostPort(host: .ipv6(.loopback), port: port)))
        let lanAddr = try XCTUnwrap(IPv4Address("192.168.1.10"))
        XCTAssertFalse(RawTcpStream.isLoopbackIPv4(.hostPort(host: .ipv4(lanAddr), port: port)))
    }

    func testSecureDnsClientEnforcesConcurrencyCapAndWaiterCancellation() async throws {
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
        let tracker = ConcurrencyTracker()
        let dns = SecureDnsClient(dialer: dialer) { queryPacket in
            tracker.enter()
            defer { tracker.leave() }
            try await Task.sleep(nanoseconds: 50_000_000)
            let incoming = try DnsWireCodec.parseIncomingQuery(queryPacket)
            return Self.makeTestAResponse(host: incoming.qname, octets: (104, 18, 32, 7))
        }

        // 启动 8 个并发解析并取消其中一个排队任务，核验并发槽位不超过 5 且不发生槽位泄漏
        let cancelledTask = Task {
            try await dns.resolvePublicIPv4(host: "cancel.jingcheck.org")
        }
        let completedCount = try await withThrowingTaskGroup(of: String.self) { group in
            for idx in 0..<8 {
                group.addTask {
                    let ans = try await dns.resolvePublicIPv4(host: "h\(idx).jingcheck.org")
                    return ans.ipv4
                }
            }
            cancelledTask.cancel()
            var count = 0
            for try await ip in group {
                XCTAssertEqual(ip, "104.18.32.7")
                count += 1
            }
            return count
        }
        _ = try? await cancelledTask.value
        XCTAssertEqual(completedCount, 8)
        XCTAssertLessThanOrEqual(tracker.peak, 5, "DoH 并发槽位上限不得被 actor 重入突破")
        XCTAssertEqual(tracker.current, 0)
    }

    func testExitAuditWebRtcProbeScriptAndErrorEvaluation() {
        let tryIdx = ExitAuditRunner.webRtcIceProbeJS.range(of: "try {")?.lowerBound
        let ctorIdx = ExitAuditRunner.webRtcIceProbeJS.range(of: "new RTCPeerConnection")?.lowerBound
        XCTAssertNotNil(tryIdx)
        XCTAssertNotNil(ctorIdx)
        if let t = tryIdx, let c = ctorIdx {
            XCTAssertTrue(t < c, "new RTCPeerConnection 必须位于 try 块内部")
        }

        let errItem = ExitAuditRunner.evaluateWebRtcRecord("error:JS failed", expectedBaselineIP: "38.147.20.11")
        XCTAssertFalse(errItem.passed)
        let blockedItem = ExitAuditRunner.evaluateWebRtcRecord("blocked", expectedBaselineIP: "38.147.20.11")
        XCTAssertTrue(blockedItem.passed)
    }

    func testRawTcpStreamPipePreservesHalfCloseWithoutRST() async throws {
        let queue = DispatchQueue(label: "com.jingchuang.test.halfclose")

        func startLoopbackListener(onAccept: @escaping @Sendable (RawTcpStream) -> Void) async throws -> (NWListener, UInt16) {
            let params = NWParameters.tcp
            params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
            let listener = try NWListener(using: params)
            let port: UInt16 = try await withCheckedThrowingContinuation { cont in
                let once = OnceContinuation(cont)
                listener.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        if let p = listener.port?.rawValue, p > 0 {
                            once.resume(returning: p)
                        } else {
                            once.resume(throwing: JingError.gatewayBroken("no port"))
                        }
                    case .failed(let err):
                        once.resume(throwing: err)
                    case .cancelled:
                        once.resume(throwing: JingError.cancelled)
                    default:
                        break
                    }
                }
                listener.newConnectionHandler = { conn in
                    let stream = RawTcpStream(connection: conn, queue: queue)
                    conn.start(queue: queue)
                    onAccept(stream)
                }
                listener.start(queue: queue)
            }
            return (listener, port)
        }

        // 1. 后端回声服务：读完对端直到 EOF 后再回复数据并半关闭，专门校验 TCP 半关闭不触发 RST
        let (serverListener, serverPort) = try await startLoopbackListener { serverStream in
            Task {
                defer { serverStream.close() }
                guard let req = try? await serverStream.readAllToEOF(maxBytes: 1024, timeoutSeconds: 4.0) else { return }
                var reply = Data("ECHO:".utf8)
                reply.append(req)
                try? await serverStream.write(reply, timeoutSeconds: 4.0)
                await serverStream.shutdownWriteAndWait()
            }
        }
        defer { serverListener.cancel() }

        // 2. 中间 pipe 桥接服务
        let (proxyListener, proxyPort) = try await startLoopbackListener { inStream in
            Task {
                guard let outStream = try? await RawTcpStream.connect(host: "127.0.0.1", port: serverPort, timeoutSeconds: 4.0) else {
                    inStream.close()
                    return
                }
                await RawTcpStream.pipe(inStream, outStream)
            }
        }
        defer { proxyListener.cancel() }

        // 3. 客户端写入后立即 shutdownWrite (TCP FIN)，应完整收到后端在收到 FIN 后才写回的全部响应
        let client = try await RawTcpStream.connect(host: "127.0.0.1", port: proxyPort, timeoutSeconds: 4.0)
        defer { client.close() }
        try await client.write(Data("HELLO-HALF-CLOSE".utf8), timeoutSeconds: 4.0)
        client.shutdownWrite()
        let response = try await client.readAllToEOF(maxBytes: 1024, timeoutSeconds: 4.0)
        XCTAssertEqual(String(data: response, encoding: .utf8), "ECHO:HELLO-HALF-CLOSE")
    }

    private static func makeTestAResponse(host: String, octets: (UInt8, UInt8, UInt8, UInt8)) -> Data {
        var data = Data([
            0x00, 0x00, 0x81, 0x80,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00
        ])
        for label in host.split(separator: ".") {
            let utf8 = Array(label.utf8)
            data.append(UInt8(utf8.count))
            data.append(contentsOf: utf8)
        }
        data.append(0x00)
        data.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        data.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04])
        data.append(contentsOf: [octets.0, octets.1, octets.2, octets.3])
        return data
    }
}

private final class ConcurrencyTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var _current = 0
    private var _peak = 0

    var current: Int {
        lock.lock(); defer { lock.unlock() }
        return _current
    }

    var peak: Int {
        lock.lock(); defer { lock.unlock() }
        return _peak
    }

    func enter() {
        lock.lock()
        _current += 1
        if _current > _peak { _peak = _current }
        lock.unlock()
    }

    func leave() {
        lock.lock()
        _current = max(0, _current - 1)
        lock.unlock()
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
