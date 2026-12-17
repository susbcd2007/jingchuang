import Foundation
import Network
import Darwin

/// 本机回环防漏中转工作模式（覆盖 macOS 三合一全部场景）。
public enum LocalRelayMode: Sendable {
    /// 内置隔离浏览器严格模式（供 `WKWebsiteDataStore.proxyConfigurations` 使用）：仅允许 HTTPS 443 公网域名。
    case browserStrict
    /// 外部桌面应用隔离模式（供 Chrome / Edge / Claude / Codex / Antigravity / curl 使用）：
    /// 同时接受 HTTP CONNECT 与 SOCKS5 TCP CONNECT，强制 Cloudflare DoH 解析、拒收私网/IPv6，按应用类型约束端口。
    case desktopApp(allowAllPorts: Bool)
    /// 全机防泄露隧道模式（供 `hev-socks5-tunnel` 使用）：
    /// 支持 SOCKS5 TCP CONNECT + UDP ASSOCIATE、虚拟 DNS `10.8.0.53:53` 拦截、QUIC/IPv6 阻断与受控 STUN UDP。
    case packetTunnel(virtualDnsIP: String)
}

/// 核心本机回环防漏中转服务器（监听 `127.0.0.1:0`）：
/// 统一为「全机防泄露隧道」、「桌面应用隔离启动器」与「免提权内置隔离浏览器」提供策略门禁、
/// Cloudflare DoH 强制解析、受控 STUN UDP 转发与毫秒级黑洞熔断（Kill Switch）。
public final class LocalRelayServer: @unchecked Sendable {
    public private(set) var listenPort: UInt16 = 0

    private let mode: LocalRelayMode
    private let dialer: UpstreamTunnelDialing
    private let dns: SecureDnsClient
    private let monitor: ExitRouteMonitor
    private let stunRelay: StunUdpRelay?
    private let udpMode: UdpPolicyMode

    private let listenerQueue = DispatchQueue(label: "com.jingchuang.localrelay.accept", qos: .userInitiated)
    private let udpQueue = DispatchQueue(label: "com.jingchuang.localrelay.udp", qos: .userInitiated)
    private let lock = NSLock()

    private var listener: NWListener?
    private var isStopped = false
    private var isTripped = false
    private var activeStreams: [UUID: RawTcpStream] = [:]
    private var activeUdpBoxes: [UUID: UdpSocketBox] = [:]
    private var allowedStunIPs: [String: Date] = [:]

    private var _upBytes: Int64 = 0
    private var _downBytes: Int64 = 0
    private var _blockedUdpCount: Int = 0

    public init(
        mode: LocalRelayMode,
        dialer: UpstreamTunnelDialing,
        dns: SecureDnsClient,
        monitor: ExitRouteMonitor,
        stunRelay: StunUdpRelay?,
        udpMode: UdpPolicyMode
    ) {
        self.mode = mode
        self.dialer = dialer
        self.dns = dns
        self.monitor = monitor
        self.stunRelay = stunRelay
        self.udpMode = udpMode
    }

    public func start() async throws -> UInt16 {
        let tcpOpts = NWProtocolTCP.Options()
        tcpOpts.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOpts)
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        let nwListener = try NWListener(using: params)

        let port: UInt16 = try await withCheckedThrowingContinuation { cont in
            let once = OnceContinuation(cont)
            let timer = DispatchWorkItem {
                nwListener.cancel()
                once.resume(throwing: JingError.timeout("本机防漏中转启动超时。"))
            }
            listenerQueue.asyncAfter(deadline: .now() + 4.0, execute: timer)

            nwListener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    timer.cancel()
                    if let p = nwListener.port?.rawValue, p > 0 {
                        once.resume(returning: p)
                    } else {
                        once.resume(throwing: JingError.gatewayBroken("未能分配本机回环中转端口。"))
                    }
                case .failed(let err):
                    timer.cancel()
                    once.resume(throwing: JingError.gatewayBroken("本机中转监听失败：\(err.localizedDescription)"))
                case .cancelled:
                    timer.cancel()
                    once.resume(throwing: JingError.cancelled)
                default:
                    break
                }
            }

            nwListener.newConnectionHandler = { [weak self] conn in
                self?.acceptIncoming(conn)
            }

            nwListener.start(queue: listenerQueue)
        }

        lock.lock()
        listener = nwListener
        listenPort = port
        lock.unlock()
        return port
    }

    /// 触发严格黑洞熔断：保持监听占位，但立即切断所有活动流与 UDP 套接字，并拒绝一切后续转发。
    public func tripKillSwitch(reason: String) {
        monitor.trip(reason: reason)
        lock.lock()
        isTripped = true
        let streams = Array(activeStreams.values)
        activeStreams.removeAll()
        let udpBoxes = Array(activeUdpBoxes.values)
        activeUdpBoxes.removeAll()
        lock.unlock()

        for s in streams { s.close() }
        for b in udpBoxes { b.close() }
        stunRelay?.stop()
    }

    /// 彻底关闭中转服务器并释放全部连接与套接字。
    public func stop() {
        lock.lock()
        if isStopped {
            lock.unlock()
            return
        }
        isStopped = true
        isTripped = true
        let l = listener
        listener = nil
        let streams = Array(activeStreams.values)
        activeStreams.removeAll()
        let udpBoxes = Array(activeUdpBoxes.values)
        activeUdpBoxes.removeAll()
        lock.unlock()

        l?.cancel()
        for s in streams { s.close() }
        for b in udpBoxes { b.close() }
    }

    public func currentTrafficStats() async -> TrafficStats {
        let dohCount = await dns.completedCount
        let stunCount = stunRelay?.verifiedReplies ?? 0
        lock.lock()
        let up = _upBytes
        let down = _downBytes
        let active = activeStreams.count
        let blocked = _blockedUdpCount
        lock.unlock()
        return TrafficStats(
            upBytes: up,
            downBytes: down,
            activeConnections: active,
            blockedUdpCount: blocked,
            dohQueryCount: dohCount,
            stunVerifiedReplies: stunCount
        )
    }

    // MARK: - 连接接入与协议分发

    private func acceptIncoming(_ connection: NWConnection) {
        guard isLoopbackIPv4(connection.endpoint) else {
            connection.cancel()
            return
        }
        let connQueue = DispatchQueue(label: "com.jingchuang.relay.client.\(UUID().uuidString.prefix(6))")
        let clientStream = RawTcpStream(connection: connection, queue: connQueue)
        connection.start(queue: connQueue)

        let id = UUID()
        if !registerClientStream(id: id, stream: clientStream) {
            clientStream.close()
            return
        }

        Task { [weak self] in
            guard let self = self else {
                clientStream.close()
                return
            }
            defer {
                self.unregisterStream(id: id)
                clientStream.close()
            }
            await self.handleClient(clientStream)
        }
    }

    private func handleClient(_ client: RawTcpStream) async {
        do {
            let firstByteData = try await client.readExact(1, timeoutSeconds: 8.0)
            guard let first = firstByteData.first else { return }

            if first == 0x05 {
                if case .browserStrict = mode {
                    return
                }
                try await handleSocks5Client(client)
            } else {
                try await handleHttpProxyClient(client, firstByte: first)
            }
        } catch {
            // 连接异常或被熔断时静默收尾
        }
    }

    // MARK: - HTTP CONNECT 模式（服务隔离浏览器与 Chrome/Edge/AI 桌面应用）

    private func handleHttpProxyClient(_ client: RawTcpStream, firstByte: UInt8) async throws {
        let rest = try await client.readUntil(delimiter: Data([0x0D, 0x0A, 0x0D, 0x0A]), maxBytes: 8191, timeoutSeconds: 8.0)
        var rawHeader = Data([firstByte])
        rawHeader.append(rest)
        guard let headerString = String(data: rawHeader, encoding: .ascii) else {
            try? await client.write(Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        guard canForwardTraffic() else {
            try? await client.write(Data("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        let allowAllPorts: Bool
        let allowPublicIP: Bool
        switch mode {
        case .browserStrict:
            allowAllPorts = false
            allowPublicIP = false
        case .desktopApp(let allPorts):
            allowAllPorts = allPorts
            allowPublicIP = allPorts
        case .packetTunnel:
            allowAllPorts = true
            allowPublicIP = true
        }

        guard headerString.hasPrefix("CONNECT ") else {
            try? await client.write(Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        let target: ConnectTarget
        do {
            target = try Policy.parseConnectRequest(
                headerString,
                allowAllPorts: allowAllPorts,
                allowPublicIP: allowPublicIP
            )
        } catch {
            try? await client.write(Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        if case .packetTunnel = mode, target.port == 53 || target.port == 853 {
            try? await client.write(Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        let resolvedIP: String
        if target.isIPv4 {
            resolvedIP = target.host
        } else {
            do {
                resolvedIP = try await dns.resolvePublicIPv4(host: target.host).ipv4
            } catch {
                try? await client.write(Data("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".utf8))
                return
            }
        }

        guard canForwardTraffic() else {
            try? await client.write(Data("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        let upstream: RawTcpStream
        do {
            upstream = try await dialer.openRawTunnel(toIPv4: resolvedIP, port: target.port, timeoutSeconds: 10.0)
        } catch {
            try? await client.write(Data("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        let upID = UUID()
        guard registerStream(id: upID, stream: upstream) else {
            upstream.close()
            try? await client.write(Data("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".utf8))
            return
        }
        defer {
            unregisterStream(id: upID)
            upstream.close()
        }

        try await client.write(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
        await RawTcpStream.pipe(client, upstream) { [weak self] up, down in
            self?.recordTraffic(up: up, down: down)
        }
    }

    // MARK: - SOCKS5 模式（服务全机 utun hev-socks5-tunnel 与桌面端 SOCKS5h 应用）

    private func handleSocks5Client(_ client: RawTcpStream) async throws {
        if case .browserStrict = mode {
            // 隔离浏览器严格模式仅允许 HTTP CONNECT
            return
        }

        let nMethodsData = try await client.readExact(1, timeoutSeconds: 5.0)
        let nMethods = Int(nMethodsData[0])
        guard nMethods > 0 else { return }
        let methods = try await client.readExact(nMethods, timeoutSeconds: 5.0)
        guard methods.contains(0x00) else {
            try? await client.write(Data([0x05, 0xFF]))
            return
        }
        try await client.write(Data([0x05, 0x00]))

        let reqHead = try await client.readExact(4, timeoutSeconds: 6.0)
        guard reqHead[0] == 0x05, reqHead[2] == 0x00 else { return }
        let cmd = reqHead[1]
        let atyp = reqHead[3]

        var dstHost = ""
        var isIPv4 = false
        switch atyp {
        case 0x01:
            let ipBytes = try await client.readExact(4, timeoutSeconds: 4.0)
            dstHost = Policy.formatIPv4((ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]))
            isIPv4 = true
        case 0x03:
            let lenByte = try await client.readExact(1, timeoutSeconds: 4.0)
            let nameBytes = try await client.readExact(Int(lenByte[0]), timeoutSeconds: 4.0)
            dstHost = String(data: nameBytes, encoding: .ascii) ?? ""
        case 0x04:
            _ = try await client.readExact(16 + 2, timeoutSeconds: 4.0)
            try? await client.write(Data([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        default:
            try? await client.write(Data([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }
        let portBytes = try await client.readExact(2, timeoutSeconds: 4.0)
        let dstPort = (UInt16(portBytes[0]) << 8) | UInt16(portBytes[1])

        if cmd == 0x03 {
            try await handleSocks5UdpAssociate(controlClient: client)
            return
        }

        guard cmd == 0x01 else {
            try? await client.write(Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        if case .packetTunnel = mode {
            // 全机隧道模式下透明劫持全部 TCP 53 端口（含 10.8.0.53 及任何硬编码外部 DNS）转 Cloudflare DoH
            if dstPort == 53 {
                try await handleTcpVirtualDns(client)
                return
            }
            // 阻断外部直连 DoT（TCP 853），防止绕过本地 DoH 策略
            if dstPort == 853 {
                try? await client.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
                return
            }
        }

        if case .desktopApp(let allowAllPorts) = mode, !allowAllPorts, dstPort != 443 {
            try? await client.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        guard canForwardTraffic() else {
            try? await client.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        let targetIP: String
        if isIPv4 {
            guard Policy.isCanonicalPublicIPv4(dstHost) else {
                try? await client.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
                return
            }
            targetIP = dstHost
        } else {
            do {
                let validHost = try Policy.validateHost(dstHost, allowPublicIP: false)
                targetIP = try await dns.resolvePublicIPv4(host: validHost).ipv4
            } catch {
                try? await client.write(Data([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
                return
            }
        }

        guard canForwardTraffic() else {
            try? await client.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        let upstream: RawTcpStream
        do {
            upstream = try await dialer.openRawTunnel(toIPv4: targetIP, port: dstPort, timeoutSeconds: 10.0)
        } catch {
            try? await client.write(Data([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        let upID = UUID()
        guard registerStream(id: upID, stream: upstream) else {
            upstream.close()
            try? await client.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }
        defer {
            unregisterStream(id: upID)
            upstream.close()
        }

        try await client.write(Data([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]))
        await RawTcpStream.pipe(client, upstream) { [weak self] up, down in
            self?.recordTraffic(up: up, down: down)
        }
    }

    // MARK: - 虚拟 DNS（10.8.0.53:53）强制转 Cloudflare DoH

    private func handleTcpVirtualDns(_ client: RawTcpStream) async throws {
        try await client.write(Data([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]))
        while !Task.isCancelled {
            let lenBytes: Data
            do {
                lenBytes = try await client.readExact(2, timeoutSeconds: 10.0)
            } catch {
                break
            }
            let msgLen = (Int(lenBytes[0]) << 8) | Int(lenBytes[1])
            guard msgLen >= 17, msgLen <= 4096 else { break }
            let queryData = try await client.readExact(msgLen, timeoutSeconds: 6.0)
            let replyData = await processVirtualDnsPacket(queryData)
            guard !replyData.isEmpty else { break }
            var framed = Data(capacity: 2 + replyData.count)
            framed.append(UInt8((replyData.count >> 8) & 0xFF))
            framed.append(UInt8(replyData.count & 0xFF))
            framed.append(replyData)
            try await client.write(framed, timeoutSeconds: 5.0)
        }
    }

    private func processVirtualDnsPacket(_ queryData: Data) async -> Data {
        guard let query = try? DnsWireCodec.parseIncomingQuery(queryData) else {
            return Data()
        }
        guard canForwardTraffic() else {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 2)
        }
        if query.qtype == DnsWireCodec.qtypeAAAA
            || query.qtype == DnsWireCodec.qtypeHTTPS
            || query.qtype == DnsWireCodec.qtypeSVCB {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 0)
        }
        guard query.qtype == DnsWireCodec.qtypeA else {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 0)
        }
        guard let validHost = try? Policy.validateHost(query.qname, allowPublicIP: false) else {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 3)
        }
        do {
            let answer = try await dns.resolvePublicIPv4(host: validHost)
            if StunCatalog.allowedHosts.contains(validHost) {
                registerAllowedStunIP(answer.ipv4, ttl: max(answer.ttl, 60))
            }
            return DnsWireCodec.buildAReply(for: query, ipv4: answer.ipv4, ttl: UInt32(max(1, answer.ttl)))
        } catch {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 2)
        }
    }

    // MARK: - SOCKS5 UDP ASSOCIATE（全端口 53 透明 DNS 劫持 + QUIC 阻断 + 受控 STUN）

    private func handleSocks5UdpAssociate(controlClient: RawTcpStream) async throws {
        guard case .packetTunnel = mode else {
            try? await controlClient.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        lock.lock()
        let deniedEarly = isStopped || isTripped
        lock.unlock()
        guard !deniedEarly else {
            try? await controlClient.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else {
            try? await controlClient.write(Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        var bindAddr = sockaddr_in()
        bindAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = 0
        bindAddr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindResult = withUnsafePointer(to: &bindAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            Darwin.close(fd)
            try? await controlClient.write(Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &boundLen)
            }
        }
        guard nameResult == 0 else {
            Darwin.close(fd)
            try? await controlClient.write(Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }
        let localUdpPort = UInt16(bigEndian: boundAddr.sin_port)

        let boxID = UUID()
        let socketBox = UdpSocketBox(fd: fd)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: udpQueue)
        let loopbackAddr = inet_addr("127.0.0.1")

        source.setEventHandler { [weak self] in
            var buffer = [UInt8](repeating: 0, count: 4096)
            var senderAddr = sockaddr_in()
            while !socketBox.isClosed {
                let (n, err) = socketBox.recvNonBlocking(buffer: &buffer, senderAddr: &senderAddr)
                if n < 0 {
                    if err == EINTR { continue }
                    break
                }
                if n == 0 { continue }
                guard senderAddr.sin_family == sa_family_t(AF_INET),
                      senderAddr.sin_addr.s_addr == loopbackAddr else {
                    continue
                }
                let datagram = Data(buffer[0..<n])
                let capturedSender = senderAddr
                guard let self = self else {
                    socketBox.close()
                    break
                }
                Task {
                    await self.handleLocalUdpDatagram(
                        datagram,
                        socketBox: socketBox,
                        sender: capturedSender
                    )
                }
            }
        }
        source.setCancelHandler {
            socketBox.finishCloseFromCancelHandler()
        }
        socketBox.attachReadSource(source)

        defer {
            socketBox.close()
            lock.lock()
            activeUdpBoxes.removeValue(forKey: boxID)
            lock.unlock()
        }

        lock.lock()
        if isStopped || isTripped {
            lock.unlock()
            try? await controlClient.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }
        activeUdpBoxes[boxID] = socketBox
        lock.unlock()

        let reply = Data([
            0x05, 0x00, 0x00, 0x01,
            127, 0, 0, 1,
            UInt8((localUdpPort >> 8) & 0xFF),
            UInt8(localUdpPort & 0xFF)
        ])
        try await controlClient.write(reply, timeoutSeconds: 5.0)

        while !Task.isCancelled && !socketBox.isClosed {
            do {
                let chunk = try await controlClient.readSome(maxBytes: 32, timeoutSeconds: 300.0)
                if chunk.isEmpty { break }
            } catch JingError.timeout(_) {
                continue
            } catch {
                break
            }
        }
    }

    private func handleLocalUdpDatagram(
        _ datagram: Data,
        socketBox: UdpSocketBox,
        sender: sockaddr_in
    ) async {
        guard !socketBox.isClosed else { return }
        guard let unwrapped = Socks5UdpPacket.unwrap(datagram) else {
            incrementBlockedUdp()
            return
        }

        // 透明劫持全部 UDP 53 端口（含 10.8.0.53 与任何外部硬编码 DNS），并以原始目标 IP 作为回包源地址
        if unwrapped.port == 53 {
            let replyDns = await processVirtualDnsPacket(unwrapped.payload)
            guard !socketBox.isClosed, !replyDns.isEmpty,
                  let wrapped = Socks5UdpPacket.wrap(ipv4: unwrapped.address, port: 53, payload: replyDns) else {
                return
            }
            socketBox.send(wrapped, to: sender)
            return
        }

        guard canForwardTraffic() else {
            incrementBlockedUdp()
            return
        }

        if unwrapped.port == 443 {
            incrementBlockedUdp()
            return
        }

        if udpMode == .residentialStun,
           let relay = stunRelay,
           StunCatalog.allowedPorts.contains(unwrapped.port),
           isAllowedStunIP(unwrapped.address),
           StunCodec.isValidBindingRequest(unwrapped.payload) != nil {
            do {
                let stunReply = try await relay.forwardBindingRequest(
                    unwrapped.payload,
                    targetIPv4: unwrapped.address,
                    targetPort: unwrapped.port
                )
                if !socketBox.isClosed,
                   let wrapped = Socks5UdpPacket.wrap(ipv4: unwrapped.address, port: unwrapped.port, payload: stunReply) {
                    socketBox.send(wrapped, to: sender)
                }
                return
            } catch {
                incrementBlockedUdp()
                return
            }
        }

        incrementBlockedUdp()
    }

    /// 线程安全的非阻塞 UDP 套接字包装体：所有收发与关闭均受 `NSLock` 保护，
    /// 并通过 `DispatchSourceRead` 的 `cancelHandler` 确保注销 kqueue 监听后再 `close(fd)`，杜绝 FD 泄漏与 UAF。
    private final class UdpSocketBox: @unchecked Sendable {
        private let lock = NSLock()
        private var fd: Int32
        private var readSource: DispatchSourceRead?
        private var closed = false

        init(fd: Int32) {
            self.fd = fd
        }

        var isClosed: Bool {
            lock.lock()
            defer { lock.unlock() }
            return closed
        }

        func attachReadSource(_ source: DispatchSourceRead) {
            lock.lock()
            if closed {
                lock.unlock()
                source.cancel()
                return
            }
            readSource = source
            lock.unlock()
            source.resume()
        }

        func recvNonBlocking(buffer: inout [UInt8], senderAddr: inout sockaddr_in) -> (Int, Int32) {
            lock.lock()
            defer { lock.unlock() }
            guard !closed, fd >= 0 else { return (-1, EBADF) }
            let capacity = buffer.count
            var senderLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &senderAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.recvfrom(fd, &buffer, capacity, MSG_DONTWAIT, $0, &senderLen)
                }
            }
            return (n, n < 0 ? errno : 0)
        }

        func send(_ data: Data, to destination: sockaddr_in) {
            var addr = destination
            lock.lock()
            defer { lock.unlock() }
            guard !closed, fd >= 0 else { return }
            data.withUnsafeBytes { rawBuf in
                guard let ptr = rawBuf.baseAddress else { return }
                _ = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.sendto(fd, ptr, data.count, MSG_DONTWAIT, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
        }

        func close() {
            lock.lock()
            if closed {
                lock.unlock()
                return
            }
            closed = true
            let src = readSource
            readSource = nil
            if src == nil {
                let toClose = fd
                fd = -1
                lock.unlock()
                if toClose >= 0 {
                    Darwin.close(toClose)
                }
                return
            }
            lock.unlock()
            src?.cancel()
        }

        func finishCloseFromCancelHandler() {
            lock.lock()
            closed = true
            let toClose = fd
            fd = -1
            readSource = nil
            lock.unlock()
            if toClose >= 0 {
                Darwin.close(toClose)
            }
        }
    }

    private func canForwardTraffic() -> Bool {
        lock.lock()
        let ok = !isStopped && !isTripped
        lock.unlock()
        return ok && monitor.isHealthyNow
    }

    private func registerClientStream(id: UUID, stream: RawTcpStream) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if isStopped { return false }
        activeStreams[id] = stream
        return true
    }

    private func registerStream(id: UUID, stream: RawTcpStream) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if isStopped || isTripped { return false }
        activeStreams[id] = stream
        return true
    }

    private func unregisterStream(id: UUID) {
        lock.lock()
        activeStreams.removeValue(forKey: id)
        lock.unlock()
    }

    private func recordTraffic(up: Int64, down: Int64) {
        lock.lock()
        _upBytes += up
        _downBytes += down
        lock.unlock()
    }

    private func incrementBlockedUdp() {
        lock.lock()
        _blockedUdpCount += 1
        lock.unlock()
    }

    private func registerAllowedStunIP(_ ip: String, ttl: Int) {
        lock.lock()
        allowedStunIPs[ip] = Date().addingTimeInterval(TimeInterval(max(ttl, 120)))
        lock.unlock()
    }

    private func isAllowedStunIP(_ ip: String) -> Bool {
        let now = Date()
        lock.lock()
        defer { lock.unlock() }
        if let exp = allowedStunIPs[ip], exp > now {
            return true
        }
        return false
    }

    private func isLoopbackIPv4(_ endpoint: NWEndpoint) -> Bool {
        if case .hostPort(let host, _) = endpoint {
            if case .ipv4(let addr) = host {
                return addr.rawValue == IPv4Address.loopback.rawValue
            }
            let raw = "\(host)".split(separator: "%", maxSplits: 1).first.map(String.init) ?? ""
            return raw == "127.0.0.1"
        }
        return false
    }
}
