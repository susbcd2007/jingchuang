import Foundation
import Network
import Darwin

/// 本机回环防漏中转工作模式。
public enum LocalRelayMode: Sendable {
    /// 隔离浏览器严格模式（供 iOS 17+ `WKWebsiteDataStore.proxyConfigurations` 使用）：仅允许 HTTPS 443 公网域名。
    case browserStrict
    /// 系统级 VPN 隧道模式（供 `hev-socks5-tunnel` 使用）：支持 SOCKS5 TCP CONNECT + UDP ASSOCIATE、虚拟 DNS `10.8.0.53:53` 拦截、QUIC/IPv6 阻断与受控 STUN UDP。
    case packetTunnel(virtualDnsIP: String)
}

/// 核心本机回环防漏中转服务器（监听 `127.0.0.1:0`）：
/// 统一为「系统 VPN 隧道」与「免 VPN 内置隔离浏览器」提供策略门禁、Cloudflare DoH 强制解析、
/// 受控 STUN UDP 转发与毫秒级黑洞熔断（Kill Switch）。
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

    // 实时统计计数器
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

    /// 启动本机 `127.0.0.1` 监听并返回系统分配的回环端口号。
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
        for box in udpBoxes { box.closeOnce() }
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
        for box in udpBoxes { box.closeOnce() }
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
            upPackets: 0,
            downPackets: 0,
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
        let connQueue = RawTcpStream.nextSharedQueue()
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
                    // 隔离浏览器严格模式仅接受 HTTP CONNECT，直接拒绝 SOCKS5 接入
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

    // MARK: - HTTP CONNECT 模式（服务 iOS 17+ 隔离浏览器）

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

        let isBrowserStrict: Bool
        if case .browserStrict = mode { isBrowserStrict = true } else { isBrowserStrict = false }

        guard headerString.hasPrefix("CONNECT ") else {
            // 隔离浏览器模式仅放行 HTTPS CONNECT，直接拒绝明文 HTTP 请求
            try? await client.write(Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        let target: ConnectTarget
        do {
            target = try Policy.parseConnectRequest(
                headerString,
                allowAllPorts: !isBrowserStrict,
                allowPublicIP: !isBrowserStrict
            )
        } catch {
            try? await client.write(Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8))
            return
        }

        if case .packetTunnel = mode, (target.port == 53 || target.port == 853) {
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

    // MARK: - SOCKS5 模式（服务 VPN TUN hev-socks5-tunnel）

    private func handleSocks5Client(_ client: RawTcpStream) async throws {
        guard case .packetTunnel(let virtualDnsIP) = mode else {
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
        // 本机回环内部通信使用无认证握手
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
            // 严格阻断全部 IPv6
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
            // UDP ASSOCIATE：服务虚拟 DNS 53、阻断 QUIC 与未知 UDP、放行受控 STUN
            try await handleSocks5UdpAssociate(controlClient: client, virtualDnsIP: virtualDnsIP)
            return
        }

        guard cmd == 0x01 else {
            try? await client.write(Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        // 拦截发往虚拟 DNS IP 的 TCP DNS 查询；阻断外部明文 TCP DNS (53) 与 DoT (853) 旁路
        if dstPort == 53 {
            if isIPv4 && dstHost == virtualDnsIP {
                try await handleTcpVirtualDns(client)
            } else {
                try? await client.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            }
            return
        }
        if dstPort == 853 {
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
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 2) // SERVFAIL（黑洞熔断）
        }
        // 阻断 IPv6 (AAAA) 与 HTTP/3 QUIC 发现记录 (HTTPS / SVCB)，返回干净的 NOERROR 空应答
        if query.qtype == DnsWireCodec.qtypeAAAA
            || query.qtype == DnsWireCodec.qtypeHTTPS
            || query.qtype == DnsWireCodec.qtypeSVCB {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 0)
        }
        guard query.qtype == DnsWireCodec.qtypeA else {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 0)
        }
        guard let validHost = try? Policy.validateHost(query.qname, allowPublicIP: false) else {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 3) // NXDOMAIN（拦截本地/保留域名）
        }
        do {
            let answer = try await dns.resolvePublicIPv4(host: validHost)
            // 若命中 12 个白名单 STUN 域名，登记其解析出的公网 IP 供后续受控 STUN UDP 校验放行
            if StunCatalog.allowedHosts.contains(validHost) {
                registerAllowedStunIP(answer.ipv4, ttl: max(answer.ttl, 60))
            }
            return DnsWireCodec.buildAReply(for: query, ipv4: answer.ipv4, ttl: UInt32(max(1, answer.ttl)))
        } catch {
            return DnsWireCodec.buildEmptyReply(for: query, rcode: 2)
        }
    }

    // MARK: - SOCKS5 UDP ASSOCIATE（非阻塞事件驱动：DNS 拦截 + QUIC 阻断 + 受控 STUN）

    private func handleSocks5UdpAssociate(controlClient: RawTcpStream, virtualDnsIP: String) async throws {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else {
            try? await controlClient.write(Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        let socketBox = UdpSocketBox(fd: fd)
        defer {
            socketBox.closeOnce()
        }

        // 配置 O_NONBLOCK，配合单串行队列 DispatchSourceRead 事件驱动，杜绝阻塞线程耗尽与 Jetsam OOM
        let currentFlags = Darwin.fcntl(fd, F_GETFL, 0)
        guard currentFlags >= 0, Darwin.fcntl(fd, F_SETFL, currentFlags | O_NONBLOCK) == 0 else {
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
            try? await controlClient.write(Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }
        let localUdpPort = UInt16(bigEndian: boundAddr.sin_port)

        let udpID = UUID()
        lock.lock()
        if isStopped || isTripped {
            lock.unlock()
            try? await controlClient.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }
        activeUdpBoxes[udpID] = socketBox
        lock.unlock()

        defer {
            lock.lock()
            activeUdpBoxes.removeValue(forKey: udpID)
            lock.unlock()
        }

        let attached = socketBox.attachReadSource(queue: udpQueue) { [weak self, weak socketBox] in
            guard let self = self, let box = socketBox else { return }
            let packets = box.drainIncomingDatagrams()
            for (datagram, sender) in packets {
                Task {
                    await self.handleLocalUdpDatagram(
                        datagram,
                        socketBox: box,
                        sender: sender,
                        virtualDnsIP: virtualDnsIP
                    )
                }
            }
        }
        guard attached else {
            try? await controlClient.write(Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            return
        }

        // 回复 SOCKS5 UDP ASSOCIATE 绑定至 127.0.0.1:<localUdpPort>；若写入抛出异常，defer 会自动安全释放 fd 与事件源
        let reply = Data([
            0x05, 0x00, 0x00, 0x01,
            127, 0, 0, 1,
            UInt8((localUdpPort >> 8) & 0xFF),
            UInt8(localUdpPort & 0xFF)
        ])
        try await controlClient.write(reply, timeoutSeconds: 5.0)

        // 保持控制 TCP 连接存活；一旦 hev-socks5-tunnel 关闭控制连接或触发熔断即清理 UDP 套接字
        while !Task.isCancelled && !socketBox.isClosedNow {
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
        sender: sockaddr_in,
        virtualDnsIP: String
    ) async {
        guard !socketBox.isClosedNow else { return }
        guard let unwrapped = Socks5UdpPacket.unwrap(datagram) else {
            incrementBlockedUdp()
            return
        }

        // 1. 系统虚拟 DNS 53 -> 强制 Cloudflare DoH
        if unwrapped.address == virtualDnsIP && unwrapped.port == 53 {
            let replyDns = await processVirtualDnsPacket(unwrapped.payload)
            guard !socketBox.isClosedNow, !replyDns.isEmpty,
                  let wrapped = Socks5UdpPacket.wrap(ipv4: virtualDnsIP, port: 53, payload: replyDns) else {
                return
            }
            socketBox.sendto(wrapped, to: sender)
            return
        }

        // 2. 熔断期间直接丢弃全部其他 UDP
        guard canForwardTraffic() else {
            incrementBlockedUdp()
            return
        }

        // 3. QUIC (UDP 443) 强制丢弃
        if unwrapped.port == 443 {
            incrementBlockedUdp()
            return
        }

        // 4. 受控公网 STUN UDP（仅放行白名单 STUN 端口与已登记公网 IP 且通过 RFC 5389 校验）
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
                if !socketBox.isClosedNow,
                   let wrapped = Socks5UdpPacket.wrap(ipv4: unwrapped.address, port: unwrapped.port, payload: stunReply) {
                    socketBox.sendto(wrapped, to: sender)
                }
                return
            } catch {
                incrementBlockedUdp()
                return
            }
        }

        // 5. 其余一切未知 UDP 一律静默拦截
        incrementBlockedUdp()
    }

    /// 线程安全的非阻塞 UDP 描述符封装：所有 recvfrom / sendto / close 均受锁保护，
    /// 并严格经由 DispatchSourceRead.cancelHandler 释放底层 fd，杜绝 UAF 与 EXC_GUARD。
    private final class UdpSocketBox: @unchecked Sendable {
        private let lock = NSLock()
        private var fd: Int32
        private var isClosed = false
        private var readSource: DispatchSourceRead?

        init(fd: Int32) {
            self.fd = fd
        }

        deinit {
            closeOnce()
        }

        var isClosedNow: Bool {
            lock.lock()
            defer { lock.unlock() }
            return isClosed || fd < 0
        }

        func attachReadSource(queue: DispatchQueue, onReadable: @escaping () -> Void) -> Bool {
            lock.lock()
            guard !isClosed, fd >= 0 else {
                lock.unlock()
                return false
            }
            let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            source.setEventHandler(handler: onReadable)
            source.setCancelHandler {
                self.finishCloseAfterSourceCancel()
            }
            readSource = source
            lock.unlock()
            source.resume()
            return true
        }

        func drainIncomingDatagrams(maxPackets: Int = 64) -> [(Data, sockaddr_in)] {
            lock.lock()
            defer { lock.unlock() }
            guard !isClosed, fd >= 0 else { return [] }
            var results: [(Data, sockaddr_in)] = []
            var buffer = [UInt8](repeating: 0, count: 4096)
            var senderAddr = sockaddr_in()
            for _ in 0..<maxPackets {
                var senderLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &senderAddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.recvfrom(fd, &buffer, buffer.count, 0, $0, &senderLen)
                    }
                }
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if n == 0 { continue }
                // 仅接受来自 127.0.0.1 的回环数据报
                guard senderAddr.sin_family == sa_family_t(AF_INET),
                      senderAddr.sin_addr.s_addr == inet_addr("127.0.0.1") else {
                    continue
                }
                results.append((Data(buffer[0..<n]), senderAddr))
            }
            return results
        }

        func sendto(_ data: Data, to destination: sockaddr_in) {
            lock.lock()
            defer { lock.unlock() }
            guard !isClosed, fd >= 0 else { return }
            var addr = destination
            data.withUnsafeBytes { rawBuf in
                guard let ptr = rawBuf.baseAddress else { return }
                _ = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.sendto(fd, ptr, data.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
        }

        func closeOnce() {
            lock.lock()
            if isClosed {
                lock.unlock()
                return
            }
            isClosed = true
            if let source = readSource {
                readSource = nil
                lock.unlock()
                // 挂有 DispatchSourceRead 时必须先 cancel，在 cancelHandler 中真正 close(fd)
                source.cancel()
                return
            }
            let rawFD = fd
            fd = -1
            if rawFD >= 0 {
                Darwin.close(rawFD)
            }
            lock.unlock()
        }

        private func finishCloseAfterSourceCancel() {
            lock.lock()
            isClosed = true
            let rawFD = fd
            fd = -1
            if rawFD >= 0 {
                Darwin.close(rawFD)
            }
            lock.unlock()
        }
    }

    // MARK: - 内部状态与计数辅助

    private func canForwardTraffic() -> Bool {
        lock.lock()
        let ok = !isStopped && !isTripped
        lock.unlock()
        return ok && monitor.isHealthyNow
    }

    /// 注册本机回环入站连接（熔断期间允许短暂接入以回复 503 / SOCKS5 0x02 / SERVFAIL，但绝不放行上游转发）。
    private func registerClientStream(id: UUID, stream: RawTcpStream) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if isStopped { return false }
        activeStreams[id] = stream
        return true
    }

    /// 注册上游出站转发流；若已停止或触发熔断立即拒收，杜绝熔断切换瞬间漏网连接。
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
        RawTcpStream.isLoopbackIPv4(endpoint)
    }
}
