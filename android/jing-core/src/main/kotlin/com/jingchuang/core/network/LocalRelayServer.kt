package com.jingchuang.core.network

import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.TrafficStats
import com.jingchuang.core.model.UdpPolicyMode
import com.jingchuang.core.policy.IPv4Octets
import com.jingchuang.core.policy.Policy
import com.jingchuang.core.protocol.DnsWireCodec
import com.jingchuang.core.protocol.Socks5UdpPacket
import com.jingchuang.core.protocol.StunCatalog
import com.jingchuang.core.protocol.StunCodec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * 本机回环防漏中转工作模式。
 */
sealed class LocalRelayMode {
    /** 隔离浏览器严格模式（供 Android WebView ProxyController 使用）：仅允许 HTTPS 443 公网域名。 */
    object BrowserStrict : LocalRelayMode()

    /** 系统级 VPN 隧道模式（供 hev-socks5-tunnel 使用）：SOCKS5 TCP+UDP、虚拟 DNS 10.8.0.53:53 拦截、QUIC/IPv6/DoT 阻断与受控 STUN UDP。 */
    data class PacketTunnel(
        val virtualDnsIP: String,
        val authUsername: String? = null,
        val authPassword: String? = null
    ) : LocalRelayMode() {
        val requiresAuth: Boolean
            get() = !authUsername.isNullOrEmpty() || !authPassword.isNullOrEmpty()
    }
}

/**
 * 核心本机回环防漏中转服务器（监听 `127.0.0.1:0`）：
 * 统一为「系统 VPN 隧道」与「免 VPN 内置隔离浏览器」提供策略门禁、Cloudflare DoH 强制解析、
 * 受控 STUN UDP 转发与毫秒级黑洞熔断（Kill Switch）。
 */
class LocalRelayServer(
    private val mode: LocalRelayMode,
    private val dialer: UpstreamTunnelDialing,
    private val dns: SecureDnsClient,
    private val monitor: ExitRouteMonitor,
    private val stunRelay: StunUdpRelay?,
    private val udpMode: UdpPolicyMode
) {
    @Volatile
    var listenPort: Int = 0
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val stopped = AtomicBoolean(false)
    private val tripped = AtomicBoolean(false)

    @Volatile
    private var serverSocket: ServerSocket? = null

    private val activeStreams = ConcurrentHashMap<String, RawTcpStream>()
    private val activeUdpSockets = ConcurrentHashMap<String, DatagramSocket>()
    private val allowedStunIPs = ConcurrentHashMap<String, Long>()

    private val upBytes = AtomicLong(0L)
    private val downBytes = AtomicLong(0L)
    private val blockedUdpCount = AtomicInteger(0)

    /** 启动本机 `127.0.0.1` 监听并返回系统分配的回环端口号。 */
    suspend fun start(): Int = withContext(Dispatchers.IO) {
        val loopback = InetAddress.getByAddress("127.0.0.1", byteArrayOf(127, 0, 0, 1))
        val ss = ServerSocket(0, 128, loopback)
        serverSocket = ss
        listenPort = ss.localPort

        scope.launch {
            while (isActive && !stopped.get() && !ss.isClosed) {
                val clientSocket = try {
                    ss.accept()
                } catch (_: Exception) {
                    if (stopped.get() || ss.isClosed) break
                    delay(50L)
                    continue
                }
                acceptIncoming(clientSocket)
            }
        }
        listenPort
    }

    /** 触发严格黑洞熔断：保持监听占位，但立即切断所有活动流与 UDP 套接字，并拒绝一切后续转发。 */
    fun tripKillSwitch(reason: String) {
        monitor.trip(reason)
        tripped.set(true)
        closeActiveSessions()
        stunRelay?.stop()
    }

    /** 彻底关闭中转服务器并释放全部连接与套接字。 */
    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        tripped.set(true)
        runCatching { serverSocket?.close() }
        serverSocket = null
        closeActiveSessions()
        scope.cancel()
    }

    fun currentTrafficStats(): TrafficStats = TrafficStats(
        upBytes = upBytes.get(),
        downBytes = downBytes.get(),
        upPackets = 0L,
        downPackets = 0L,
        activeConnections = activeStreams.size,
        blockedUdpCount = blockedUdpCount.get(),
        dohQueryCount = dns.completedCount,
        stunVerifiedReplies = stunRelay?.verifiedReplies ?: 0
    )

    private fun closeActiveSessions() {
        for ((_, stream) in activeStreams) {
            stream.close()
        }
        activeStreams.clear()
        for ((_, sock) in activeUdpSockets) {
            runCatching { sock.close() }
        }
        activeUdpSockets.clear()
    }

    private fun acceptIncoming(socket: Socket) {
        // 严格只接受 127.0.0.1 来源连接
        if (!socket.inetAddress.isLoopbackAddress || socket.inetAddress.hostAddress != "127.0.0.1") {
            runCatching { socket.close() }
            return
        }
        val stream = RawTcpStream(socket)
        val id = UUID.randomUUID().toString()
        if (stopped.get()) {
            stream.close()
            return
        }
        activeStreams[id] = stream
        scope.launch {
            try {
                handleClient(stream)
            } catch (_: Throwable) {
                // 连接异常或被熔断时静默收尾
            } finally {
                activeStreams.remove(id)
                stream.close()
            }
        }
    }

    private suspend fun handleClient(client: RawTcpStream) {
        val first = client.readExact(1, timeoutMs = 8_000)
        if (first.isEmpty()) return
        when (mode) {
            is LocalRelayMode.BrowserStrict -> {
                // 严格模式隔离：隔离浏览器中转严禁接受 SOCKS5 协议
                if (first[0].toInt() == 0x05) {
                    runCatching { client.write(byteArrayOf(0x05, 0xFF.toByte())) }
                    return
                }
                handleHttpProxyClient(client, first[0])
            }
            is LocalRelayMode.PacketTunnel -> {
                // 严格模式隔离：VPN 隧道中转仅接受 SOCKS5，严禁接受 HTTP CONNECT / 明文代理请求
                if (first[0].toInt() != 0x05) {
                    runCatching {
                        client.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    }
                    return
                }
                handleSocks5Client(client, mode)
            }
        }
    }

    // MARK: - HTTP CONNECT 模式（服务免 VPN 隔离浏览器）

    private suspend fun handleHttpProxyClient(client: RawTcpStream, firstByte: Byte) {
        val rest = client.readUntil(
            delimiter = byteArrayOf(0x0D, 0x0A, 0x0D, 0x0A),
            maxBytes = 8191,
            timeoutMs = 8_000
        )
        val rawHeader = ByteArray(1 + rest.size)
        rawHeader[0] = firstByte
        System.arraycopy(rest, 0, rawHeader, 1, rest.size)
        val headerString = String(rawHeader, Charsets.US_ASCII)

        if (!canForwardTraffic()) {
            runCatching { client.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".toByteArray()) }
            return
        }

        val isBrowserStrict = mode is LocalRelayMode.BrowserStrict
        if (!headerString.startsWith("CONNECT ")) {
            runCatching { client.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray()) }
            return
        }

        val target = try {
            Policy.parseConnectRequest(
                header = headerString,
                allowAllPorts = !isBrowserStrict,
                allowPublicIP = !isBrowserStrict
            )
        } catch (_: Throwable) {
            runCatching { client.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".toByteArray()) }
            return
        }

        val resolvedIP = if (target.isIPv4) {
            target.host
        } else {
            try {
                dns.resolvePublicIPv4(target.host).ipv4
            } catch (_: Throwable) {
                runCatching { client.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".toByteArray()) }
                return
            }
        }

        if (!canForwardTraffic()) {
            runCatching { client.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".toByteArray()) }
            return
        }

        val upstream = try {
            dialer.openRawTunnel(ipv4 = resolvedIP, port = target.port, timeoutMs = 10_000)
        } catch (_: Throwable) {
            runCatching { client.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".toByteArray()) }
            return
        }

        val upId = UUID.randomUUID().toString()
        if (!canForwardTraffic()) {
            upstream.close()
            runCatching { client.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".toByteArray()) }
            return
        }
        activeStreams[upId] = upstream
        try {
            client.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
            RawTcpStream.pipe(client, upstream) { up, down ->
                if (up > 0) upBytes.addAndGet(up)
                if (down > 0) downBytes.addAndGet(down)
            }
        } finally {
            activeStreams.remove(upId)
            upstream.close()
        }
    }

    // MARK: - SOCKS5 模式（服务 Android VpnService + hev-socks5-tunnel）

    private suspend fun handleSocks5Client(client: RawTcpStream, tunnelMode: LocalRelayMode.PacketTunnel) {
        val nMethods = client.readExact(1, timeoutMs = 5_000)[0].toInt() and 0xFF
        if (nMethods <= 0) return
        val methods = client.readExact(nMethods, timeoutMs = 5_000)
        if (tunnelMode.requiresAuth) {
            if (methods.none { it.toInt() == 0x02 }) {
                runCatching { client.write(byteArrayOf(0x05, 0xFF.toByte())) }
                return
            }
            client.write(byteArrayOf(0x05, 0x02))
            if (!verifySocks5Rfc1929Auth(client, tunnelMode.authUsername, tunnelMode.authPassword)) {
                return
            }
        } else {
            if (methods.none { it.toInt() == 0x00 }) {
                runCatching { client.write(byteArrayOf(0x05, 0xFF.toByte())) }
                return
            }
            client.write(byteArrayOf(0x05, 0x00))
        }

        val reqHead = client.readExact(4, timeoutMs = 6_000)
        if (reqHead[0].toInt() != 0x05 || reqHead[2].toInt() != 0x00) return
        val cmd = reqHead[1].toInt() and 0xFF
        val atyp = reqHead[3].toInt() and 0xFF

        val dstHost: String
        val isIPv4: Boolean
        when (atyp) {
            0x01 -> {
                val ipBytes = client.readExact(4, timeoutMs = 4_000)
                dstHost = IPv4Octets(
                    ipBytes[0].toInt() and 0xFF,
                    ipBytes[1].toInt() and 0xFF,
                    ipBytes[2].toInt() and 0xFF,
                    ipBytes[3].toInt() and 0xFF
                ).format()
                isIPv4 = true
            }
            0x03 -> {
                val len = client.readExact(1, timeoutMs = 4_000)[0].toInt() and 0xFF
                val nameBytes = client.readExact(len, timeoutMs = 4_000)
                dstHost = String(nameBytes, Charsets.US_ASCII)
                isIPv4 = false
            }
            0x04 -> {
                // 严格阻断全部 IPv6
                client.readExact(18, timeoutMs = 4_000)
                runCatching { client.write(byteArrayOf(0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
                return
            }
            else -> {
                runCatching { client.write(byteArrayOf(0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
                return
            }
        }
        val portBytes = client.readExact(2, timeoutMs = 4_000)
        val dstPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

        if (cmd == 0x03) {
            handleSocks5UdpAssociate(client)
            return
        }

        if (cmd != 0x01) {
            runCatching { client.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }

        // 拦截发往虚拟 DNS IP 的 TCP DNS 查询，转交加密 Cloudflare DoH
        if (isIPv4 && dstHost == tunnelMode.virtualDnsIP && dstPort == 53) {
            handleTcpVirtualDns(client)
            return
        }

        // 封堵外部 DoT (TCP 853，Android 私人 DNS) 与非虚拟 DNS 的 TCP 53，防止绕过 DoH 防漏
        if (dstPort == 853 || dstPort == 53) {
            runCatching { client.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }

        if (!canForwardTraffic()) {
            runCatching { client.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }

        val targetIP = if (isIPv4) {
            if (!Policy.isCanonicalPublicIPv4(dstHost)) {
                runCatching { client.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
                return
            }
            dstHost
        } else {
            try {
                val validHost = Policy.validateHost(dstHost, allowPublicIP = false)
                dns.resolvePublicIPv4(validHost).ipv4
            } catch (_: Throwable) {
                runCatching { client.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
                return
            }
        }

        if (!canForwardTraffic()) {
            runCatching { client.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }

        val upstream = try {
            dialer.openRawTunnel(ipv4 = targetIP, port = dstPort, timeoutMs = 10_000)
        } catch (_: Throwable) {
            runCatching { client.write(byteArrayOf(0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }

        val upId = UUID.randomUUID().toString()
        if (!canForwardTraffic()) {
            upstream.close()
            runCatching { client.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }
        activeStreams[upId] = upstream
        try {
            client.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
            RawTcpStream.pipe(client, upstream) { up, down ->
                if (up > 0) upBytes.addAndGet(up)
                if (down > 0) downBytes.addAndGet(down)
            }
        } finally {
            activeStreams.remove(upId)
            upstream.close()
        }
    }

    private suspend fun verifySocks5Rfc1929Auth(
        client: RawTcpStream,
        expectedUser: String?,
        expectedPass: String?
    ): Boolean {
        val ver = client.readExact(1, timeoutMs = 5_000)[0].toInt() and 0xFF
        if (ver != 0x01) {
            runCatching { client.write(byteArrayOf(0x01, 0x01)) }
            return false
        }
        val uLen = client.readExact(1, timeoutMs = 5_000)[0].toInt() and 0xFF
        val uBytes = client.readExact(uLen, timeoutMs = 5_000)
        val pLen = client.readExact(1, timeoutMs = 5_000)[0].toInt() and 0xFF
        val pBytes = client.readExact(pLen, timeoutMs = 5_000)

        if (expectedUser.isNullOrEmpty() || expectedPass.isNullOrEmpty()) {
            runCatching { client.write(byteArrayOf(0x01, 0x01)) }
            return false
        }
        val expectedUserBytes = expectedUser.toByteArray(Charsets.UTF_8)
        val expectedPassBytes = expectedPass.toByteArray(Charsets.UTF_8)
        val userOk = MessageDigest.isEqual(uBytes, expectedUserBytes)
        val passOk = MessageDigest.isEqual(pBytes, expectedPassBytes)
        if (!userOk || !passOk) {
            runCatching { client.write(byteArrayOf(0x01, 0x01)) }
            return false
        }
        client.write(byteArrayOf(0x01, 0x00))
        return true
    }

    // MARK: - 虚拟 DNS（10.8.0.53:53）强制转 Cloudflare DoH

    private suspend fun handleTcpVirtualDns(client: RawTcpStream) {
        client.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
        while (!stopped.get()) {
            val lenBytes = try {
                client.readExact(2, timeoutMs = 10_000)
            } catch (_: Throwable) {
                break
            }
            val msgLen = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
            if (msgLen < 17 || msgLen > 4096) break
            val queryData = client.readExact(msgLen, timeoutMs = 6_000)
            val replyData = processVirtualDnsPacket(queryData)
            if (replyData.isEmpty()) break
            val framed = ByteArrayOutputStream(2 + replyData.size)
            framed.write((replyData.size ushr 8) and 0xFF)
            framed.write(replyData.size and 0xFF)
            framed.write(replyData)
            client.write(framed.toByteArray(), timeoutMs = 5_000)
        }
    }

    internal suspend fun processVirtualDnsPacket(queryData: ByteArray): ByteArray {
        val query = try {
            DnsWireCodec.parseIncomingQuery(queryData)
        } catch (_: Throwable) {
            return ByteArray(0)
        }
        if (!canForwardTraffic()) {
            return DnsWireCodec.buildEmptyReply(query, rcode = 2) // SERVFAIL（黑洞熔断）
        }
        // 阻断 IPv6 (AAAA) 与 HTTP/3 QUIC 发现记录 (HTTPS / SVCB)，返回干净的 NOERROR 空应答
        if (query.qtype == DnsWireCodec.QTYPE_AAAA ||
            query.qtype == DnsWireCodec.QTYPE_HTTPS ||
            query.qtype == DnsWireCodec.QTYPE_SVCB
        ) {
            return DnsWireCodec.buildEmptyReply(query, rcode = 0)
        }
        if (query.qtype != DnsWireCodec.QTYPE_A) {
            return DnsWireCodec.buildEmptyReply(query, rcode = 0)
        }
        val validHost = try {
            Policy.validateHost(query.qname, allowPublicIP = false)
        } catch (_: Throwable) {
            return DnsWireCodec.buildEmptyReply(query, rcode = 3) // NXDOMAIN（拦截本地/保留域名）
        }
        return try {
            val answer = dns.resolvePublicIPv4(validHost)
            if (validHost in StunCatalog.allowedHosts) {
                registerAllowedStunIP(answer.ipv4, ttlSec = maxOf(answer.ttl, 120))
            }
            DnsWireCodec.buildAReply(query, answer.ipv4, maxOf(1, answer.ttl))
        } catch (_: Throwable) {
            DnsWireCodec.buildEmptyReply(query, rcode = 2)
        }
    }

    // MARK: - SOCKS5 UDP ASSOCIATE（DNS 拦截 + QUIC 阻断 + 受控 STUN）

    private suspend fun handleSocks5UdpAssociate(controlClient: RawTcpStream) {
        val tunnelMode = mode as? LocalRelayMode.PacketTunnel
        if (tunnelMode == null) {
            runCatching { controlClient.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }
        val virtualDnsIP = tunnelMode.virtualDnsIP

        val loopback = InetAddress.getByAddress("127.0.0.1", byteArrayOf(127, 0, 0, 1))
        val udpSock = try {
            DatagramSocket(InetSocketAddress(loopback, 0)).apply { soTimeout = 500 }
        } catch (_: Exception) {
            runCatching { controlClient.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0)) }
            return
        }

        val udpId = UUID.randomUUID().toString()
        val closedFlag = AtomicBoolean(false)
        if (stopped.get()) {
            runCatching { udpSock.close() }
            return
        }
        activeUdpSockets[udpId] = udpSock

        try {
            val localUdpPort = udpSock.localPort
            val reply = byteArrayOf(
                0x05, 0x00, 0x00, 0x01,
                127, 0, 0, 1,
                ((localUdpPort ushr 8) and 0xFF).toByte(),
                (localUdpPort and 0xFF).toByte()
            )
            controlClient.write(reply, timeoutMs = 5_000)

            val udpJob = scope.launch {
                val buf = ByteArray(4096)
                val pkt = DatagramPacket(buf, buf.size)
                while (isActive && !closedFlag.get() && !stopped.get()) {
                    try {
                        udpSock.receive(pkt)
                        if (pkt.length <= 0) continue
                        val senderAddr = pkt.address
                        if (!senderAddr.isLoopbackAddress || senderAddr.hostAddress != "127.0.0.1") continue
                        val datagram = pkt.data.copyOf(pkt.length)
                        val senderPort = pkt.port
                        launch {
                            handleLocalUdpDatagram(
                                datagram = datagram,
                                udpSock = udpSock,
                                closedFlag = closedFlag,
                                senderAddr = senderAddr,
                                senderPort = senderPort,
                                virtualDnsIP = virtualDnsIP
                            )
                        }
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (_: Exception) {
                        break
                    }
                }
            }

            // 保持控制 TCP 连接存活；一旦 hev-socks5-tunnel 关闭控制连接即清理 UDP 套接字
            while (!stopped.get()) {
                try {
                    val chunk = controlClient.readSome(maxBytes = 32, timeoutMs = 60_000)
                    if (chunk.isEmpty()) break
                } catch (_: JingError.Timeout) {
                    continue
                } catch (_: Throwable) {
                    break
                }
            }
            closedFlag.set(true)
            udpJob.cancel()
        } finally {
            closedFlag.set(true)
            activeUdpSockets.remove(udpId)
            runCatching { udpSock.close() }
        }
    }

    private suspend fun handleLocalUdpDatagram(
        datagram: ByteArray,
        udpSock: DatagramSocket,
        closedFlag: AtomicBoolean,
        senderAddr: InetAddress,
        senderPort: Int,
        virtualDnsIP: String
    ) {
        if (closedFlag.get()) return
        val unwrapped = Socks5UdpPacket.unwrap(datagram)
        if (unwrapped == null) {
            blockedUdpCount.incrementAndGet()
            return
        }

        // 1. 系统虚拟 DNS 53 -> 强制 Cloudflare DoH
        if (unwrapped.address == virtualDnsIP && unwrapped.port == 53) {
            val replyDns = processVirtualDnsPacket(unwrapped.payload)
            if (closedFlag.get() || replyDns.isEmpty()) return
            val wrapped = Socks5UdpPacket.wrap(virtualDnsIP, 53, replyDns) ?: return
            runCatching { udpSock.send(DatagramPacket(wrapped, wrapped.size, senderAddr, senderPort)) }
            return
        }

        // 2. 熔断期间直接丢弃全部其他 UDP
        if (!canForwardTraffic()) {
            blockedUdpCount.incrementAndGet()
            return
        }

        // 3. QUIC (UDP 443) 强制丢弃
        if (unwrapped.port == 443) {
            blockedUdpCount.incrementAndGet()
            return
        }

        // 4. 受控公网 STUN UDP
        val activeStun = stunRelay
        if (udpMode == UdpPolicyMode.RESIDENTIAL_STUN &&
            activeStun != null &&
            unwrapped.port in StunCatalog.allowedPorts &&
            isAllowedStunIP(unwrapped.address) &&
            StunCodec.isValidBindingRequest(unwrapped.payload) != null
        ) {
            try {
                val stunReply = activeStun.forwardBindingRequest(
                    payload = unwrapped.payload,
                    targetIPv4 = unwrapped.address,
                    targetPort = unwrapped.port
                )
                if (!closedFlag.get()) {
                    val wrapped = Socks5UdpPacket.wrap(unwrapped.address, unwrapped.port, stunReply) ?: return
                    runCatching { udpSock.send(DatagramPacket(wrapped, wrapped.size, senderAddr, senderPort)) }
                }
                return
            } catch (_: Throwable) {
                blockedUdpCount.incrementAndGet()
                return
            }
        }

        // 5. 其余一切未知 UDP 一律静默拦截
        blockedUdpCount.incrementAndGet()
    }

    private fun canForwardTraffic(): Boolean =
        !stopped.get() && !tripped.get() && monitor.isHealthyNow

    private fun registerAllowedStunIP(ip: String, ttlSec: Int) {
        val expiresAt = System.nanoTime() + maxOf(ttlSec, 120) * 1_000_000_000L
        allowedStunIPs[ip] = expiresAt
    }

    private fun isAllowedStunIP(ip: String): Boolean {
        val exp = allowedStunIPs[ip] ?: return false
        return exp > System.nanoTime()
    }
}
