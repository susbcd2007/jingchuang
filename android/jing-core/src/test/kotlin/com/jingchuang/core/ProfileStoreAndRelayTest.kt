package com.jingchuang.core

import com.jingchuang.core.audit.ExitAuditRunner
import com.jingchuang.core.audit.SelfCheckRunner
import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.ProxyCredentials
import com.jingchuang.core.model.ProxyKind
import com.jingchuang.core.model.ProxyProfile
import com.jingchuang.core.model.ResolvedProxyTarget
import com.jingchuang.core.model.UdpPolicyMode
import com.jingchuang.core.network.DefaultSocketFactory
import com.jingchuang.core.network.ExitRouteMonitor
import com.jingchuang.core.network.LocalRelayMode
import com.jingchuang.core.network.LocalRelayServer
import com.jingchuang.core.network.ProtectedSocketFactory
import com.jingchuang.core.network.RawTcpStream
import com.jingchuang.core.network.SecureDnsClient
import com.jingchuang.core.network.UdpAssociateResult
import com.jingchuang.core.network.UpstreamTunnelDialing
import com.jingchuang.core.policy.BrowserRegion
import com.jingchuang.core.policy.CloudflareTraceResult
import com.jingchuang.core.protocol.DnsWireCodec
import com.jingchuang.core.protocol.Socks5UdpPacket
import com.jingchuang.core.storage.InMemoryCredentialStore
import com.jingchuang.core.storage.ProfileStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import kotlin.concurrent.thread

class ProfileStoreAndRelayTest {

    @Test
    fun profileStoreEnforcesPasswordReentryAndNeverWritesPlaintextPassword() {
        val dir = Files.createTempDirectory("jing-store-test").toFile()
        try {
            val creds = InMemoryCredentialStore()
            val store = ProfileStore(dir, creds)

            val saved = store.upsertProfile(
                name = "美东住宅 1",
                kind = ProxyKind.RESIDENTIAL_SOCKS5,
                host = "38.147.20.11",
                port = 1080,
                username = "alice",
                passwordInput = "s3cr3t_pass!",
                udpMode = UdpPolicyMode.RESIDENTIAL_STUN
            )
            // JSON 文件绝对不可含明文密码
            val rawJson = store.workspaceFile.readText(Charsets.UTF_8)
            assertFalse(rawJson.contains("s3cr3t_pass!"))
            assertEquals("s3cr3t_pass!", store.loadCredentials(saved.id)?.password)

            // 仅改名称可以保留原密码
            val renamed = store.upsertProfile(
                existingId = saved.id,
                name = "美东住宅 1-重命名",
                kind = ProxyKind.RESIDENTIAL_SOCKS5,
                host = "38.147.20.11",
                port = 1080,
                username = "alice",
                passwordInput = "",
                udpMode = UdpPolicyMode.BLOCK_ALL
            )
            assertEquals("美东住宅 1-重命名", renamed.name)
            assertEquals("s3cr3t_pass!", store.loadCredentials(saved.id)?.password)

            // 更换网关 IP 时留空密码必须被拒绝
            try {
                store.upsertProfile(
                    existingId = saved.id,
                    name = "美东住宅 1",
                    kind = ProxyKind.RESIDENTIAL_SOCKS5,
                    host = "38.147.20.22",
                    port = 1080,
                    username = "alice",
                    passwordInput = "",
                    udpMode = UdpPolicyMode.BLOCK_ALL
                )
                throw AssertionError("Expected password re-entry rejection on host change")
            } catch (_: JingError.InvalidProfile) {
                // expected
            }

            // 本机自检应全部通过
            val report = SelfCheckRunner.run(creds)
            assertTrue(report.allPassed)
            assertEquals(5, report.passedCount)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun localRelayHandlesVirtualDnsBlocksQuicAndHonorsKillSwitch() = runBlocking {
        // 启动一个本地回环 Echo 目标服务器，供模拟上游拨号器转发
        val echoServer = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val echoThread = thread(isDaemon = true) {
            runCatching {
                while (!echoServer.isClosed) {
                    val s = echoServer.accept()
                    thread(isDaemon = true) {
                        s.use {
                            val buf = ByteArray(1024)
                            val n = it.getInputStream().read(buf)
                            if (n > 0) {
                                it.getOutputStream().write(buf, 0, n)
                                it.getOutputStream().flush()
                            }
                        }
                    }
                }
            }
        }

        val profile = ProxyProfile(
            name = "测试住宅",
            kind = ProxyKind.RESIDENTIAL_SOCKS5,
            host = "38.147.20.11",
            port = 1080,
            username = "u",
            hasPassword = true,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )
        val fakeTarget = ResolvedProxyTarget(profile, "38.147.20.11", ProxyCredentials("u", "p"))
        val fakeDialer = object : UpstreamTunnelDialing {
            override val target: ResolvedProxyTarget = fakeTarget
            override val label: String = "mock"
            override val socketFactory: ProtectedSocketFactory = DefaultSocketFactory()
            override suspend fun openRawTunnel(ipv4: String, port: Int, timeoutMs: Int): RawTcpStream {
                val sock = Socket("127.0.0.1", echoServer.localPort)
                return RawTcpStream(sock)
            }
            override suspend fun openUdpAssociate(timeoutMs: Int): UdpAssociateResult =
                throw JingError.StunUnsupported
        }

        val dns = SecureDnsClient(fakeDialer) { queryBytes ->
            val q = DnsWireCodec.parseIncomingQuery(queryBytes)
            DnsWireCodec.buildAReply(q, "104.18.32.7", ttl = 30)
        }
        val monitor = ExitRouteMonitor.open(
            ip123Probe = {
                BrowserRegion.parse("""{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/Phoenix"}""")
            },
            cloudflareProbe = { CloudflareTraceResult("38.147.20.11", "IAD") },
            dohCounter = { dns.completedCount }
        )

        val relay = LocalRelayServer(
            mode = LocalRelayMode.PacketTunnel(virtualDnsIP = "10.8.0.53"),
            dialer = fakeDialer,
            dns = dns,
            monitor = monitor,
            stunRelay = null,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )

        try {
            val port = relay.start()

            // 1. 验证 SOCKS5 TCP 转发（公网 IPv4 放行）
            Socket("127.0.0.1", port).use { s ->
                s.soTimeout = 3000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                val m = ByteArray(2); inp.read(m)
                assertEquals(0x00, m[1].toInt())
                // CONNECT 104.18.32.7:443
                out.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 104, 18, 32, 7, 0x01, 0xBB.toByte()))
                val rep = ByteArray(10); inp.read(rep)
                assertEquals(0x00, rep[1].toInt())
                out.write("ping".toByteArray())
                val echo = ByteArray(4); inp.read(echo)
                assertEquals("ping", String(echo))
            }

            // 2. 验证 IPv6 (ATYP=0x04) 被严格拒绝
            Socket("127.0.0.1", port).use { s ->
                s.soTimeout = 3000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                inp.read(ByteArray(2))
                val ipv6Req = ByteArray(22)
                ipv6Req[0] = 0x05; ipv6Req[1] = 0x01; ipv6Req[3] = 0x04; ipv6Req[21] = 80
                out.write(ipv6Req)
                val rep = ByteArray(10); inp.read(rep)
                assertEquals(0x08, rep[1].toInt())
            }

            // 3. 验证 SOCKS5 UDP ASSOCIATE 虚拟 DNS 10.8.0.53:53 走 DoH 并拦截 QUIC 443
            Socket("127.0.0.1", port).use { ctrl ->
                ctrl.soTimeout = 3000
                val out = ctrl.getOutputStream()
                val inp = ctrl.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                inp.read(ByteArray(2))
                out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                val rep = ByteArray(10); inp.read(rep)
                assertEquals(0x00, rep[1].toInt())
                val udpPort = ((rep[8].toInt() and 0xFF) shl 8) or (rep[9].toInt() and 0xFF)

                DatagramSocket().use { udpClient ->
                    udpClient.soTimeout = 3000
                    val dnsQuery = DnsWireCodec.buildAQuery("claude.ai")
                    val wrappedDns = Socks5UdpPacket.wrap("10.8.0.53", 53, dnsQuery)!!
                    val loopback = InetAddress.getByName("127.0.0.1")
                    udpClient.send(DatagramPacket(wrappedDns, wrappedDns.size, loopback, udpPort))
                    val buf = ByteArray(1024)
                    val respPkt = DatagramPacket(buf, buf.size)
                    udpClient.receive(respPkt)
                    val unwrapped = Socks5UdpPacket.unwrap(respPkt.data, respPkt.length)!!
                    val parsedDns = DnsWireCodec.parseAResponse(unwrapped.payload, "claude.ai")
                    assertEquals("104.18.32.7", parsedDns.ipv4)

                    // 发送 QUIC (UDP 443) 应被静默丢弃并计入 blockedUdpCount
                    val quic = Socks5UdpPacket.wrap("104.18.32.7", 443, byteArrayOf(0xC0.toByte(), 0x00, 0x00, 0x01))!!
                    udpClient.send(DatagramPacket(quic, quic.size, loopback, udpPort))
                    Thread.sleep(150)
                    assertTrue(relay.currentTrafficStats().blockedUdpCount >= 1)
                }
            }

            // 4. 触发黑洞熔断后，后续 CONNECT 必须立即返回拒绝（REP=0x02）
            relay.tripKillSwitch("测试出口漂移熔断")
            Socket("127.0.0.1", port).use { s ->
                s.soTimeout = 3000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                inp.read(ByteArray(2))
                out.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 104, 18, 32, 7, 0x01, 0xBB.toByte()))
                val rep = ByteArray(10); inp.read(rep)
                assertEquals(0x02, rep[1].toInt())
            }

            // 5. 校验 WebRTC 评估器（含 timeout / unavailable 明确判为未通过）
            assertTrue(ExitAuditRunner.evaluateWebRtcRecord("blocked", "38.147.20.11").passed)
            assertFalse(ExitAuditRunner.evaluateWebRtcRecord("timeout", "38.147.20.11").passed)
            assertFalse(ExitAuditRunner.evaluateWebRtcRecord("unavailable", "38.147.20.11").passed)
            assertFalse(ExitAuditRunner.evaluateWebRtcRecord("1|2|1|0|0|", "38.147.20.11").passed)
            assertTrue(ExitAuditRunner.evaluateWebRtcRecord("1|2|0|1|1|38.147.20.11", "38.147.20.11").passed)
            assertFalse(ExitAuditRunner.evaluateWebRtcRecord("1|2|0|1|1|1.2.3.4", "38.147.20.11").passed)
        } finally {
            relay.stop()
            echoServer.close()
            echoThread.interrupt()
        }
    }

    @Test
    fun profileStoreBacksUpCorruptWorkspaceJsonBeforeReturningEmpty() {
        val dir = Files.createTempDirectory("jing-corrupt-test").toFile()
        try {
            val store = ProfileStore(dir, InMemoryCredentialStore())
            val corruptPayload = "{not-valid-json!!!"
            store.workspaceFile.writeText(corruptPayload, Charsets.UTF_8)

            val loaded = store.loadWorkspace()
            assertTrue(loaded.profiles.isEmpty())

            val backups = dir.listFiles { f -> f.name.startsWith("profiles.v1.json.corrupt.") && f.name.endsWith(".bak") }
                ?.toList()
                ?: emptyList()
            assertEquals(1, backups.size)
            assertEquals(corruptPayload, backups.first().readText(Charsets.UTF_8))

            // 再次读取不应重复生成多余备份
            assertTrue(store.loadWorkspace().profiles.isEmpty())
            val backupsAfterSecondRead = dir.listFiles { f -> f.name.startsWith("profiles.v1.json.corrupt.") }?.size ?: 0
            assertEquals(1, backupsAfterSecondRead)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun localRelayEnforcesModeIsolationRfc1929AuthAndBlocksTcpDotAndExternalDns() = runBlocking {
        val echoServer = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val echoThread = thread(isDaemon = true) {
            runCatching {
                while (!echoServer.isClosed) {
                    val s = echoServer.accept()
                    thread(isDaemon = true) {
                        s.use {
                            val buf = ByteArray(1024)
                            val n = it.getInputStream().read(buf)
                            if (n > 0) {
                                it.getOutputStream().write(buf, 0, n)
                                it.getOutputStream().flush()
                            }
                        }
                    }
                }
            }
        }

        val profile = ProxyProfile(
            name = "测试住宅",
            kind = ProxyKind.RESIDENTIAL_SOCKS5,
            host = "38.147.20.11",
            port = 1080,
            username = "u",
            hasPassword = true,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )
        val fakeTarget = ResolvedProxyTarget(profile, "38.147.20.11", ProxyCredentials("u", "p"))
        val fakeDialer = object : UpstreamTunnelDialing {
            override val target: ResolvedProxyTarget = fakeTarget
            override val label: String = "mock"
            override val socketFactory: ProtectedSocketFactory = DefaultSocketFactory()
            override suspend fun openRawTunnel(ipv4: String, port: Int, timeoutMs: Int): RawTcpStream =
                RawTcpStream(Socket("127.0.0.1", echoServer.localPort))
            override suspend fun openUdpAssociate(timeoutMs: Int): UdpAssociateResult =
                throw JingError.StunUnsupported
        }
        val dns = SecureDnsClient(fakeDialer) { queryBytes ->
            val q = DnsWireCodec.parseIncomingQuery(queryBytes)
            DnsWireCodec.buildAReply(q, "104.18.32.7", ttl = 30)
        }
        val monitor = ExitRouteMonitor.open(
            ip123Probe = {
                BrowserRegion.parse("""{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/Phoenix"}""")
            },
            cloudflareProbe = { CloudflareTraceResult("38.147.20.11", "IAD") },
            dohCounter = { dns.completedCount }
        )

        val tunnelRelay = LocalRelayServer(
            mode = LocalRelayMode.PacketTunnel(
                virtualDnsIP = "10.8.0.53",
                authUsername = "jc_local_u",
                authPassword = "jc_local_secret_p"
            ),
            dialer = fakeDialer,
            dns = dns,
            monitor = monitor,
            stunRelay = null,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )
        val browserRelay = LocalRelayServer(
            mode = LocalRelayMode.BrowserStrict,
            dialer = fakeDialer,
            dns = dns,
            monitor = monitor,
            stunRelay = null,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )

        try {
            val tunnelPort = tunnelRelay.start()
            val browserPort = browserRelay.start()

            // 1. PacketTunnel 严格拒收 HTTP CONNECT
            Socket("127.0.0.1", tunnelPort).use { s ->
                s.soTimeout = 3000
                s.getOutputStream().write("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n".toByteArray())
                val resp = String(s.getInputStream().readBytes(), Charsets.US_ASCII)
                assertTrue(resp.startsWith("HTTP/1.1 403"))
            }

            // 2. BrowserStrict 严格拒收 SOCKS5
            Socket("127.0.0.1", browserPort).use { s ->
                s.soTimeout = 3000
                s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                val rep = ByteArray(2)
                assertEquals(2, s.getInputStream().read(rep))
                assertEquals(0x05, rep[0].toInt())
                assertEquals(0xFF.toByte(), rep[1])
            }

            // 3. PacketTunnel 启用凭据时拒收无认证 (0x00)
            Socket("127.0.0.1", tunnelPort).use { s ->
                s.soTimeout = 3000
                s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                val rep = ByteArray(2)
                assertEquals(2, s.getInputStream().read(rep))
                assertEquals(0xFF.toByte(), rep[1])
            }

            // 4. PacketTunnel 拒收错误 RFC 1929 密码
            Socket("127.0.0.1", tunnelPort).use { s ->
                s.soTimeout = 3000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x02))
                val m = ByteArray(2); inp.read(m)
                assertEquals(0x02, m[1].toInt())
                out.write(buildRfc1929Auth("jc_local_u", "wrong_pass"))
                val authRep = ByteArray(2); inp.read(authRep)
                assertEquals(0x01, authRep[1].toInt())
            }

            // 5. PacketTunnel 正确凭据下：拦截外部 TCP 853 (DoT) 与外部 TCP 53 (8.8.8.8:53)，放行虚拟 DNS 10.8.0.53:53 与普通 HTTPS 443
            fun openAuthedSocks(): Socket {
                val s = Socket("127.0.0.1", tunnelPort)
                s.soTimeout = 3000
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x02))
                val m = ByteArray(2); inp.read(m)
                assertEquals(0x02, m[1].toInt())
                out.write(buildRfc1929Auth("jc_local_u", "jc_local_secret_p"))
                val authRep = ByteArray(2); inp.read(authRep)
                assertEquals(0x00, authRep[1].toInt())
                return s
            }

            // 外部 TCP 853 (DoT) -> REP=0x02
            openAuthedSocks().use { s ->
                s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0x03, 0x55)) // port 853
                val rep = ByteArray(10); s.getInputStream().read(rep)
                assertEquals(0x02, rep[1].toInt())
            }

            // 外部 TCP 53 (8.8.8.8:53) -> REP=0x02
            openAuthedSocks().use { s ->
                s.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0x00, 0x35)) // port 53
                val rep = ByteArray(10); s.getInputStream().read(rep)
                assertEquals(0x02, rep[1].toInt())
            }

            // 虚拟 DNS TCP 10.8.0.53:53 -> 经 DoH 返回 A 记录
            openAuthedSocks().use { s ->
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 10, 8, 0, 53, 0x00, 0x35))
                val rep = ByteArray(10); inp.read(rep)
                assertEquals(0x00, rep[1].toInt())
                val query = DnsWireCodec.buildAQuery("claude.ai")
                out.write(byteArrayOf(((query.size ushr 8) and 0xFF).toByte(), (query.size and 0xFF).toByte()))
                out.write(query)
                out.flush()
                val lenBuf = ByteArray(2); assertEquals(2, inp.read(lenBuf))
                val respLen = ((lenBuf[0].toInt() and 0xFF) shl 8) or (lenBuf[1].toInt() and 0xFF)
                val dnsResp = ByteArray(respLen); assertEquals(respLen, inp.read(dnsResp))
                assertEquals("104.18.32.7", DnsWireCodec.parseAResponse(dnsResp, "claude.ai").ipv4)
            }

            // 正常公网 443 转发成功
            openAuthedSocks().use { s ->
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                out.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 104, 18, 32, 7, 0x01, 0xBB.toByte()))
                val rep = ByteArray(10); inp.read(rep)
                assertEquals(0x00, rep[1].toInt())
                out.write("ok".toByteArray())
                val echo = ByteArray(2); inp.read(echo)
                assertEquals("ok", String(echo))
            }
        } finally {
            tunnelRelay.stop()
            browserRelay.stop()
            echoServer.close()
            echoThread.interrupt()
        }
    }

    @Test
    fun secureDnsCleansInFlightOnLeaderCancellation() = runBlocking {
        val profile = ProxyProfile(
            name = "测试",
            kind = ProxyKind.SOCKS5,
            host = "38.147.20.11",
            port = 1080,
            username = "",
            hasPassword = false
        )
        val fakeDialer = object : UpstreamTunnelDialing {
            override val target = ResolvedProxyTarget(profile, "38.147.20.11", null)
            override val label = "mock"
            override val socketFactory: ProtectedSocketFactory = DefaultSocketFactory()
            override suspend fun openRawTunnel(ipv4: String, port: Int, timeoutMs: Int): RawTcpStream =
                throw UnsupportedOperationException()
            override suspend fun openUdpAssociate(timeoutMs: Int): UdpAssociateResult =
                throw UnsupportedOperationException()
        }

        val firstEntered = CompletableDeferred<Unit>()
        val holdFirst = CompletableDeferred<Unit>()
        var attempts = 0
        val dns = SecureDnsClient(fakeDialer) { queryBytes ->
            attempts++
            if (attempts == 1) {
                firstEntered.complete(Unit)
                holdFirst.await()
            }
            val q = DnsWireCodec.parseIncomingQuery(queryBytes)
            DnsWireCodec.buildAReply(q, "104.18.32.7", ttl = 30)
        }

        val leader = launch(Dispatchers.Default) {
            runCatching { dns.resolvePublicIPv4("claude.ai") }
        }
        firstEntered.await()
        leader.cancel()
        leader.join()

        // 取消后 inFlight 须已被 NonCancellable 清理，后续查询立即可发起并成功
        val ans = dns.resolvePublicIPv4("claude.ai")
        assertEquals("104.18.32.7", ans.ipv4)
        assertEquals(2, attempts)
    }

    @Test
    fun rawTcpPipeKeepsActiveUnidirectionalStreamAlivePastIdleWindow() = runBlocking {
        val clientSideServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val upstreamSideServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        try {
            val clientPeer = Socket("127.0.0.1", clientSideServer.localPort)
            val relayClientSock = clientSideServer.accept()
            val relayUpstreamSock = Socket("127.0.0.1", upstreamSideServer.localPort)
            val upstreamPeer = upstreamSideServer.accept()

            val pipeJob = launch(Dispatchers.IO) {
                RawTcpStream.pipe(
                    client = RawTcpStream(relayClientSock),
                    upstream = RawTcpStream(relayUpstreamSock),
                    idleTimeoutMs = 1_000L,
                    pollTimeoutMs = 150
                ) { _, _ -> }
            }

            // 模拟 SSE/WebSocket 单向下行持续推送超过 1_000ms（上行完全静默），连接不得被误杀
            val sender = thread(isDaemon = true) {
                upstreamPeer.use { up ->
                    val out = up.getOutputStream()
                    repeat(6) { idx ->
                        Thread.sleep(250)
                        out.write("chunk-$idx\n".toByteArray())
                        out.flush()
                    }
                    up.shutdownOutput()
                }
            }

            clientPeer.use { cli ->
                cli.soTimeout = 4000
                val received = String(cli.getInputStream().readBytes(), Charsets.UTF_8)
                for (idx in 0 until 6) {
                    assertTrue("Missing chunk-$idx in '$received'", received.contains("chunk-$idx"))
                }
            }
            sender.join(3000)
            pipeJob.join()
        } finally {
            runCatching { clientSideServer.close() }
            runCatching { upstreamSideServer.close() }
        }
    }

    private fun buildRfc1929Auth(user: String, pass: String): ByteArray {
        val u = user.toByteArray(Charsets.UTF_8)
        val p = pass.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream(3 + u.size + p.size)
        out.write(0x01)
        out.write(u.size)
        out.write(u)
        out.write(p.size)
        out.write(p)
        return out.toByteArray()
    }
}
