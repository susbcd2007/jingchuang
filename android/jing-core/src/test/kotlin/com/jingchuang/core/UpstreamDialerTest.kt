package com.jingchuang.core

import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.ProxyCredentials
import com.jingchuang.core.model.ProxyKind
import com.jingchuang.core.model.ProxyProfile
import com.jingchuang.core.model.ResolvedProxyTarget
import com.jingchuang.core.model.UdpPolicyMode
import com.jingchuang.core.network.DefaultSocketFactory
import com.jingchuang.core.network.UpstreamDialer
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import kotlin.concurrent.thread

class UpstreamDialerTest {

    /**
     * 将发往虚构公网网关 IPv4 的连接重定向至本机回环 mock 网关端口，以便在完全离线环境下验证真实字节级握手。
     */
    private fun loopbackRedirectFactory(mockPort: Int): DefaultSocketFactory = object : DefaultSocketFactory() {
        override fun createProtectedTcpSocket(): Socket = object : Socket() {
            override fun connect(endpoint: java.net.SocketAddress?, timeout: Int) {
                super.connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), mockPort), timeout)
            }
        }
    }

    @Test
    fun residentialSocks5EnforcesRfc1929AndRejectsNoAuthDowngrade() = runBlocking {
        // 1. 模拟企图降级为 0x00 无认证的恶意网关
        val downgradeServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val t1 = thread(isDaemon = true) {
            runCatching {
                downgradeServer.accept().use { s ->
                    val inp = s.getInputStream()
                    val out = s.getOutputStream()
                    val greeting = ByteArray(3)
                    inp.read(greeting)
                    // 故意回复 0x00 (No Auth) 试探降级
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()
                }
            }
        }

        val profile = ProxyProfile(
            name = "住宅专线",
            kind = ProxyKind.RESIDENTIAL_SOCKS5,
            host = "38.147.20.11",
            port = 1080,
            username = "alice",
            hasPassword = true,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )
        val target = ResolvedProxyTarget(profile, "38.147.20.11", ProxyCredentials("alice", "pw123"))

        try {
            val dialer = UpstreamDialer(target, loopbackRedirectFactory(downgradeServer.localPort))
            try {
                dialer.openRawTunnel("1.1.1.1", 443)
                throw AssertionError("Expected GatewayMethodRejected on 0x00 downgrade")
            } catch (_: JingError.GatewayMethodRejected) {
                // expected
            }
        } finally {
            downgradeServer.close()
            t1.join(1000)
        }

        // 2. 模拟严格 RFC 1929 住宅网关：验证客户端只发 0x02、正确用户名密码、以及 ATYP=1 IPv4 CONNECT
        val okServer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        var sawAtyp = -1
        var sawPort = -1
        val t2 = thread(isDaemon = true) {
            runCatching {
                okServer.accept().use { s ->
                    val inp = s.getInputStream()
                    val out = s.getOutputStream()
                    val g = ByteArray(3)
                    inp.read(g)
                    assertEquals(0x05, g[0].toInt())
                    assertEquals(0x01, g[1].toInt())
                    assertEquals(0x02, g[2].toInt())
                    out.write(byteArrayOf(0x05, 0x02))
                    out.flush()

                    // RFC 1929 auth
                    assertEquals(0x01, inp.read())
                    val uLen = inp.read()
                    val u = ByteArray(uLen); inp.read(u)
                    val pLen = inp.read()
                    val p = ByteArray(pLen); inp.read(p)
                    assertEquals("alice", String(u))
                    assertEquals("pw123", String(p))
                    out.write(byteArrayOf(0x01, 0x00))
                    out.flush()

                    // CONNECT request
                    val req = ByteArray(10)
                    inp.read(req)
                    sawAtyp = req[3].toInt() and 0xFF
                    sawPort = ((req[8].toInt() and 0xFF) shl 8) or (req[9].toInt() and 0xFF)
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 38, 147.toByte(), 20, 11, 0x10, 0x00))
                    out.flush()
                    Thread.sleep(200)
                }
            }
        }

        try {
            val dialer = UpstreamDialer(target, loopbackRedirectFactory(okServer.localPort))
            dialer.openRawTunnel("1.1.1.1", 443).use { stream ->
                assertTrue(!stream.isClosed)
            }
            t2.join(2000)
            assertEquals(0x01, sawAtyp)
            assertEquals(443, sawPort)
        } finally {
            okServer.close()
        }
    }

    @Test
    fun httpConnectSendsBasicAuthAndHandles407() = runBlocking {
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val expectedAuth = Base64.getEncoder().encodeToString("bob:sec".toByteArray())
        val t = thread(isDaemon = true) {
            runCatching {
                server.accept().use { s ->
                    val reader = s.getInputStream().bufferedReader()
                    val lines = mutableListOf<String>()
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        lines.add(line)
                    }
                    val ok = lines.any { it == "Proxy-Authorization: Basic $expectedAuth" }
                    val resp = if (ok) "HTTP/1.1 200 Connection Established\r\n\r\n" else "HTTP/1.1 407 Proxy Auth Required\r\n\r\n"
                    s.getOutputStream().write(resp.toByteArray())
                    s.getOutputStream().flush()
                    Thread.sleep(150)
                }
            }
        }

        val profile = ProxyProfile(
            name = "HTTP 代理",
            kind = ProxyKind.HTTP_CONNECT,
            host = "45.33.10.1",
            port = 8080,
            username = "bob",
            hasPassword = true,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )
        val target = ResolvedProxyTarget(profile, "45.33.10.1", ProxyCredentials("bob", "sec"))
        try {
            val dialer = UpstreamDialer(target, loopbackRedirectFactory(server.localPort))
            dialer.openRawTunnel("1.1.1.1", 443).use { stream ->
                assertTrue(!stream.isClosed)
            }
            t.join(2000)
        } finally {
            server.close()
        }
    }

    @Test
    fun refusesDialingProxyGatewayItselfOrPrivateIp() = runBlocking {
        val profile = ProxyProfile(
            name = "住宅专线",
            kind = ProxyKind.RESIDENTIAL_SOCKS5,
            host = "38.147.20.11",
            port = 1080,
            username = "alice",
            hasPassword = true,
            udpMode = UdpPolicyMode.BLOCK_ALL
        )
        val target = ResolvedProxyTarget(profile, "38.147.20.11", ProxyCredentials("alice", "pw"))
        val dialer = UpstreamDialer(target)

        try {
            dialer.openRawTunnel("38.147.20.11", 1080)
            throw AssertionError("Should refuse dialing gateway itself")
        } catch (_: JingError.DestinationRefused) {
            // expected
        }
        try {
            dialer.openRawTunnel("192.168.1.1", 443)
            throw AssertionError("Should refuse private destination")
        } catch (_: JingError.DestinationRefused) {
            // expected
        }
    }
}
