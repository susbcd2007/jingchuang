package com.jingchuang.core.network

import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.ProxyCredentials
import com.jingchuang.core.model.ProxyKind
import com.jingchuang.core.model.ResolvedProxyTarget
import com.jingchuang.core.policy.IPv4Octets
import com.jingchuang.core.policy.Policy
import java.io.ByteArrayOutputStream
import java.util.Base64

/**
 * RFC 1928 UDP ASSOCIATE 控制通道结果。
 */
data class UdpAssociateResult(
    val controlStream: RawTcpStream,
    val relayIPv4: String,
    val relayPort: Int
)

/**
 * 上游代理隧道拨号抽象（允许在单元测试中替换为本地模拟网关）。
 */
interface UpstreamTunnelDialing {
    val target: ResolvedProxyTarget
    val label: String
    val socketFactory: ProtectedSocketFactory
    suspend fun openRawTunnel(ipv4: String, port: Int, timeoutMs: Int = 10_000): RawTcpStream
    suspend fun openUdpAssociate(timeoutMs: Int = 10_000): UdpAssociateResult
}

/**
 * 净窗上游拨号器：严格执行 RFC 1929 认证（住宅模式绝不降级）与 `ATYP=1` 公网 IPv4-only CONNECT（绝不把域名交给代理代查）。
 */
class UpstreamDialer(
    override val target: ResolvedProxyTarget,
    override val socketFactory: ProtectedSocketFactory = DefaultSocketFactory()
) : UpstreamTunnelDialing {

    override val label: String
        get() = target.profile.kind.displayName

    override suspend fun openRawTunnel(ipv4: String, port: Int, timeoutMs: Int): RawTcpStream {
        val octets = Policy.parseCanonicalIPv4(ipv4)
        if (octets == null || !Policy.isPublicIPv4(octets) || port !in 1..65535) {
            throw JingError.DestinationRefused("目标非有效公网 IPv4 或端口非法，已拒绝转发。")
        }
        if (ipv4 == target.resolvedIPv4 && port == target.profile.port) {
            throw JingError.DestinationRefused("禁止向当前代理网关自身发起转发连接。")
        }

        val stream = RawTcpStream.connectIPv4(
            ipv4 = target.resolvedIPv4,
            port = target.profile.port,
            socketFactory = socketFactory,
            timeoutMs = minOf(timeoutMs, 7_000)
        )
        try {
            when (target.profile.kind) {
                ProxyKind.RESIDENTIAL_SOCKS5 -> {
                    val creds = target.credentials ?: throw JingError.CredentialsMissing
                    authenticateSocks5RFC1929(stream, creds)
                    socks5ConnectIPv4(stream, octets, port)
                }
                ProxyKind.SOCKS5 -> {
                    val creds = target.credentials
                    if (creds != null && !creds.isEmpty) {
                        authenticateSocks5RFC1929(stream, creds)
                    } else {
                        authenticateSocks5NoAuth(stream)
                    }
                    socks5ConnectIPv4(stream, octets, port)
                }
                ProxyKind.HTTP_CONNECT -> {
                    httpConnectIPv4(stream, ipv4, port, target.credentials)
                }
            }
            return stream
        } catch (e: Exception) {
            stream.close()
            throw e
        }
    }

    override suspend fun openUdpAssociate(timeoutMs: Int): UdpAssociateResult {
        if (!target.profile.kind.supportsControlledStunUdp) {
            throw JingError.StunUnsupported
        }
        val stream = RawTcpStream.connectIPv4(
            ipv4 = target.resolvedIPv4,
            port = target.profile.port,
            socketFactory = socketFactory,
            timeoutMs = minOf(timeoutMs, 7_000)
        )
        try {
            when (target.profile.kind) {
                ProxyKind.RESIDENTIAL_SOCKS5 -> {
                    val creds = target.credentials ?: throw JingError.CredentialsMissing
                    authenticateSocks5RFC1929(stream, creds)
                }
                ProxyKind.SOCKS5 -> {
                    val creds = target.credentials
                    if (creds != null && !creds.isEmpty) {
                        authenticateSocks5RFC1929(stream, creds)
                    } else {
                        authenticateSocks5NoAuth(stream)
                    }
                }
                ProxyKind.HTTP_CONNECT -> throw JingError.StunUnsupported
            }

            // 发送 CMD=0x03 (UDP ASSOCIATE), ATYP=1, 0.0.0.0:0
            val req = byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
            stream.write(req, timeoutMs = 5_000)
            val head = stream.readExact(4, timeoutMs = 6_000)
            if (head[0].toInt() != 0x05 || head[2].toInt() != 0x00) {
                throw JingError.GatewayBroken("住宅网关 UDP ASSOCIATE 响应格式异常。")
            }
            if (head[1].toInt() != 0x00 || head[3].toInt() != 0x01) {
                throw JingError.StunUnsupported
            }
            val addrBytes = stream.readExact(4, timeoutMs = 5_000)
            val portBytes = stream.readExact(2, timeoutMs = 5_000)
            val bndPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
            if (bndPort !in 1..65535) {
                throw JingError.StunUnsupported
            }
            val rawIP = IPv4Octets(
                addrBytes[0].toInt() and 0xFF,
                addrBytes[1].toInt() and 0xFF,
                addrBytes[2].toInt() and 0xFF,
                addrBytes[3].toInt() and 0xFF
            ).format()
            val relayIP = when {
                rawIP == "0.0.0.0" -> target.resolvedIPv4
                Policy.isCanonicalPublicIPv4(rawIP) -> rawIP
                else -> throw JingError.StunUnsupported
            }
            return UdpAssociateResult(controlStream = stream, relayIPv4 = relayIP, relayPort = bndPort)
        } catch (e: Exception) {
            stream.close()
            throw e
        }
    }

    private suspend fun authenticateSocks5RFC1929(stream: RawTcpStream, credentials: ProxyCredentials) {
        // 只声明方法 0x02，绝不接受降级为 0x00
        stream.write(byteArrayOf(0x05, 0x01, 0x02), timeoutMs = 5_000)
        val greetingReply = stream.readExact(2, timeoutMs = 6_000)
        if (greetingReply[0].toInt() != 0x05 || greetingReply[1].toInt() != 0x02) {
            throw JingError.GatewayMethodRejected
        }

        val userBytes = credentials.username.toByteArray(Charsets.UTF_8)
        val passBytes = credentials.password.toByteArray(Charsets.UTF_8)
        if (userBytes.size !in 1..255 || passBytes.size !in 1..255) {
            throw JingError.InvalidProfile("SOCKS5 凭据字节长度超出 RFC 1929 规范。")
        }

        val auth = ByteArrayOutputStream(3 + userBytes.size + passBytes.size)
        auth.write(0x01)
        auth.write(userBytes.size)
        auth.write(userBytes)
        auth.write(passBytes.size)
        auth.write(passBytes)
        stream.write(auth.toByteArray(), timeoutMs = 5_000)

        val authReply = stream.readExact(2, timeoutMs = 6_000)
        if (authReply[0].toInt() != 0x01 || authReply[1].toInt() != 0x00) {
            throw JingError.GatewayAuthFailed
        }
    }

    private suspend fun authenticateSocks5NoAuth(stream: RawTcpStream) {
        stream.write(byteArrayOf(0x05, 0x01, 0x00), timeoutMs = 5_000)
        val reply = stream.readExact(2, timeoutMs = 6_000)
        if (reply[0].toInt() != 0x05 || reply[1].toInt() != 0x00) {
            throw JingError.GatewayAuthFailed
        }
    }

    private suspend fun socks5ConnectIPv4(stream: RawTcpStream, octets: IPv4Octets, port: Int) {
        val req = byteArrayOf(
            0x05, 0x01, 0x00, 0x01,
            octets.b0.toByte(), octets.b1.toByte(), octets.b2.toByte(), octets.b3.toByte(),
            ((port ushr 8) and 0xFF).toByte(),
            (port and 0xFF).toByte()
        )
        stream.write(req, timeoutMs = 5_000)

        val head = stream.readExact(4, timeoutMs = 6_000)
        val rep = head[1].toInt() and 0xFF
        if (head[0].toInt() != 0x05 || rep > 8 || head[2].toInt() != 0x00) {
            throw JingError.GatewayBroken("SOCKS5 CONNECT 响应格式错误。")
        }
        val addrLen = when (head[3].toInt() and 0xFF) {
            0x01 -> 4
            0x04 -> 16
            0x03 -> stream.readExact(1, timeoutMs = 4_000)[0].toInt() and 0xFF
            else -> throw JingError.GatewayBroken("SOCKS5 返回未知地址类型。")
        }
        if (addrLen <= 0) {
            throw JingError.GatewayBroken("SOCKS5 返回空绑定地址。")
        }
        stream.readExact(addrLen + 2, timeoutMs = 4_000)
        if (rep != 0x00) {
            throw JingError.DestinationRefused("代理网关拒绝连接到目标（SOCKS5 REP=$rep）。")
        }
    }

    private suspend fun httpConnectIPv4(
        stream: RawTcpStream,
        ipv4: String,
        port: Int,
        credentials: ProxyCredentials?
    ) {
        val sb = StringBuilder()
        sb.append("CONNECT $ipv4:$port HTTP/1.1\r\n")
        sb.append("Host: $ipv4:$port\r\n")
        if (credentials != null && !credentials.isEmpty) {
            val raw = "${credentials.username}:${credentials.password}"
            val encoded = Base64.getEncoder().encodeToString(raw.toByteArray(Charsets.UTF_8))
            sb.append("Proxy-Authorization: Basic $encoded\r\n")
        }
        sb.append("Proxy-Connection: Keep-Alive\r\n\r\n")
        stream.write(sb.toString().toByteArray(Charsets.UTF_8), timeoutMs = 5_000)

        val headerData = stream.readUntil(
            delimiter = byteArrayOf(0x0D, 0x0A, 0x0D, 0x0A),
            maxBytes = 4096,
            timeoutMs = 6_000
        )
        val headerText = String(headerData, Charsets.US_ASCII)
        val firstLine = headerText.substringBefore("\r\n")
        if (firstLine.startsWith("HTTP/1.1 407") || firstLine.startsWith("HTTP/1.0 407")) {
            throw JingError.GatewayAuthFailed
        }
        if (!firstLine.startsWith("HTTP/1.1 200") && !firstLine.startsWith("HTTP/1.0 200")) {
            throw JingError.DestinationRefused("HTTP 代理拒绝连接（${firstLine.take(40)}）。")
        }
    }
}
