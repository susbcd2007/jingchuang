package com.jingchuang.core.protocol

import com.jingchuang.core.policy.IPv4Octets
import com.jingchuang.core.policy.Policy
import java.security.SecureRandom

/**
 * 收录的单个白名单公网 STUN 节点（1:1 复刻桌面版 StunUdp.cs 与 iOS 版）。
 */
data class StunEndpoint(
    val host: String,
    val port: Int
)

/**
 * 12 个主流公网 STUN 白名单目录（仅允许 3478 / 19302 端口）。
 */
object StunCatalog {
    val allowedPorts: Set<Int> = setOf(3478, 19302)

    val defaultEndpoints: List<StunEndpoint> = listOf(
        StunEndpoint("stun.l.google.com", 19302),
        StunEndpoint("stun.cloudflare.com", 3478),
        StunEndpoint("stun1.l.google.com", 19302),
        StunEndpoint("stun2.l.google.com", 19302),
        StunEndpoint("stun3.l.google.com", 19302),
        StunEndpoint("stun4.l.google.com", 19302),
        StunEndpoint("global.stun.twilio.com", 3478),
        StunEndpoint("stun.qq.com", 3478),
        StunEndpoint("stun.bilibili.com", 3478),
        StunEndpoint("stun.miwifi.com", 3478),
        StunEndpoint("stun.stunprotocol.org", 3478),
        StunEndpoint("stun.voip.blackberry.com", 3478)
    )

    val allowedHosts: Set<String> = defaultEndpoints.map { it.host.lowercase() }.toSet()

    /** 默认用于出口探针的高可用 STUN 节点顺序。 */
    val probeEndpoints: List<StunEndpoint> = listOf(
        StunEndpoint("stun.l.google.com", 19302),
        StunEndpoint("stun.cloudflare.com", 3478),
        StunEndpoint("stun1.l.google.com", 19302),
        StunEndpoint("global.stun.twilio.com", 3478)
    )
}

/**
 * RFC 5389 STUN Binding Success 响应解析结果。
 */
data class StunBindingResult(
    val txKey: String,
    val mappedIPv4: String,
    val mappedPort: Int
)

/**
 * RFC 5389 STUN 编解码与校验器（不伪造任何响应，仅校验合法报文并提取公网 IPv4 映射地址）。
 */
object StunCodec {
    const val MAX_PACKET_SIZE = 1280
    private val magicCookie = byteArrayOf(0x21, 0x12, 0xA4.toByte(), 0x42)
    private val secureRandom = SecureRandom()

    fun buildBindingRequest(): Pair<ByteArray, String> {
        val txId = ByteArray(12)
        secureRandom.nextBytes(txId)
        val msg = ByteArray(20)
        msg[0] = 0x00
        msg[1] = 0x01 // Binding Request
        msg[2] = 0x00
        msg[3] = 0x00 // Length = 0
        System.arraycopy(magicCookie, 0, msg, 4, 4)
        System.arraycopy(txId, 0, msg, 8, 12)
        return msg to hexKey(txId, 0, 12)
    }

    fun isValidBindingRequest(data: ByteArray): String? {
        if (data.size < 20 || data.size > MAX_PACKET_SIZE) return null
        if (data[0].toInt() != 0x00 || data[1].toInt() != 0x01) return null
        val bodyLen = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if (bodyLen != data.size - 20 || (bodyLen and 3) != 0) return null
        if (!hasCookie(data)) return null
        return hexKey(data, 8, 12)
    }

    fun parseBindingSuccess(data: ByteArray): StunBindingResult? {
        if (data.size < 20 || data.size > MAX_PACKET_SIZE) return null
        if (data[0].toInt() != 0x01 || data[1].toInt() != 0x01) return null // Binding Success Response
        val bodyLen = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if ((bodyLen and 3) != 0 || 20 + bodyLen > data.size) return null
        if (!hasCookie(data)) return null
        val txKey = hexKey(data, 8, 12)

        var fallbackIP: String? = null
        var fallbackPort = 0
        var pos = 20
        val end = 20 + bodyLen
        while (pos + 4 <= end) {
            val attrType = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val attrLen = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + attrLen > end) return null

            if (attrType == 0x0020 && attrLen == 8 && (data[pos + 1].toInt() and 0xFF) == 0x01) {
                // XOR-MAPPED-ADDRESS IPv4
                val port = (((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)) xor 0x2112
                val octets = IPv4Octets(
                    (data[pos + 4].toInt() and 0xFF) xor 0x21,
                    (data[pos + 5].toInt() and 0xFF) xor 0x12,
                    (data[pos + 6].toInt() and 0xFF) xor 0xA4,
                    (data[pos + 7].toInt() and 0xFF) xor 0x42
                )
                if (port < 1 || !Policy.isPublicIPv4(octets)) return null
                return StunBindingResult(txKey = txKey, mappedIPv4 = octets.format(), mappedPort = port)
            }

            if (attrType == 0x0001 && attrLen == 8 && (data[pos + 1].toInt() and 0xFF) == 0x01 && fallbackIP == null) {
                // MAPPED-ADDRESS IPv4
                val port = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
                val octets = IPv4Octets(
                    data[pos + 4].toInt() and 0xFF,
                    data[pos + 5].toInt() and 0xFF,
                    data[pos + 6].toInt() and 0xFF,
                    data[pos + 7].toInt() and 0xFF
                )
                if (port >= 1 && Policy.isPublicIPv4(octets)) {
                    fallbackIP = octets.format()
                    fallbackPort = port
                }
            }

            pos += attrLen
            val pad = (4 - (attrLen and 3)) and 3
            if (pos + pad > end) return null
            pos += pad
        }

        if (fallbackIP != null) {
            return StunBindingResult(txKey = txKey, mappedIPv4 = fallbackIP, mappedPort = fallbackPort)
        }
        return null
    }

    private fun hasCookie(bytes: ByteArray): Boolean =
        (bytes[4].toInt() and 0xFF) == 0x21 &&
            (bytes[5].toInt() and 0xFF) == 0x12 &&
            (bytes[6].toInt() and 0xFF) == 0xA4 &&
            (bytes[7].toInt() and 0xFF) == 0x42

    private fun hexKey(bytes: ByteArray, offset: Int, length: Int): String {
        val hex = "0123456789ABCDEF"
        val sb = StringBuilder(length * 2)
        for (i in offset until offset + length) {
            val v = bytes[i].toInt() and 0xFF
            sb.append(hex[v ushr 4]).append(hex[v and 0x0F])
        }
        return sb.toString()
    }
}

/**
 * RFC 1928 SOCKS5 UDP 数据报头编解码（严格限定 ATYP=1 IPv4、FRAG=0）。
 */
object Socks5UdpPacket {
    data class Unwrapped(
        val address: String,
        val port: Int,
        val payload: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Unwrapped) return false
            return address == other.address && port == other.port && payload.contentEquals(other.payload)
        }

        override fun hashCode(): Int {
            var r = address.hashCode()
            r = 31 * r + port
            r = 31 * r + payload.contentHashCode()
            return r
        }
    }

    fun wrap(ipv4: String, port: Int, payload: ByteArray): ByteArray? {
        val octets = Policy.parseCanonicalIPv4(ipv4) ?: return null
        if (port !in 1..65535 || payload.isEmpty()) return null
        val out = ByteArray(10 + payload.size)
        out[0] = 0x00 // RSV
        out[1] = 0x00 // RSV
        out[2] = 0x00 // FRAG = 0
        out[3] = 0x01 // ATYP = IPv4
        out[4] = octets.b0.toByte()
        out[5] = octets.b1.toByte()
        out[6] = octets.b2.toByte()
        out[7] = octets.b3.toByte()
        out[8] = ((port ushr 8) and 0xFF).toByte()
        out[9] = (port and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 10, payload.size)
        return out
    }

    fun unwrap(data: ByteArray, length: Int = data.size): Unwrapped? {
        if (length < 11 || length > data.size) return null
        if (data[0].toInt() != 0 || data[1].toInt() != 0 || data[2].toInt() != 0 || data[3].toInt() != 1) {
            return null
        }
        val ip = IPv4Octets(
            data[4].toInt() and 0xFF,
            data[5].toInt() and 0xFF,
            data[6].toInt() and 0xFF,
            data[7].toInt() and 0xFF
        ).format()
        val port = ((data[8].toInt() and 0xFF) shl 8) or (data[9].toInt() and 0xFF)
        if (port !in 1..65535) return null
        return Unwrapped(address = ip, port = port, payload = data.copyOfRange(10, length))
    }
}
