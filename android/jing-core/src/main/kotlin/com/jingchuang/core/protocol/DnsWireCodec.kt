package com.jingchuang.core.protocol

import com.jingchuang.core.model.JingError
import com.jingchuang.core.policy.IPv4Octets
import com.jingchuang.core.policy.Policy
import java.io.ByteArrayOutputStream

/**
 * RFC 8484 / RFC 1035 解析出的单条 A 记录结果。
 */
data class DnsAnswer(
    val ipv4: String,
    val ttl: Int
)

/**
 * 本地虚拟 DNS（10.8.0.53:53）收到的查询请求。
 */
data class DnsIncomingQuery(
    val transactionId: Int,
    val flags: Int,
    val qname: String,
    val qtype: Int,
    val qclass: Int,
    val questionSection: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DnsIncomingQuery) return false
        return transactionId == other.transactionId &&
            flags == other.flags &&
            qname == other.qname &&
            qtype == other.qtype &&
            qclass == other.qclass &&
            questionSection.contentEquals(other.questionSection)
    }

    override fun hashCode(): Int {
        var result = transactionId
        result = 31 * result + flags
        result = 31 * result + qname.hashCode()
        result = 31 * result + qtype
        result = 31 * result + qclass
        result = 31 * result + questionSection.contentHashCode()
        return result
    }
}

/**
 * RFC 1035 / RFC 8484 DNS 二进制编解码器（1:1 复刻桌面版 SecureDns.cs 与 iOS 版，支持本地虚拟 DNS 应答构建）。
 */
object DnsWireCodec {
    const val QTYPE_A: Int = 1
    const val QTYPE_CNAME: Int = 5
    const val QTYPE_AAAA: Int = 28
    const val QTYPE_SVCB: Int = 64
    const val QTYPE_HTTPS: Int = 65
    const val QCLASS_IN: Int = 1

    /** 构建 RFC 8484 单次 A 记录查询报文（Transaction ID = 0，RD = 1，不带 EDNS Client Subnet）。 */
    fun buildAQuery(host: String): ByteArray {
        val normalized = Policy.validateHost(host, allowPublicIP = false)
        val out = ByteArrayOutputStream(64)
        out.write(
            byteArrayOf(
                0x00, 0x00, // ID = 0
                0x01, 0x00, // RD = 1
                0x00, 0x01, // QDCOUNT = 1
                0x00, 0x00, // ANCOUNT = 0
                0x00, 0x00, // NSCOUNT = 0
                0x00, 0x00  // ARCOUNT = 0
            )
        )
        for (label in normalized.split('.')) {
            val utf8 = label.toByteArray(Charsets.UTF_8)
            if (utf8.size > 63) {
                throw JingError.ResolutionDenied("域名标签超长。")
            }
            out.write(utf8.size)
            out.write(utf8)
        }
        out.write(0x00) // Root label
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // QTYPE = A, QCLASS = IN
        return out.toByteArray()
    }

    /** 严格解析 Cloudflare DoH 返回的 A 记录响应（校验 ID=0、QR=1、RCODE=0、CNAME 链防环与公网 IPv4）。 */
    fun parseAResponse(data: ByteArray, expectedHost: String): DnsAnswer {
        val expected = Policy.validateHost(expectedHost, allowPublicIP = false)
        if (data.size < 17 || data.size > 65535) {
            throw JingError.ResolutionDenied("加密 DNS 响应长度非法。")
        }
        val pos = IntArray(1) { 0 }
        val txId = readU16(data, pos)
        if (txId != 0) {
            throw JingError.ResolutionDenied("加密 DNS 事务 ID 不匹配。")
        }
        val flags = readU16(data, pos)
        // 核对 QR=1, Opcode=0, TC=0, RCODE=0（与桌面版 `(flags & 0xfa4f) != 0x8000` 一致）
        if ((flags and 0xFA4F) != 0x8000) {
            throw JingError.ResolutionDenied("加密 DNS 返回错误状态或截断响应。")
        }
        val qdCount = readU16(data, pos)
        val anCount = readU16(data, pos)
        val nsCount = readU16(data, pos)
        val arCount = readU16(data, pos)
        val total = anCount + nsCount + arCount
        if (qdCount != 1 || anCount <= 0 || total > 256) {
            throw JingError.ResolutionDenied("加密 DNS 响应无有效 A 记录。")
        }
        val qname = readName(data, pos)
        val qtype = readU16(data, pos)
        val qclass = readU16(data, pos)
        if (qname != expected || qtype != QTYPE_A || qclass != QCLASS_IN) {
            throw JingError.ResolutionDenied("加密 DNS 问题段与请求域名不匹配。")
        }

        data class Record(val owner: String, val alias: String?, val address: String?, val ttl: Long)

        val records = ArrayList<Record>(anCount)
        for (k in 0 until total) {
            val owner = readName(data, pos)
            val rtype = readU16(data, pos)
            val rclass = readU16(data, pos)
            val ttlHi = readU16(data, pos).toLong()
            val ttlLo = readU16(data, pos).toLong()
            val ttl = (ttlHi shl 16) or ttlLo
            val rdLen = readU16(data, pos)
            val end = pos[0] + rdLen
            if (end > data.size) {
                throw JingError.ResolutionDenied("加密 DNS 资源记录越界。")
            }
            if (k < anCount && rclass == QCLASS_IN && (rtype == QTYPE_A || rtype == QTYPE_CNAME)) {
                if (rtype == QTYPE_A) {
                    if (rdLen != 4) {
                        throw JingError.ResolutionDenied("DNS A 记录长度非 4 字节。")
                    }
                    val octets = IPv4Octets(
                        data[pos[0]].toInt() and 0xFF,
                        data[pos[0] + 1].toInt() and 0xFF,
                        data[pos[0] + 2].toInt() and 0xFF,
                        data[pos[0] + 3].toInt() and 0xFF
                    )
                    if (!Policy.isPublicIPv4(octets)) {
                        throw JingError.ResolutionDenied("加密 DNS 返回非公网 IPv4，已阻止该连接。")
                    }
                    records.add(Record(owner = owner, alias = null, address = octets.format(), ttl = ttl))
                } else {
                    val cnamePos = IntArray(1) { pos[0] }
                    val aliasRaw = readName(data, cnamePos)
                    if (cnamePos[0] != end) {
                        throw JingError.ResolutionDenied("DNS CNAME 记录存在冗余字节。")
                    }
                    val alias = Policy.validateHost(aliasRaw, allowPublicIP = false)
                    records.add(Record(owner = owner, alias = alias, address = null, ttl = ttl))
                }
            }
            pos[0] = end
        }
        if (pos[0] != data.size) {
            throw JingError.ResolutionDenied("加密 DNS 报文末尾存在未解析数据。")
        }

        var life = 60L
        val seen = HashSet<String>()
        var current = expected
        while (seen.size < 16 && seen.add(current)) {
            var alias: String? = null
            var address: String? = null
            for (rr in records) {
                if (rr.owner != current) continue
                life = minOf(life, rr.ttl)
                if (rr.alias != null) {
                    if (alias != null && alias != rr.alias) {
                        throw JingError.ResolutionDenied("DNS CNAME 链存在冲突别名。")
                    }
                    alias = rr.alias
                } else if (address == null) {
                    address = rr.address
                }
            }
            if (alias != null && address != null) {
                throw JingError.ResolutionDenied("DNS 响应同时出现 CNAME 与 A 记录冲突。")
            }
            if (address != null) {
                return DnsAnswer(ipv4 = address, ttl = life.coerceIn(0L, 60L).toInt())
            }
            current = alias ?: break
        }
        throw JingError.ResolutionDenied("加密 DNS 未返回有效的公网 IPv4，已阻止该连接。")
    }

    /** 解析从 TUN 发往虚拟 DNS `10.8.0.53:53` 的本地查询包。 */
    fun parseIncomingQuery(data: ByteArray): DnsIncomingQuery {
        if (data.size < 17 || data.size > 4096) {
            throw JingError.ResolutionDenied("本地 DNS 查询报文长度非法。")
        }
        val pos = IntArray(1) { 0 }
        val txId = readU16(data, pos)
        val flags = readU16(data, pos)
        if ((flags and 0x8000) != 0) {
            throw JingError.ResolutionDenied("非 DNS 查询报文。")
        }
        val qdCount = readU16(data, pos)
        readU16(data, pos) // an
        readU16(data, pos) // ns
        readU16(data, pos) // ar
        if (qdCount != 1) {
            throw JingError.ResolutionDenied("仅支持单问题 DNS 查询。")
        }
        val qStart = pos[0]
        val qname = readName(data, pos)
        val qtype = readU16(data, pos)
        val qclass = readU16(data, pos)
        val questionSection = data.copyOfRange(qStart, pos[0])
        return DnsIncomingQuery(
            transactionId = txId,
            flags = flags,
            qname = qname,
            qtype = qtype,
            qclass = qclass,
            questionSection = questionSection
        )
    }

    /** 为本地 DNS 客户端构造标准 A 记录响应包。 */
    fun buildAReply(query: DnsIncomingQuery, ipv4: String, ttl: Int): ByteArray {
        val octets = Policy.parseCanonicalIPv4(ipv4)
            ?: return buildEmptyReply(query, rcode = 2) // SERVFAIL
        val rdBit = query.flags and 0x0100
        val respFlags = 0x8080 or rdBit // QR=1, RA=1, RCODE=0
        val out = ByteArrayOutputStream(32 + query.questionSection.size)
        writeU16(out, query.transactionId)
        writeU16(out, respFlags)
        writeU16(out, 1) // QDCOUNT
        writeU16(out, 1) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 0) // ARCOUNT
        out.write(query.questionSection)
        // Answer RR：指针 0xC00C 指向 Header 后的 QNAME
        writeU16(out, 0xC00C)
        writeU16(out, QTYPE_A)
        writeU16(out, QCLASS_IN)
        val safeTtl = ttl.coerceIn(1, 60)
        writeU32(out, safeTtl.toLong())
        writeU16(out, 4)
        out.write(octets.b0)
        out.write(octets.b1)
        out.write(octets.b2)
        out.write(octets.b3)
        return out.toByteArray()
    }

    /** 构造空记录响应（用于 AAAA/HTTPS 返回 NOERROR=0、拦截本地域名返回 NXDOMAIN=3、熔断返回 SERVFAIL=2）。 */
    fun buildEmptyReply(query: DnsIncomingQuery, rcode: Int): ByteArray {
        val rdBit = query.flags and 0x0100
        val respFlags = 0x8080 or rdBit or (rcode and 0x0F)
        val out = ByteArrayOutputStream(16 + query.questionSection.size)
        writeU16(out, query.transactionId)
        writeU16(out, respFlags)
        writeU16(out, 1) // QDCOUNT
        writeU16(out, 0) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 0) // ARCOUNT
        out.write(query.questionSection)
        return out.toByteArray()
    }

    private fun readU16(bytes: ByteArray, pos: IntArray): Int {
        val p = pos[0]
        if (p < 0 || p + 2 > bytes.size) {
            throw JingError.ResolutionDenied("DNS 报文意外截断。")
        }
        val v = ((bytes[p].toInt() and 0xFF) shl 8) or (bytes[p + 1].toInt() and 0xFF)
        pos[0] = p + 2
        return v
    }

    private fun readName(bytes: ByteArray, pos: IntArray): String {
        var offset = pos[0]
        var resume = -1
        val labels = ArrayList<String>()
        var totalLen = 0
        repeat(160) {
            if (offset >= bytes.size) {
                throw JingError.ResolutionDenied("DNS 域名越界。")
            }
            val start = offset
            val lenByte = bytes[offset].toInt() and 0xFF
            offset++
            if (lenByte == 0) {
                pos[0] = if (resume < 0) offset else resume
                return labels.joinToString(".").lowercase()
            }
            if ((lenByte and 0xC0) == 0xC0) {
                if (offset >= bytes.size) {
                    throw JingError.ResolutionDenied("DNS 压缩指针越界。")
                }
                val next = ((lenByte and 0x3F) shl 8) or (bytes[offset].toInt() and 0xFF)
                offset++
                if (next < 12 || next >= start) {
                    throw JingError.ResolutionDenied("DNS 压缩指针指向非法位置。")
                }
                if (resume < 0) resume = offset
                offset = next
                return@repeat
            }
            if ((lenByte and 0xC0) != 0 || lenByte > 63 || offset + lenByte > bytes.size) {
                throw JingError.ResolutionDenied("DNS 标签长度非法。")
            }
            val chars = ByteArray(lenByte)
            for (i in 0 until lenByte) {
                val ch = bytes[offset].toInt() and 0xFF
                offset++
                if (ch <= 32 || ch >= 127 || ch == '.'.code) {
                    throw JingError.ResolutionDenied("DNS 标签包含非法字符。")
                }
                chars[i] = ch.toByte()
            }
            totalLen += (if (labels.isEmpty()) 0 else 1) + lenByte
            if (totalLen > 253) {
                throw JingError.ResolutionDenied("DNS 域名总长超限。")
            }
            labels.add(String(chars, Charsets.US_ASCII))
        }
        throw JingError.ResolutionDenied("DNS 域名跳转次数超限。")
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFFL).toInt())
        out.write(((value ushr 16) and 0xFFL).toInt())
        out.write(((value ushr 8) and 0xFFL).toInt())
        out.write((value and 0xFFL).toInt())
    }
}
