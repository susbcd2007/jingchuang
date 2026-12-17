import Foundation

/// RFC 8484 / RFC 1035 解析出的单条 A 记录结果。
public struct DnsAnswer: Equatable, Sendable {
    public let ipv4: String
    public let ttl: Int

    public init(ipv4: String, ttl: Int) {
        self.ipv4 = ipv4
        self.ttl = ttl
    }
}

/// 本地虚拟 DNS（10.8.0.53:53）收到的查询请求。
public struct DnsIncomingQuery: Equatable, Sendable {
    public let transactionID: UInt16
    public let flags: UInt16
    public let qname: String
    public let qtype: UInt16
    public let qclass: UInt16
    public let questionSection: Data

    public init(
        transactionID: UInt16,
        flags: UInt16,
        qname: String,
        qtype: UInt16,
        qclass: UInt16,
        questionSection: Data
    ) {
        self.transactionID = transactionID
        self.flags = flags
        self.qname = qname
        self.qtype = qtype
        self.qclass = qclass
        self.questionSection = questionSection
    }
}

/// RFC 1035 / RFC 8484 DNS 二进制编解码器（1:1 复刻桌面版 SecureDns.cs，并支持本地虚拟 DNS 应答构建）。
public enum DnsWireCodec {
    public static let qtypeA: UInt16 = 1
    public static let qtypeCNAME: UInt16 = 5
    public static let qtypeAAAA: UInt16 = 28
    public static let qtypeHTTPS: UInt16 = 65
    public static let qtypeSVCB: UInt16 = 64
    public static let qclassIN: UInt16 = 1

    /// 构建 RFC 8484 单次 A 记录查询报文（Transaction ID = 0，RD = 1，不带 EDNS Client Subnet）。
    public static func buildAQuery(host: String) throws -> Data {
        let normalized = try Policy.validateHost(host, allowPublicIP: false)
        var bytes: [UInt8] = [
            0x00, 0x00, // ID = 0
            0x01, 0x00, // RD = 1
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00  // ARCOUNT = 0
        ]
        for label in normalized.split(separator: ".") {
            let utf8 = Array(label.utf8)
            guard utf8.count <= 63 else {
                throw JingError.resolutionDenied("域名标签超长。")
            }
            bytes.append(UInt8(utf8.count))
            bytes.append(contentsOf: utf8)
        }
        bytes.append(0x00) // Root label
        bytes.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // QTYPE = A, QCLASS = IN
        return Data(bytes)
    }

    /// 严格解析 Cloudflare DoH 返回的 A 记录响应（校验 ID=0、QR=1、RCODE=0、CNAME 链防环与公网 IPv4）。
    public static func parseAResponse(_ data: Data, expectedHost: String) throws -> DnsAnswer {
        let expected = try Policy.validateHost(expectedHost, allowPublicIP: false)
        let bytes = Array(data)
        guard bytes.count >= 17, bytes.count <= 65535 else {
            throw JingError.resolutionDenied("加密 DNS 响应长度非法。")
        }
        var pos = 0
        let txID = try readU16(bytes, &pos)
        guard txID == 0 else { throw JingError.resolutionDenied("加密 DNS 事务 ID 不匹配。") }
        let flags = try readU16(bytes, &pos)
        // 核对 QR=1, Opcode=0, TC=0, RCODE=0（与 SecureDns.cs `(flags & 0xfa4f) != 0x8000` 一致）
        guard (flags & 0xFA4F) == 0x8000 else {
            throw JingError.resolutionDenied("加密 DNS 返回错误状态或截断响应。")
        }
        let qdCount = try readU16(bytes, &pos)
        let anCount = try readU16(bytes, &pos)
        let nsCount = try readU16(bytes, &pos)
        let arCount = try readU16(bytes, &pos)
        let total = Int(anCount) + Int(nsCount) + Int(arCount)
        guard qdCount == 1, anCount > 0, total <= 256 else {
            throw JingError.resolutionDenied("加密 DNS 响应无有效 A 记录。")
        }
        let qname = try readName(bytes, &pos)
        let qtype = try readU16(bytes, &pos)
        let qclass = try readU16(bytes, &pos)
        guard qname == expected, qtype == qtypeA, qclass == qclassIN else {
            throw JingError.resolutionDenied("加密 DNS 问题段与请求域名不匹配。")
        }

        struct Record {
            let owner: String
            let alias: String?
            let address: String?
            let ttl: UInt32
        }

        var records: [Record] = []
        records.reserveCapacity(Int(anCount))
        for k in 0..<total {
            let owner = try readName(bytes, &pos)
            let rtype = try readU16(bytes, &pos)
            let rclass = try readU16(bytes, &pos)
            let ttlHi = UInt32(try readU16(bytes, &pos))
            let ttlLo = UInt32(try readU16(bytes, &pos))
            let ttl = (ttlHi << 16) | ttlLo
            let rdLen = Int(try readU16(bytes, &pos))
            let end = pos + rdLen
            guard end <= bytes.count else {
                throw JingError.resolutionDenied("加密 DNS 资源记录越界。")
            }
            if k < Int(anCount), rclass == qclassIN, (rtype == qtypeA || rtype == qtypeCNAME) {
                if rtype == qtypeA {
                    guard rdLen == 4 else {
                        throw JingError.resolutionDenied("DNS A 记录长度非 4 字节。")
                    }
                    let octets = (bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3])
                    guard Policy.isPublicIPv4(octets) else {
                        throw JingError.resolutionDenied("加密 DNS 返回非公网 IPv4，已阻止该连接。")
                    }
                    records.append(Record(owner: owner, alias: nil, address: Policy.formatIPv4(octets), ttl: ttl))
                } else {
                    var cnamePos = pos
                    let aliasRaw = try readName(bytes, &cnamePos)
                    guard cnamePos == end else {
                        throw JingError.resolutionDenied("DNS CNAME 记录存在冗余字节。")
                    }
                    let alias = try Policy.validateHost(aliasRaw, allowPublicIP: false)
                    records.append(Record(owner: owner, alias: alias, address: nil, ttl: ttl))
                }
            }
            pos = end
        }
        guard pos == bytes.count else {
            throw JingError.resolutionDenied("加密 DNS 报文末尾存在未解析数据。")
        }

        var life: UInt32 = 60
        var seen = Set<String>()
        var current = expected
        while seen.count < 16 && seen.insert(current).inserted {
            var alias: String?
            var address: String?
            for rr in records where rr.owner == current {
                life = min(life, rr.ttl)
                if let a = rr.alias {
                    if let prev = alias, prev != a {
                        throw JingError.resolutionDenied("DNS CNAME 链存在冲突别名。")
                    }
                    alias = a
                } else if address == nil {
                    address = rr.address
                }
            }
            if alias != nil && address != nil {
                throw JingError.resolutionDenied("DNS 响应同时出现 CNAME 与 A 记录冲突。")
            }
            if let addr = address {
                return DnsAnswer(ipv4: addr, ttl: Int(life))
            }
            guard let next = alias else { break }
            current = next
        }
        throw JingError.resolutionDenied("加密 DNS 未返回有效的公网 IPv4，已阻止该连接。")
    }

    /// 解析从 TUN 发往虚拟 DNS `10.8.0.53:53` 的本地查询包。
    public static func parseIncomingQuery(_ data: Data) throws -> DnsIncomingQuery {
        let bytes = Array(data)
        guard bytes.count >= 17, bytes.count <= 4096 else {
            throw JingError.resolutionDenied("本地 DNS 查询报文长度非法。")
        }
        var pos = 0
        let txID = try readU16(bytes, &pos)
        let flags = try readU16(bytes, &pos)
        // QR 必须为 0（查询报文）
        guard (flags & 0x8000) == 0 else {
            throw JingError.resolutionDenied("非 DNS 查询报文。")
        }
        let qdCount = try readU16(bytes, &pos)
        _ = try readU16(bytes, &pos) // an
        _ = try readU16(bytes, &pos) // ns
        _ = try readU16(bytes, &pos) // ar
        guard qdCount == 1 else {
            throw JingError.resolutionDenied("仅支持单问题 DNS 查询。")
        }
        let qStart = pos
        let qname = try readName(bytes, &pos)
        let qtype = try readU16(bytes, &pos)
        let qclass = try readU16(bytes, &pos)
        let questionSection = Data(bytes[qStart..<pos])
        return DnsIncomingQuery(
            transactionID: txID,
            flags: flags,
            qname: qname,
            qtype: qtype,
            qclass: qclass,
            questionSection: questionSection
        )
    }

    /// 为本地 DNS 客户端构造标准 A 记录响应包。
    public static func buildAReply(for query: DnsIncomingQuery, ipv4: String, ttl: UInt32) -> Data {
        guard let octets = Policy.parseCanonicalIPv4(ipv4) else {
            return buildEmptyReply(for: query, rcode: 2) // SERVFAIL
        }
        let rdBit: UInt16 = query.flags & 0x0100
        let respFlags: UInt16 = 0x8080 | rdBit // QR=1, RA=1, RCODE=0
        var out = Data()
        appendU16(&out, query.transactionID)
        appendU16(&out, respFlags)
        appendU16(&out, 1) // QDCOUNT
        appendU16(&out, 1) // ANCOUNT
        appendU16(&out, 0) // NSCOUNT
        appendU16(&out, 0) // ARCOUNT
        out.append(query.questionSection)
        // Answer RR：指针 0xC00C 指向 Header 后的 QNAME
        appendU16(&out, 0xC00C)
        appendU16(&out, qtypeA)
        appendU16(&out, qclassIN)
        let safeTTL = max(1, min(ttl, 60))
        appendU32(&out, safeTTL)
        appendU16(&out, 4)
        out.append(contentsOf: [octets.0, octets.1, octets.2, octets.3])
        return out
    }

    /// 构造空记录响应（用于 AAAA/HTTPS 返回 NOERROR=0、拦截本地域名返回 NXDOMAIN=3、熔断返回 SERVFAIL=2）。
    public static func buildEmptyReply(for query: DnsIncomingQuery, rcode: UInt8) -> Data {
        let rdBit: UInt16 = query.flags & 0x0100
        let respFlags: UInt16 = 0x8080 | rdBit | UInt16(rcode & 0x0F)
        var out = Data()
        appendU16(&out, query.transactionID)
        appendU16(&out, respFlags)
        appendU16(&out, 1) // QDCOUNT
        appendU16(&out, 0) // ANCOUNT
        appendU16(&out, 0) // NSCOUNT
        appendU16(&out, 0) // ARCOUNT
        out.append(query.questionSection)
        return out
    }

    // MARK: - 内部二进制读取辅助

    private static func readU16(_ bytes: [UInt8], _ pos: inout Int) throws -> UInt16 {
        guard pos >= 0, pos + 2 <= bytes.count else {
            throw JingError.resolutionDenied("DNS 报文意外截断。")
        }
        let val = (UInt16(bytes[pos]) << 8) | UInt16(bytes[pos + 1])
        pos += 2
        return val
    }

    private static func readName(_ bytes: [UInt8], _ pos: inout Int) throws -> String {
        var offset = pos
        var resume = -1
        var labels: [String] = []
        var totalLen = 0
        for _ in 0..<160 {
            guard offset < bytes.count else {
                throw JingError.resolutionDenied("DNS 域名越界。")
            }
            let start = offset
            let lenByte = bytes[offset]
            offset += 1
            if lenByte == 0 {
                pos = resume < 0 ? offset : resume
                return labels.joined(separator: ".").lowercased()
            }
            if (lenByte & 0xC0) == 0xC0 {
                guard offset < bytes.count else {
                    throw JingError.resolutionDenied("DNS 压缩指针越界。")
                }
                let next = (Int(lenByte & 0x3F) << 8) | Int(bytes[offset])
                offset += 1
                // 防止前向引用或指向头部的压缩循环攻击
                guard next >= 12 && next < start else {
                    throw JingError.resolutionDenied("DNS 压缩指针指向非法位置。")
                }
                if resume < 0 { resume = offset }
                offset = next
                continue
            }
            guard (lenByte & 0xC0) == 0, lenByte <= 63, offset + Int(lenByte) <= bytes.count else {
                throw JingError.resolutionDenied("DNS 标签长度非法。")
            }
            var chars: [UInt8] = []
            chars.reserveCapacity(Int(lenByte))
            for _ in 0..<Int(lenByte) {
                let ch = bytes[offset]
                offset += 1
                guard ch > 32 && ch < 127 && ch != UInt8(ascii: ".") else {
                    throw JingError.resolutionDenied("DNS 标签包含非法字符。")
                }
                chars.append(ch)
            }
            totalLen += (labels.isEmpty ? 0 : 1) + chars.count
            guard totalLen <= 253 else {
                throw JingError.resolutionDenied("DNS 域名总长超限。")
            }
            labels.append(String(decoding: chars, as: UTF8.self))
        }
        throw JingError.resolutionDenied("DNS 域名跳转次数超限。")
    }

    private static func appendU16(_ data: inout Data, _ val: UInt16) {
        data.append(UInt8((val >> 8) & 0xFF))
        data.append(UInt8(val & 0xFF))
    }

    private static func appendU32(_ data: inout Data, _ val: UInt32) {
        data.append(UInt8((val >> 24) & 0xFF))
        data.append(UInt8((val >> 16) & 0xFF))
        data.append(UInt8((val >> 8) & 0xFF))
        data.append(UInt8(val & 0xFF))
    }
}
