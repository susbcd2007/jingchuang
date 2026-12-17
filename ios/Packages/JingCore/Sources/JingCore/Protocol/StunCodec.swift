import Foundation
import Security

/// 收录的单个白名单公网 STUN 节点（1:1 复刻桌面版 StunUdp.cs）。
public struct StunEndpoint: Equatable, Hashable, Sendable {
    public let host: String
    public let port: UInt16

    public init(host: String, port: UInt16) {
        self.host = host.lowercased()
        self.port = port
    }
}

/// 12 个主流公网 STUN 白名单目录（仅允许 3478 / 19302 端口）。
public enum StunCatalog {
    public static let allowedPorts: Set<UInt16> = [3478, 19302]

    public static let `default`: [StunEndpoint] = [
        StunEndpoint(host: "stun.l.google.com", port: 19302),
        StunEndpoint(host: "stun.cloudflare.com", port: 3478),
        StunEndpoint(host: "stun1.l.google.com", port: 19302),
        StunEndpoint(host: "stun2.l.google.com", port: 19302),
        StunEndpoint(host: "stun3.l.google.com", port: 19302),
        StunEndpoint(host: "stun4.l.google.com", port: 19302),
        StunEndpoint(host: "global.stun.twilio.com", port: 3478),
        StunEndpoint(host: "stun.qq.com", port: 3478),
        StunEndpoint(host: "stun.bilibili.com", port: 3478),
        StunEndpoint(host: "stun.miwifi.com", port: 3478),
        StunEndpoint(host: "stun.stunprotocol.org", port: 3478),
        StunEndpoint(host: "stun.voip.blackberry.com", port: 3478)
    ]

    public static let allowedHosts: Set<String> = Set(`default`.map(\.host))

    /// 默认用于出口探针的高可用 STUN 节点顺序。
    public static let probeEndpoints: [StunEndpoint] = [
        StunEndpoint(host: "stun.l.google.com", port: 19302),
        StunEndpoint(host: "stun.cloudflare.com", port: 3478),
        StunEndpoint(host: "stun1.l.google.com", port: 19302),
        StunEndpoint(host: "global.stun.twilio.com", port: 3478)
    ]
}

/// RFC 5389 STUN Binding Success 响应解析结果。
public struct StunBindingResult: Equatable, Sendable {
    public let txKey: String
    public let mappedIPv4: String
    public let mappedPort: UInt16

    public init(txKey: String, mappedIPv4: String, mappedPort: UInt16) {
        self.txKey = txKey
        self.mappedIPv4 = mappedIPv4
        self.mappedPort = mappedPort
    }
}

/// RFC 5389 STUN 编解码与校验器（不伪造任何响应，仅校验合法报文并提取公网 IPv4 映射地址）。
public enum StunCodec {
    public static let maxPacketSize = 1280
    private static let magicCookie: [UInt8] = [0x21, 0x12, 0xA4, 0x42]

    public static func buildBindingRequest() -> (packet: Data, txKey: String) {
        var txID = [UInt8](repeating: 0, count: 12)
        let status = SecRandomCopyBytes(kSecRandomDefault, txID.count, &txID)
        if status != errSecSuccess {
            for i in 0..<txID.count {
                txID[i] = UInt8.random(in: 0...255)
            }
        }
        var msg = Data([0x00, 0x01, 0x00, 0x00]) // Binding Request, Length 0
        msg.append(contentsOf: magicCookie)
        msg.append(contentsOf: txID)
        return (msg, hexKey(txID))
    }

    public static func isValidBindingRequest(_ data: Data) -> String? {
        let bytes = Array(data)
        guard bytes.count >= 20, bytes.count <= maxPacketSize else { return nil }
        guard bytes[0] == 0x00, bytes[1] == 0x01 else { return nil }
        let bodyLen = (Int(bytes[2]) << 8) | Int(bytes[3])
        guard bodyLen == bytes.count - 20, (bodyLen & 3) == 0 else { return nil }
        guard hasCookie(bytes) else { return nil }
        return hexKey(Array(bytes[8..<20]))
    }

    public static func parseBindingSuccess(_ data: Data) -> StunBindingResult? {
        let bytes = Array(data)
        guard bytes.count >= 20, bytes.count <= maxPacketSize else { return nil }
        guard bytes[0] == 0x01, bytes[1] == 0x01 else { return nil } // Binding Success Response
        let bodyLen = (Int(bytes[2]) << 8) | Int(bytes[3])
        guard (bodyLen & 3) == 0, 20 + bodyLen <= bytes.count else { return nil }
        guard hasCookie(bytes) else { return nil }
        let txKey = hexKey(Array(bytes[8..<20]))

        var fallbackIP: String?
        var fallbackPort: UInt16 = 0
        var pos = 20
        let end = 20 + bodyLen
        while pos + 4 <= end {
            let attrType = (UInt16(bytes[pos]) << 8) | UInt16(bytes[pos + 1])
            let attrLen = (Int(bytes[pos + 2]) << 8) | Int(bytes[pos + 3])
            pos += 4
            guard pos + attrLen <= end else { return nil }

            if attrType == 0x0020 && attrLen == 8 && bytes[pos + 1] == 0x01 {
                // XOR-MAPPED-ADDRESS IPv4
                let port = ((UInt16(bytes[pos + 2]) << 8) | UInt16(bytes[pos + 3])) ^ 0x2112
                let octets = (
                    bytes[pos + 4] ^ 0x21,
                    bytes[pos + 5] ^ 0x12,
                    bytes[pos + 6] ^ 0xA4,
                    bytes[pos + 7] ^ 0x42
                )
                guard port >= 1, Policy.isPublicIPv4(octets) else { return nil }
                return StunBindingResult(txKey: txKey, mappedIPv4: Policy.formatIPv4(octets), mappedPort: port)
            }

            if attrType == 0x0001 && attrLen == 8 && bytes[pos + 1] == 0x01 && fallbackIP == nil {
                // MAPPED-ADDRESS IPv4
                let port = (UInt16(bytes[pos + 2]) << 8) | UInt16(bytes[pos + 3])
                let octets = (bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7])
                if port >= 1 && Policy.isPublicIPv4(octets) {
                    fallbackIP = Policy.formatIPv4(octets)
                    fallbackPort = port
                }
            }

            pos += attrLen
            let pad = (4 - (attrLen & 3)) & 3
            guard pos + pad <= end else { return nil }
            pos += pad
        }

        if let ip = fallbackIP {
            return StunBindingResult(txKey: txKey, mappedIPv4: ip, mappedPort: fallbackPort)
        }
        return nil
    }

    private static func hasCookie(_ bytes: [UInt8]) -> Bool {
        bytes[4] == 0x21 && bytes[5] == 0x12 && bytes[6] == 0xA4 && bytes[7] == 0x42
    }

    private static func hexKey(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02X", $0) }.joined()
    }
}

/// RFC 1928 SOCKS5 UDP 数据报头编解码（严格限定 ATYP=1 IPv4、FRAG=0）。
public enum Socks5UdpPacket {
    public struct Unwrapped: Equatable, Sendable {
        public let address: String
        public let port: UInt16
        public let payload: Data

        public init(address: String, port: UInt16, payload: Data) {
            self.address = address
            self.port = port
            self.payload = payload
        }
    }

    public static func wrap(ipv4: String, port: UInt16, payload: Data) -> Data? {
        guard let octets = Policy.parseCanonicalIPv4(ipv4), port >= 1, !payload.isEmpty else {
            return nil
        }
        var out = Data(capacity: 10 + payload.count)
        out.append(contentsOf: [
            0x00, 0x00, // RSV
            0x00,       // FRAG = 0
            0x01,       // ATYP = IPv4
            octets.0, octets.1, octets.2, octets.3,
            UInt8((port >> 8) & 0xFF),
            UInt8(port & 0xFF)
        ])
        out.append(payload)
        return out
    }

    public static func unwrap(_ data: Data) -> Unwrapped? {
        let bytes = Array(data)
        guard bytes.count >= 11 else { return nil }
        guard bytes[0] == 0, bytes[1] == 0, bytes[2] == 0, bytes[3] == 1 else {
            return nil
        }
        let ip = Policy.formatIPv4((bytes[4], bytes[5], bytes[6], bytes[7]))
        let port = (UInt16(bytes[8]) << 8) | UInt16(bytes[9])
        guard port >= 1 else { return nil }
        return Unwrapped(address: ip, port: port, payload: Data(bytes[10...]))
    }
}
