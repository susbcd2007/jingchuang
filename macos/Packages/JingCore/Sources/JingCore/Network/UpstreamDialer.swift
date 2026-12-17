import Foundation
import Network

/// 上游代理隧道拨号抽象（允许在单元测试中替换为本地模拟网关）。
public protocol UpstreamTunnelDialing: Sendable {
    var target: ResolvedProxyTarget { get }
    var label: String { get }
    var boundInterface: NWInterface? { get }
    func openRawTunnel(toIPv4 ipv4: String, port: UInt16, timeoutSeconds: TimeInterval) async throws -> RawTcpStream
    func openUdpAssociate(timeoutSeconds: TimeInterval) async throws -> (control: RawTcpStream, relayIPv4: String, relayPort: UInt16)
}

public extension UpstreamTunnelDialing {
    var boundInterface: NWInterface? { nil }
}

/// 净窗 macOS 上游拨号器：
/// - 支持 `boundInterface: NWInterface?` 强绑定物理网卡（内核 `IP_BOUND_IF`），防止 `utun` 路由自环或跨网卡泄露；
/// - 严格执行 RFC 1929 认证（住宅模式绝不降级）与 `ATYP=1` 公网 IPv4-only CONNECT（绝不把域名交给代理代查）。
public final class UpstreamDialer: UpstreamTunnelDialing, @unchecked Sendable {
    public let target: ResolvedProxyTarget
    public let boundInterface: NWInterface?

    public var label: String {
        target.profile.kind.displayName
    }

    public init(target: ResolvedProxyTarget, boundInterface: NWInterface? = nil) {
        self.target = target
        self.boundInterface = boundInterface
    }

    private func makeOutboundParameters() -> NWParameters {
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOptions)
        if let iface = boundInterface {
            params.requiredInterface = iface
        }
        return params
    }

    /// 经选定代理打开抵达指定公网 IPv4:Port 的裸 TCP 隧道。
    public func openRawTunnel(
        toIPv4 ipv4: String,
        port: UInt16,
        timeoutSeconds: TimeInterval = 10.0
    ) async throws -> RawTcpStream {
        guard let octets = Policy.parseCanonicalIPv4(ipv4),
              Policy.isPublicIPv4(octets),
              port >= 1 else {
            throw JingError.destinationRefused("目标非有效公网 IPv4 或端口非法，已拒绝转发。")
        }
        if ipv4 == target.resolvedIPv4 && port == target.profile.port {
            throw JingError.destinationRefused("禁止向当前代理网关自身发起转发连接。")
        }

        let stream = try await RawTcpStream.connect(
            host: target.resolvedIPv4,
            port: target.profile.port,
            parameters: makeOutboundParameters(),
            timeoutSeconds: min(timeoutSeconds, 7.0)
        )

        do {
            switch target.profile.kind {
            case .residentialSocks5:
                guard let creds = target.credentials else {
                    throw JingError.credentialsMissing
                }
                try await authenticateSocks5RFC1929(stream: stream, credentials: creds)
                try await socks5ConnectIPv4(stream: stream, octets: octets, port: port)
            case .socks5:
                if let creds = target.credentials, !creds.isEmpty {
                    try await authenticateSocks5RFC1929(stream: stream, credentials: creds)
                } else {
                    try await authenticateSocks5NoAuth(stream: stream)
                }
                try await socks5ConnectIPv4(stream: stream, octets: octets, port: port)
            case .httpConnect:
                try await httpConnectIPv4(stream: stream, ipv4: ipv4, port: port, credentials: target.credentials)
            }
            return stream
        } catch {
            stream.close()
            throw error
        }
    }

    /// 建立 RFC 1928 `UDP ASSOCIATE` 控制通道（仅住宅 SOCKS5 / 通用 SOCKS5 支持）。
    public func openUdpAssociate(
        timeoutSeconds: TimeInterval = 10.0
    ) async throws -> (control: RawTcpStream, relayIPv4: String, relayPort: UInt16) {
        guard target.profile.kind.supportsControlledStunUdp else {
            throw JingError.stunUnsupported
        }

        let stream = try await RawTcpStream.connect(
            host: target.resolvedIPv4,
            port: target.profile.port,
            parameters: makeOutboundParameters(),
            timeoutSeconds: min(timeoutSeconds, 7.0)
        )

        do {
            if target.profile.kind == .residentialSocks5 {
                guard let creds = target.credentials else {
                    throw JingError.credentialsMissing
                }
                try await authenticateSocks5RFC1929(stream: stream, credentials: creds)
            } else if let creds = target.credentials, !creds.isEmpty {
                try await authenticateSocks5RFC1929(stream: stream, credentials: creds)
            } else {
                try await authenticateSocks5NoAuth(stream: stream)
            }

            let req = Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            try await stream.write(req, timeoutSeconds: 5.0)
            let head = try await stream.readExact(4, timeoutSeconds: 6.0)
            guard head[0] == 0x05, head[2] == 0x00 else {
                throw JingError.gatewayBroken("住宅网关 UDP ASSOCIATE 响应格式异常。")
            }
            guard head[1] == 0x00, head[3] == 0x01 else {
                throw JingError.stunUnsupported
            }
            let addrBytes = try await stream.readExact(4, timeoutSeconds: 5.0)
            let portBytes = try await stream.readExact(2, timeoutSeconds: 5.0)
            let bndPort = (UInt16(portBytes[0]) << 8) | UInt16(portBytes[1])
            guard bndPort >= 1 else {
                throw JingError.stunUnsupported
            }

            let rawIP = Policy.formatIPv4((addrBytes[0], addrBytes[1], addrBytes[2], addrBytes[3]))
            let relayIP: String
            if rawIP == "0.0.0.0" {
                relayIP = target.resolvedIPv4
            } else if Policy.isCanonicalPublicIPv4(rawIP) {
                relayIP = rawIP
            } else {
                throw JingError.stunUnsupported
            }
            return (stream, relayIP, bndPort)
        } catch {
            stream.close()
            throw error
        }
    }

    // MARK: - 协议握手实现

    private func authenticateSocks5RFC1929(stream: RawTcpStream, credentials: ProxyCredentials) async throws {
        try await stream.write(Data([0x05, 0x01, 0x02]), timeoutSeconds: 5.0)
        let greetingReply = try await stream.readExact(2, timeoutSeconds: 6.0)
        guard greetingReply[0] == 0x05, greetingReply[1] == 0x02 else {
            throw JingError.gatewayMethodRejected
        }

        let userBytes = Array(credentials.username.utf8)
        let passBytes = Array(credentials.password.utf8)
        guard userBytes.count >= 1, userBytes.count <= 255,
              passBytes.count >= 1, passBytes.count <= 255 else {
            throw JingError.invalidProfile("SOCKS5 凭据字节长度超出 RFC 1929 规范。")
        }

        var auth = Data(capacity: 3 + userBytes.count + passBytes.count)
        auth.append(0x01)
        auth.append(UInt8(userBytes.count))
        auth.append(contentsOf: userBytes)
        auth.append(UInt8(passBytes.count))
        auth.append(contentsOf: passBytes)
        try await stream.write(auth, timeoutSeconds: 5.0)

        let authReply = try await stream.readExact(2, timeoutSeconds: 6.0)
        guard authReply[0] == 0x01, authReply[1] == 0x00 else {
            throw JingError.gatewayAuthFailed
        }
    }

    private func authenticateSocks5NoAuth(stream: RawTcpStream) async throws {
        try await stream.write(Data([0x05, 0x01, 0x00]), timeoutSeconds: 5.0)
        let reply = try await stream.readExact(2, timeoutSeconds: 6.0)
        guard reply[0] == 0x05, reply[1] == 0x00 else {
            throw JingError.gatewayAuthFailed
        }
    }

    private func socks5ConnectIPv4(stream: RawTcpStream, octets: (UInt8, UInt8, UInt8, UInt8), port: UInt16) async throws {
        let req = Data([
            0x05, 0x01, 0x00, 0x01,
            octets.0, octets.1, octets.2, octets.3,
            UInt8((port >> 8) & 0xFF),
            UInt8(port & 0xFF)
        ])
        try await stream.write(req, timeoutSeconds: 5.0)

        let head = try await stream.readExact(4, timeoutSeconds: 6.0)
        guard head[0] == 0x05, head[1] <= 8, head[2] == 0x00 else {
            throw JingError.gatewayBroken("SOCKS5 CONNECT 响应格式错误。")
        }
        let addrLen: Int
        switch head[3] {
        case 0x01: addrLen = 4
        case 0x04: addrLen = 16
        case 0x03:
            let lenByte = try await stream.readExact(1, timeoutSeconds: 4.0)
            addrLen = Int(lenByte[0])
        default:
            throw JingError.gatewayBroken("SOCKS5 返回未知地址类型。")
        }
        guard addrLen > 0 else {
            throw JingError.gatewayBroken("SOCKS5 返回空绑定地址。")
        }
        _ = try await stream.readExact(addrLen + 2, timeoutSeconds: 4.0)
        guard head[1] == 0x00 else {
            throw JingError.destinationRefused("代理网关拒绝连接到目标（SOCKS5 REP=\(head[1])）。")
        }
    }

    private func httpConnectIPv4(
        stream: RawTcpStream,
        ipv4: String,
        port: UInt16,
        credentials: ProxyCredentials?
    ) async throws {
        var req = "CONNECT \(ipv4):\(port) HTTP/1.1\r\nHost: \(ipv4):\(port)\r\n"
        if let creds = credentials, !creds.isEmpty {
            let raw = "\(creds.username):\(creds.password)"
            let encoded = Data(raw.utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(encoded)\r\n"
        }
        req += "Proxy-Connection: Keep-Alive\r\n\r\n"
        try await stream.write(Data(req.utf8), timeoutSeconds: 5.0)
        let headerData = try await stream.readUntil(delimiter: Data([0x0D, 0x0A, 0x0D, 0x0A]), maxBytes: 4096, timeoutSeconds: 6.0)
        let headerText = String(data: headerData, encoding: .ascii) ?? ""
        let firstLine = headerText.components(separatedBy: "\r\n").first ?? ""
        if firstLine.hasPrefix("HTTP/1.1 407") || firstLine.hasPrefix("HTTP/1.0 407") {
            throw JingError.gatewayAuthFailed
        }
        guard firstLine.hasPrefix("HTTP/1.1 200") || firstLine.hasPrefix("HTTP/1.0 200") else {
            throw JingError.destinationRefused("HTTP 代理拒绝连接（\(firstLine.prefix(40))）。")
        }
    }
}
