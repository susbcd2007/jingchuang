import Foundation

/// 已通过策略校验的连接目标。
public struct ConnectTarget: Equatable, Sendable {
    public let host: String
    public let port: UInt16
    public let isIPv4: Bool

    public init(host: String, port: UInt16, isIPv4: Bool) {
        self.host = host
        self.port = port
        self.isIPv4 = isIPv4
    }
}

/// 严格网络访问策略（1:1 复刻桌面版 Network.cs Policy），阻断私网、回环、CGNAT、Fake-IP 与本地域名。
public enum Policy {
    private static let blockedSuffixes: [String] = [
        ".local", ".localhost", ".localdomain", ".home", ".lan",
        ".internal", ".corp", ".home.arpa", ".onion", ".invalid",
        ".test", ".example", ".arpa"
    ]

    /// 解析严格规范的十进制点分 IPv4（拒绝前导零、空格或非四段形式）。
    public static func parseCanonicalIPv4(_ raw: String) -> (UInt8, UInt8, UInt8, UInt8)? {
        guard !raw.isEmpty, raw.count <= 15 else { return nil }
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty, part.count <= 3 else { return nil }
            if part.count > 1 && part.first == "0" { return nil }
            guard part.allSatisfy({ $0 >= "0" && $0 <= "9" }) else { return nil }
            guard let val = UInt8(part) else { return nil }
            octets.append(val)
        }
        return (octets[0], octets[1], octets[2], octets[3])
    }

    public static func formatIPv4(_ octets: (UInt8, UInt8, UInt8, UInt8)) -> String {
        "\(octets.0).\(octets.1).\(octets.2).\(octets.3)"
    }

    /// 校验四段 IPv4 是否属于公网单播地址（剔除私网、回环、CGNAT、Fake-IP 198.18.0.0/15 及保留段）。
    public static func isPublicIPv4(_ b: (UInt8, UInt8, UInt8, UInt8)) -> Bool {
        if b.0 == 0 { return false }                                         // 0.0.0.0/8 当前网络
        if b.0 == 10 { return false }                                        // 10.0.0.0/8 私网
        if b.0 == 100 && b.1 >= 64 && b.1 <= 127 { return false }            // 100.64.0.0/10 CGNAT
        if b.0 == 127 { return false }                                       // 127.0.0.0/8 回环
        if b.0 == 169 && b.1 == 254 { return false }                         // 169.254.0.0/16 链路本地
        if b.0 == 172 && b.1 >= 16 && b.1 <= 31 { return false }             // 172.16.0.0/12 私网
        if b.0 == 192 && b.1 == 0 && (b.2 == 0 || b.2 == 2) { return false } // 保留与 TEST-NET-1
        if b.0 == 192 && b.1 == 88 && b.2 == 99 { return false }             // 6to4 中继
        if b.0 == 192 && b.1 == 168 { return false }                         // 192.168.0.0/16 私网
        if b.0 == 198 && (b.1 == 18 || b.1 == 19) { return false }           // 198.18.0.0/15 Fake-IP
        if b.0 == 198 && b.1 == 51 && b.2 == 100 { return false }            // TEST-NET-2
        if b.0 == 203 && b.1 == 0 && b.2 == 113 { return false }             // TEST-NET-3
        if b.0 >= 224 { return false }                                       // 组播与保留/广播段
        return true
    }

    public static func isCanonicalPublicIPv4(_ raw: String) -> Bool {
        guard let octets = parseCanonicalIPv4(raw) else { return false }
        return isPublicIPv4(octets)
    }

    /// 校验局域网/默认网关可用的有效单播 IPv4（不含 0.0.0.0、回环、链路本地与组播）。
    public static func isValidUnicastIPv4(_ raw: String) -> Bool {
        guard let b = parseCanonicalIPv4(raw) else { return false }
        if b.0 == 0 || b.0 == 127 || b.0 >= 224 { return false }
        if b.0 == 169 && b.1 == 254 { return false }
        return true
    }

    /// 校验公网域名（或允许公网 IPv4），拒绝单段主机名、IPv6、私网与保留后缀。
    public static func validateHost(_ raw: String, allowPublicIP: Bool = false) throws -> String {
        guard !raw.isEmpty, raw.count <= 253 else {
            throw JingError.policyViolation("请使用完整的公网域名。")
        }
        var normalized = raw.lowercased()
        if normalized.hasSuffix(".") && normalized.count > 1 {
            normalized.removeLast()
        }
        if allowPublicIP, isCanonicalPublicIPv4(normalized) {
            return normalized
        }
        if parseCanonicalIPv4(normalized) != nil || normalized.contains(":") {
            throw JingError.policyViolation(
                allowPublicIP
                    ? "仅接受公网域名或标准公网 IPv4，拒绝私网、回环、IPv6 及保留地址。"
                    : "仅接受公网域名，不接受 IP、单段主机名或本地地址。"
            )
        }
        let labels = normalized.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else {
            throw JingError.policyViolation("仅接受完整的公网域名，不接受单段主机名。")
        }
        for (idx, label) in labels.enumerated() {
            guard !label.isEmpty, label.count <= 63 else {
                throw JingError.policyViolation("域名格式无效。")
            }
            guard let first = label.first, let last = label.last else {
                throw JingError.policyViolation("域名格式无效。")
            }
            if idx == labels.count - 1 {
                guard label.count >= 2, isAsciiLetter(first), isAsciiAlphaNum(last) else {
                    throw JingError.policyViolation("顶级域名格式无效。")
                }
            } else {
                guard isAsciiAlphaNum(first), isAsciiAlphaNum(last) else {
                    throw JingError.policyViolation("域名标签首尾不能为连字符或非法字符。")
                }
            }
            guard label.allSatisfy({ isAsciiAlphaNum($0) || $0 == "-" }) else {
                throw JingError.policyViolation("域名包含非法字符。")
            }
        }
        for suffix in blockedSuffixes where normalized.hasSuffix(suffix) {
            throw JingError.policyViolation("不允许本地或保留域名（\(suffix)）。")
        }
        return normalized
    }

    /// 校验隔离浏览器输入网址：仅允许 HTTPS 443 端口的公网域名，禁止 IP、账号密码或控制字符。
    public static func validateBrowserURL(_ input: String) throws -> URL {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s.count <= 2048 else {
            throw JingError.policyViolation("请填写有效的 HTTPS 网址。")
        }
        for scalar in s.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar)
                || CharacterSet.controlCharacters.contains(scalar)
                || scalar == "\\" || scalar == "\"" || scalar == "<" || scalar == ">" {
                throw JingError.policyViolation("网址中不能包含空格、引号、反斜杠或控制字符。")
            }
        }
        if !s.contains("://") {
            s = "https://" + s
        }
        guard let comps = URLComponents(string: s),
              let scheme = comps.scheme?.lowercased(),
              scheme == "https",
              comps.user == nil,
              comps.password == nil,
              let rawHost = comps.host,
              !rawHost.isEmpty else {
            throw JingError.policyViolation("仅支持 HTTPS 的 443 端口，请勿输入账号、密码或非 HTTPS 协议。")
        }
        if let port = comps.port, port != 443 {
            throw JingError.policyViolation("隔离浏览器仅允许访问标准 HTTPS 443 端口。")
        }
        let authority = s.dropFirst("https://".count).prefix { $0 != "/" && $0 != "?" && $0 != "#" }
        if authority.contains("@") {
            throw JingError.policyViolation("网址中禁止携带认证信息。")
        }
        let validatedHost = try validateHost(rawHost, allowPublicIP: false)
        var clean = comps
        clean.scheme = "https"
        clean.host = validatedHost
        clean.port = nil
        guard let url = clean.url else {
            throw JingError.policyViolation("无法构造规范的 HTTPS 网址。")
        }
        return url
    }

    /// 解析本机中转收到的 `CONNECT host:port HTTP/1.1` 报文。
    public static func parseConnectRequest(
        _ header: String,
        allowAllPorts: Bool,
        allowPublicIP: Bool
    ) throws -> ConnectTarget {
        guard !header.isEmpty, header.utf8.count <= 8192, header.hasSuffix("\r\n\r\n") else {
            throw JingError.policyViolation("代理 CONNECT 请求头格式异常。")
        }
        guard let lineEnd = header.range(of: "\r\n")?.lowerBound else {
            throw JingError.policyViolation("缺少请求行。")
        }
        let firstLine = String(header[..<lineEnd])
        let parts = firstLine.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 3,
              parts[0] == "CONNECT",
              parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0" else {
            throw JingError.policyViolation("仅接受标准 HTTP/1.0 或 HTTP/1.1 CONNECT。")
        }
        let authority = String(parts[1])
        guard let colon = authority.lastIndex(of: ":") else {
            throw JingError.policyViolation("CONNECT 目标缺少端口。")
        }
        let rawHost = String(authority[..<colon])
        let rawPort = String(authority[authority.index(after: colon)...])
        guard let port = UInt16(rawPort), port >= 1 else {
            throw JingError.policyViolation("CONNECT 目标端口非法。")
        }
        if !allowAllPorts && port != 443 {
            throw JingError.policyViolation("隔离浏览器严格模式仅允许 443 端口。")
        }
        let host = try validateHost(rawHost, allowPublicIP: allowPublicIP)
        return ConnectTarget(host: host, port: port, isIPv4: isCanonicalPublicIPv4(host))
    }

    /// 解析明文 HTTP 代理请求并剥离 `Proxy-*` 敏感请求头。
    public static func parseHttpProxyRequest(_ header: String) throws -> (target: ConnectTarget, rewrittenHeader: String) {
        guard !header.isEmpty, header.utf8.count <= 8192, header.hasSuffix("\r\n\r\n") else {
            throw JingError.policyViolation("HTTP 代理请求头异常。")
        }
        let lines = header.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else {
            throw JingError.policyViolation("缺少 HTTP 请求行。")
        }
        let parts = requestLine.split(separator: " ", omittingEmptySubsequences: false)
        let allowedMethods: Set<Substring> = ["GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"]
        guard parts.count == 3,
              allowedMethods.contains(parts[0]),
              parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0",
              let url = URL(string: String(parts[1])),
              url.scheme?.lowercased() == "http",
              url.user == nil,
              url.password == nil,
              let rawHost = url.host else {
            throw JingError.policyViolation("无效的 HTTP 代理请求。")
        }
        let portInt = url.port ?? 80
        guard portInt >= 1 && portInt <= 65535 else {
            throw JingError.policyViolation("HTTP 端口非法。")
        }
        let host = try validateHost(rawHost, allowPublicIP: true)
        var path = url.path.isEmpty ? "/" : url.path
        if let query = url.query {
            path += "?\(query)"
        }
        var rebuilt = "\(parts[0]) \(path) \(parts[2])\r\n"
        for line in lines.dropFirst() {
            if line.isEmpty { break }
            let lower = line.lowercased()
            if lower.hasPrefix("proxy-connection:") || lower.hasPrefix("proxy-authorization:") {
                continue
            }
            rebuilt += "\(line)\r\n"
        }
        rebuilt += "\r\n"
        return (
            ConnectTarget(host: host, port: UInt16(portInt), isIPv4: isCanonicalPublicIPv4(host)),
            rebuilt
        )
    }

    /// 严格校验 macOS BSD 网卡名（仅允许 `en0`、`utun12` 等小写字母+数字，防止注入 `pf`/`route` 命令）。
    public static func isValidBSDInterfaceName(_ name: String) -> Bool {
        guard name.count >= 2, name.count <= 15 else { return false }
        guard let first = name.first, isAsciiLetter(first) else { return false }
        return name.allSatisfy { isAsciiAlphaNum($0) }
    }

    private static func isAsciiLetter(_ ch: Character) -> Bool {
        guard let ascii = ch.asciiValue else { return false }
        return (ascii >= 97 && ascii <= 122) || (ascii >= 65 && ascii <= 90)
    }

    private static func isAsciiAlphaNum(_ ch: Character) -> Bool {
        guard let ascii = ch.asciiValue else { return false }
        return (ascii >= 97 && ascii <= 122) || (ascii >= 65 && ascii <= 90) || (ascii >= 48 && ascii <= 57)
    }
}
