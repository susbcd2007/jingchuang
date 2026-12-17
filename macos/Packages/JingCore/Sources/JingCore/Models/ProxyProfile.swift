import Foundation

/// 上游代理协议类型。
public enum ProxyKind: String, Codable, CaseIterable, Sendable, Identifiable {
    /// 住宅 SOCKS5 专线（默认主推）：强制公网 IPv4、强制 RFC 1929 认证（拒绝降级）、可选受控 STUN UDP。
    case residentialSocks5
    /// 通用 SOCKS5 代理：支持公网 IPv4 或公网域名、可选认证与受控 STUN UDP。
    case socks5
    /// 通用 HTTP CONNECT 代理：支持公网 IPv4 或公网域名、可选 Basic 认证、强制拦截全部 UDP。
    case httpConnect

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .residentialSocks5: return "住宅 SOCKS5 专线"
        case .socks5: return "通用 SOCKS5"
        case .httpConnect: return "通用 HTTP 代理"
        }
    }

    public var shortBadge: String {
        switch self {
        case .residentialSocks5: return "住宅专线"
        case .socks5: return "SOCKS5"
        case .httpConnect: return "HTTP"
        }
    }

    public var supportsControlledStunUdp: Bool {
        switch self {
        case .residentialSocks5, .socks5: return true
        case .httpConnect: return false
        }
    }

    public var requiresStrictPublicIPv4Host: Bool {
        self == .residentialSocks5
    }

    public var requiresAuth: Bool {
        self == .residentialSocks5
    }
}

/// UDP 转发策略（与 Windows / iOS / Android 保持一致）。
public enum UdpPolicyMode: String, Codable, CaseIterable, Sendable, Identifiable {
    /// 严格拦截全部非 DNS UDP（含 QUIC 443 与 WebRTC UDP）。
    case blockAll
    /// 仅放行 12 个白名单 STUN 服务器（3478/19302）经 RFC 1928 UDP ASSOCIATE 转发，并实时核验公网 UDP IP == TCP 出口。
    case residentialStun

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .blockAll: return "严格拦截全部 UDP"
        case .residentialStun: return "受控公网 STUN UDP"
        }
    }

    public var detailText: String {
        switch self {
        case .blockAll: return "阻断 QUIC 与全部外部 UDP（含 WebRTC），防漏最严。"
        case .residentialStun: return "仅经住宅 UDP ASSOCIATE 转发 12 个主流 STUN，并实时核对与 TCP 出口一致；未知 UDP 与 QUIC 仍全部拦截。"
        }
    }
}

/// 代理档案元数据（可持久化为 JSON，绝不包含明文密码）。
public struct ProxyProfile: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public var name: String
    public var kind: ProxyKind
    public var host: String
    public var port: UInt16
    public var username: String
    public var hasPassword: Bool
    public var udpMode: UdpPolicyMode
    public var createdAt: Date
    public var updatedAt: Date

    public init(
        id: UUID = UUID(),
        name: String,
        kind: ProxyKind,
        host: String,
        port: UInt16,
        username: String = "",
        hasPassword: Bool = false,
        udpMode: UdpPolicyMode = .residentialStun,
        createdAt: Date = Date(),
        updatedAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.host = host
        self.port = port
        self.username = username
        self.hasPassword = hasPassword
        self.udpMode = kind.supportsControlledStunUdp ? udpMode : .blockAll
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    /// 实际生效的 UDP 策略（HTTP CONNECT 代理始终回落到严格阻断）。
    public var effectiveUdpMode: UdpPolicyMode {
        kind.supportsControlledStunUdp ? udpMode : .blockAll
    }

    /// 脱敏后的地址摘要，用于界面展示与日志，不暴露完整凭据。
    public var endpointSummary: String {
        "\(host):\(port)"
    }

    /// 验证档案元数据的合法性（不含密码本身，密码另由 validate 校验）。
    public func validateMetadata() throws {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, trimmedName.count <= 48 else {
            throw JingError.invalidProfile("路线名称需为 1 到 48 个非空白字符。")
        }
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if kind.requiresStrictPublicIPv4Host {
            guard Policy.isCanonicalPublicIPv4(trimmedHost) else {
                throw JingError.invalidProfile("住宅 SOCKS5 网关须填写标准公网 IPv4，避免在连接网关前触发系统 DNS 解析。")
            }
        } else {
            _ = try Policy.validateHost(trimmedHost, allowPublicIP: true)
        }
        guard port >= 1 else {
            throw JingError.invalidProfile("端口须为 1 到 65535 之间的整数。")
        }
        if kind.requiresAuth {
            guard ProxyCredentials.isValidCredentialField(username) else {
                throw JingError.invalidProfile("住宅专线必须填写 1 到 255 字节的用户名（不含控制字符）。")
            }
        } else if !username.isEmpty {
            guard ProxyCredentials.isValidCredentialField(username) else {
                throw JingError.invalidProfile("用户名长度须为 1 到 255 个 UTF-8 字节，且不能包含控制字符。")
            }
        }
    }
}

/// 敏感代理凭据（仅驻留内存与 macOS Keychain，不写入普通 JSON 或日志）。
public struct ProxyCredentials: Equatable, Sendable {
    public let username: String
    public let password: String

    public init(username: String, password: String) {
        self.username = username
        self.password = password
    }

    public var isEmpty: Bool {
        username.isEmpty && password.isEmpty
    }

    public static func isValidCredentialField(_ value: String) -> Bool {
        guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        for scalar in value.unicodeScalars {
            if CharacterSet.controlCharacters.contains(scalar) {
                return false
            }
        }
        let byteCount = value.utf8.count
        return byteCount >= 1 && byteCount <= 255
    }

    public func validate(for kind: ProxyKind) throws {
        if kind.requiresAuth {
            guard Self.isValidCredentialField(username), Self.isValidCredentialField(password) else {
                throw JingError.invalidProfile("住宅专线用户名和密码各须为 1 到 255 个 UTF-8 字节，不能空白或包含控制字符。")
            }
            return
        }
        if username.isEmpty && password.isEmpty {
            return
        }
        guard Self.isValidCredentialField(username), Self.isValidCredentialField(password) else {
            throw JingError.invalidProfile("启用认证时，用户名和密码均须为 1 到 255 个 UTF-8 字节且不含控制字符。")
        }
    }
}

/// 完整可执行代理配置（已解析出固定公网 IPv4，便于路由排除防回环与 `pf` 规则精准放行）。
public struct ResolvedProxyTarget: Equatable, Sendable {
    public let profile: ProxyProfile
    /// 用于物理直连、主机路由排除与 `pf` 规则放行的标准公网 IPv4。
    public let resolvedIPv4: String
    public let credentials: ProxyCredentials?

    public init(profile: ProxyProfile, resolvedIPv4: String, credentials: ProxyCredentials?) throws {
        try profile.validateMetadata()
        guard Policy.isCanonicalPublicIPv4(resolvedIPv4) else {
            throw JingError.invalidProfile("上游代理地址未能解析为有效的公网 IPv4，已阻止连接。")
        }
        if let creds = credentials {
            try creds.validate(for: profile.kind)
        } else if profile.kind.requiresAuth {
            throw JingError.credentialsMissing
        }
        self.profile = profile
        self.resolvedIPv4 = resolvedIPv4
        self.credentials = credentials
    }
}

/// 用户手动添加的自定义桌面 `.app` 隔离项。
public struct CustomDesktopApp: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public var displayName: String
    public var bundlePath: String
    public var isChromiumBased: Bool

    public init(
        id: UUID = UUID(),
        displayName: String,
        bundlePath: String,
        isChromiumBased: Bool = true
    ) {
        self.id = id
        self.displayName = displayName
        self.bundlePath = bundlePath
        self.isChromiumBased = isChromiumBased
    }
}

/// macOS 应用级安全与桌面隔离偏好设置。
public struct AppSettings: Codable, Equatable, Sendable {
    /// 严格单物理网卡模式（开启后行为与 Windows 2.7 一致：同时连接 Wi-Fi 与有线网口时拒绝启动）。
    /// 默认关闭：自动锁定当前默认主物理网卡（`IP_BOUND_IF`），运行期切网/掉线仍立即熔断。
    public var strictSinglePhysicalNIC: Bool
    /// 隔离浏览器与隔离 Chrome/Edge 是否自动同步出口地区时区与首选语言。
    public var browserSyncLocaleAndTimezone: Bool
    /// 内置隔离浏览器是否直接禁用 WebRTC JS API 防止本机地址暴露。
    public var browserBlockWebRTC: Bool
    /// 外部 Chrome/Edge 启动时是否强制执行 `codesign --verify` 离线签名校验。
    public var verifyAppCodeSignature: Bool
    /// 默认打开的出口核验 / 首页网址。
    public var defaultAuditURL: String
    /// 用户手动添加的自定义 `.app` 列表。
    public var customApps: [CustomDesktopApp]

    public init(
        strictSinglePhysicalNIC: Bool = false,
        browserSyncLocaleAndTimezone: Bool = true,
        browserBlockWebRTC: Bool = true,
        verifyAppCodeSignature: Bool = true,
        defaultAuditURL: String = "https://ip123.in/zh/claude-ai/",
        customApps: [CustomDesktopApp] = []
    ) {
        self.strictSinglePhysicalNIC = strictSinglePhysicalNIC
        self.browserSyncLocaleAndTimezone = browserSyncLocaleAndTimezone
        self.browserBlockWebRTC = browserBlockWebRTC
        self.verifyAppCodeSignature = verifyAppCodeSignature
        self.defaultAuditURL = defaultAuditURL
        self.customApps = customApps
    }
}
