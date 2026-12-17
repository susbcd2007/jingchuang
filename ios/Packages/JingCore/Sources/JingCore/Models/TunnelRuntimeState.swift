import Foundation

/// 系统级 VPN 隧道的精确状态机。
public enum TunnelPhase: String, Codable, Sendable {
    case idle
    case connecting
    case connected
    /// 严格黑洞熔断状态：VPN 仍保持占位以拦截全机流量，绝不回退蜂窝/Wi-Fi，所有转发已切断。
    case tripped
    case stopping
    case failed

    public var displayTitle: String {
        switch self {
        case .idle: return "未连接"
        case .connecting: return "正在核验出口并建立隧道"
        case .connected: return "防护运行中"
        case .tripped: return "已触发黑洞熔断"
        case .stopping: return "正在安全关闭"
        case .failed: return "启动未通过"
        }
    }
}

/// 出口地区与一致性核验快照（仅保存脱敏或摘要信息，不记录访问网址与凭据）。
public struct ExitSnapshot: Codable, Equatable, Sendable {
    /// 脱敏展示的公网 IP（如 `38.147.xx.xx`），避免截屏直接泄露完整出口。
    public let maskedIP: String
    public let countryCode: String
    public let regionName: String
    public let city: String
    public let language: String
    public let timeZone: String
    public let zoneCorrected: Bool
    public let cloudflareColo: String
    public let dohQueries: Int
    public let udpEnabled: Bool
    public let udpVerified: Bool
    public let verifiedAt: Date

    public init(
        maskedIP: String,
        countryCode: String,
        regionName: String,
        city: String,
        language: String,
        timeZone: String,
        zoneCorrected: Bool,
        cloudflareColo: String,
        dohQueries: Int,
        udpEnabled: Bool,
        udpVerified: Bool,
        verifiedAt: Date = Date()
    ) {
        self.maskedIP = maskedIP
        self.countryCode = countryCode
        self.regionName = regionName
        self.city = city
        self.language = language
        self.timeZone = timeZone
        self.zoneCorrected = zoneCorrected
        self.cloudflareColo = cloudflareColo
        self.dohQueries = dohQueries
        self.udpEnabled = udpEnabled
        self.udpVerified = udpVerified
        self.verifiedAt = verifiedAt
    }

    public var regionSummary: String {
        let place = city.isEmpty ? countryCode : "\(countryCode) · \(city)"
        let suffix = zoneCorrected ? "（按州校正）" : ""
        return "\(place) · \(language) · \(timeZone)\(suffix)"
    }

    public static func maskIPv4(_ ip: String) -> String {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return "已核验出口" }
        return "\(parts[0]).\(parts[1]).*.\(parts[3])"
    }
}

/// 实时隧道流量统计。
public struct TrafficStats: Codable, Equatable, Sendable {
    public let upBytes: Int64
    public let downBytes: Int64
    public let upPackets: Int64
    public let downPackets: Int64
    public let activeConnections: Int
    public let blockedUdpCount: Int
    public let dohQueryCount: Int
    public let stunVerifiedReplies: Int

    public init(
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        upPackets: Int64 = 0,
        downPackets: Int64 = 0,
        activeConnections: Int = 0,
        blockedUdpCount: Int = 0,
        dohQueryCount: Int = 0,
        stunVerifiedReplies: Int = 0
    ) {
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.upPackets = upPackets
        self.downPackets = downPackets
        self.activeConnections = activeConnections
        self.blockedUdpCount = blockedUdpCount
        self.dohQueryCount = dohQueryCount
        self.stunVerifiedReplies = stunVerifiedReplies
    }
}

/// 扩展写入 App Group 与 IPC 返回给主 App 的完整运行态。
public struct TunnelRuntimeState: Codable, Equatable, Sendable {
    public var phase: TunnelPhase
    public var profileID: UUID?
    public var profileName: String
    public var proxyKind: ProxyKind?
    public var udpMode: UdpPolicyMode
    public var snapshot: ExitSnapshot?
    public var stats: TrafficStats
    public var statusMessage: String
    public var faultReason: String?
    public var updatedAt: Date

    public init(
        phase: TunnelPhase = .idle,
        profileID: UUID? = nil,
        profileName: String = "",
        proxyKind: ProxyKind? = nil,
        udpMode: UdpPolicyMode = .blockAll,
        snapshot: ExitSnapshot? = nil,
        stats: TrafficStats = TrafficStats(),
        statusMessage: String = "空闲中，未建立隧道。",
        faultReason: String? = nil,
        updatedAt: Date = Date()
    ) {
        self.phase = phase
        self.profileID = profileID
        self.profileName = profileName
        self.proxyKind = proxyKind
        self.udpMode = udpMode
        self.snapshot = snapshot
        self.stats = stats
        self.statusMessage = statusMessage
        self.faultReason = faultReason
        self.updatedAt = updatedAt
    }
}

/// 主 App 与 `NEPacketTunnelProvider` 之间的轻量 IPC 消息。
public enum TunnelIPCRequest: String, Codable, Sendable {
    case getStatus
    case forceRecheck
}
