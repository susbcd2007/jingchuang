import Foundation

/// 全机防泄露隧道的精确状态机。
public enum TunnelPhase: String, Codable, Sendable {
    case idle
    case connecting
    case connected
    /// 严格黑洞熔断状态：`pf` 锚点继续拦截物理网卡非网关外联，所有本地转发立即切断，绝不回退本机真实网络。
    case tripped
    case stopping
    case failed

    public var displayTitle: String {
        switch self {
        case .idle: return "未开启"
        case .connecting: return "正在核验出口并建立全机隧道"
        case .connected: return "全机防泄露运行中"
        case .tripped: return "已触发黑洞熔断"
        case .stopping: return "正在安全关闭并恢复网络"
        case .failed: return "隧道启动未通过"
        }
    }
}

/// 出口地区与一致性核验快照（仅保存脱敏或摘要信息，不记录访问网址与凭据）。
public struct ExitSnapshot: Codable, Equatable, Sendable {
    /// 脱敏展示的公网 IP（如 `38.147.*.11`），避免截屏直接泄露完整出口。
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
    public let activeConnections: Int
    public let blockedUdpCount: Int
    public let dohQueryCount: Int
    public let stunVerifiedReplies: Int

    public init(
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        activeConnections: Int = 0,
        blockedUdpCount: Int = 0,
        dohQueryCount: Int = 0,
        stunVerifiedReplies: Int = 0
    ) {
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.activeConnections = activeConnections
        self.blockedUdpCount = blockedUdpCount
        self.dohQueryCount = dohQueryCount
        self.stunVerifiedReplies = stunVerifiedReplies
    }
}

/// 主应用持久化的全机隧道运行态快照。
public struct TunnelRuntimeState: Codable, Equatable, Sendable {
    public var phase: TunnelPhase
    public var profileID: UUID?
    public var profileName: String
    public var proxyKind: ProxyKind?
    public var udpMode: UdpPolicyMode
    public var physicalInterfaceName: String
    public var utunInterfaceName: String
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
        physicalInterfaceName: String = "",
        utunInterfaceName: String = "",
        snapshot: ExitSnapshot? = nil,
        stats: TrafficStats = TrafficStats(),
        statusMessage: String = "空闲中，未开启全机隧道。",
        faultReason: String? = nil,
        updatedAt: Date = Date()
    ) {
        self.phase = phase
        self.profileID = profileID
        self.profileName = profileName
        self.proxyKind = proxyKind
        self.udpMode = udpMode
        self.physicalInterfaceName = physicalInterfaceName
        self.utunInterfaceName = utunInterfaceName
        self.snapshot = snapshot
        self.stats = stats
        self.statusMessage = statusMessage
        self.faultReason = faultReason
        self.updatedAt = updatedAt
    }
}
