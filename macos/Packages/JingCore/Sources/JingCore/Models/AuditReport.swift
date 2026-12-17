import Foundation

/// 单项核验结果。
public struct AuditCheckItem: Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let passed: Bool
    public let detail: String

    public init(id: String = UUID().uuidString, title: String, passed: Bool, detail: String) {
        self.id = id
        self.title = title
        self.passed = passed
        self.detail = detail
    }
}

/// 本机离线自检报告（不发起外部网络连接，核验策略、DoH、STUN、时区校正、Keychain、物理网卡、pf 规则与特权助手）。
public struct SelfCheckReport: Equatable, Sendable {
    public let executedAt: Date
    public let items: [AuditCheckItem]

    public init(executedAt: Date = Date(), items: [AuditCheckItem]) {
        self.executedAt = executedAt
        self.items = items
    }

    public var allPassed: Bool {
        !items.isEmpty && items.allSatisfy(\.passed)
    }

    public var passedCount: Int {
        items.filter(\.passed).count
    }
}

/// 出口实机核验报告（对应 Windows / iOS / Android：物理网卡绑定 + IP123 + Cloudflare + DoH + STUN UDP + WebRTC ICE）。
public struct ExitAuditReport: Equatable, Sendable {
    public let executedAt: Date
    public let profileName: String
    public let physicalInterfaceSummary: String
    public let snapshot: ExitSnapshot?
    public let items: [AuditCheckItem]
    public let summaryTitle: String
    public let summaryDetail: String
    public let hasWarning: Bool

    public init(
        executedAt: Date = Date(),
        profileName: String,
        physicalInterfaceSummary: String = "",
        snapshot: ExitSnapshot?,
        items: [AuditCheckItem],
        summaryTitle: String,
        summaryDetail: String,
        hasWarning: Bool
    ) {
        self.executedAt = executedAt
        self.profileName = profileName
        self.physicalInterfaceSummary = physicalInterfaceSummary
        self.snapshot = snapshot
        self.items = items
        self.summaryTitle = summaryTitle
        self.summaryDetail = summaryDetail
        self.hasWarning = hasWarning
    }
}
