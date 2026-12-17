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

/// 本机自检报告（离线可跑，验证策略、DoH 编解码、STUN 协议、Keychain 与 App Group）。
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

/// 出口实机核验报告（对应桌面版 ExitAudit.cs：IP123 + Cloudflare + DoH + STUN UDP + WebRTC ICE）。
public struct ExitAuditReport: Equatable, Sendable {
    public let executedAt: Date
    public let profileName: String
    public let snapshot: ExitSnapshot?
    public let items: [AuditCheckItem]
    public let summaryTitle: String
    public let summaryDetail: String
    public let hasWarning: Bool

    public init(
        executedAt: Date = Date(),
        profileName: String,
        snapshot: ExitSnapshot?,
        items: [AuditCheckItem],
        summaryTitle: String,
        summaryDetail: String,
        hasWarning: Bool
    ) {
        self.executedAt = executedAt
        self.profileName = profileName
        self.snapshot = snapshot
        self.items = items
        self.summaryTitle = summaryTitle
        self.summaryDetail = summaryDetail
        self.hasWarning = hasWarning
    }
}
