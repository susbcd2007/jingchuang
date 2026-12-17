import SwiftUI
import JingCore

/// 本机离线自检与实机出口核验结果弹窗。
struct AuditSheetView: View {
    let selfCheck: SelfCheckReport?
    let exitAudit: ExitAuditReport?

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(selfCheck != nil ? "本机离线自检报告" : "实机出口核验报告")
                    .font(.title3.bold())
                Spacer()
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            if let report = selfCheck {
                HStack(spacing: 10) {
                    Image(systemName: report.allPassed ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                        .font(.title2)
                        .foregroundStyle(report.allPassed ? JingTheme.accent : JingTheme.warning)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(report.allPassed ? "全部 \(report.items.count) 项自检通过" : "通过 \(report.passedCount) / \(report.items.count) 项")
                            .font(.headline)
                        Text("执行时间：\(JingTheme.formatTime(report.executedAt))（纯离线核验，未发出外网连接）")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(12)
                .background(report.allPassed ? JingTheme.mintSoft.opacity(0.6) : JingTheme.warningSoft)
                .clipShape(RoundedRectangle(cornerRadius: 10))

                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(report.items) { item in
                            checkRow(item)
                        }
                    }
                }
            } else if let audit = exitAudit {
                HStack(spacing: 10) {
                    Image(systemName: audit.hasWarning ? "exclamationmark.triangle.fill" : "checkmark.seal.fill")
                        .font(.title2)
                        .foregroundStyle(audit.hasWarning ? JingTheme.danger : JingTheme.accent)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(audit.summaryTitle)
                            .font(.headline)
                        Text("\(audit.profileName) · \(audit.summaryDetail)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(12)
                .background(audit.hasWarning ? JingTheme.dangerSoft : JingTheme.mintSoft.opacity(0.6))
                .clipShape(RoundedRectangle(cornerRadius: 10))

                ScrollView {
                    VStack(spacing: 8) {
                        ForEach(audit.items) { item in
                            checkRow(item)
                        }
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 580, height: 500)
    }

    private func checkRow(_ item: AuditCheckItem) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: item.passed ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(item.passed ? JingTheme.accent : JingTheme.danger)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 3) {
                Text(item.title)
                    .font(.subheadline.bold())
                Text(item.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
        }
        .padding(10)
        .background(JingTheme.cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}
