import SwiftUI
import JingCore

struct AuditSheetView: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState

    var body: some View {
        NavigationStack {
            Group {
                switch appState.auditSheetMode {
                case .selfCheck:
                    selfCheckContent
                case .exitAudit:
                    exitAuditContent
                }
            }
            .navigationTitle(appState.auditSheetMode == .selfCheck ? "本机自检" : "出口核验")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }

    @ViewBuilder
    private var selfCheckContent: some View {
        if let report = appState.selfCheckReport {
            List {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: report.allPassed ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                            .font(.title2)
                            .foregroundStyle(report.allPassed ? JingTheme.accent : JingTheme.warning)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(report.allPassed ? "本机离线自检全部通过（\(report.passedCount)/\(report.items.count)）" : "发现 \(report.items.count - report.passedCount) 项提示")
                                .font(.headline)
                            Text("核验时间：\(JingTheme.formatTime(report.executedAt))（未发起外部连接）")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Section("分项结果") {
                    ForEach(report.items) { item in
                        checkRow(item)
                    }
                }
            }
            .listStyle(.insetGrouped)
        } else {
            ProgressView("正在执行本机自检…")
        }
    }

    @ViewBuilder
    private var exitAuditContent: some View {
        if appState.isRunningExitAudit {
            VStack(spacing: 14) {
                ProgressView()
                    .controlSize(.large)
                Text("正在经所选代理核验 IP123、Cloudflare、加密 DNS 与公网 UDP…")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let report = appState.exitAuditReport {
            List {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: report.hasWarning ? "exclamationmark.octagon.fill" : "checkmark.seal.fill")
                            .font(.title2)
                            .foregroundStyle(report.hasWarning ? JingTheme.danger : JingTheme.accent)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(report.summaryTitle)
                                .font(.headline)
                            Text(report.summaryDetail)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                } header: {
                    Text("路线：\(report.profileName)")
                }

                Section("核验明细") {
                    ForEach(report.items) { item in
                        checkRow(item)
                    }
                }

                Section {
                    Button {
                        Task { await appState.runExitAudit() }
                    } label: {
                        Label("重新执行出口核验", systemImage: "arrow.clockwise")
                    }
                }
            }
            .listStyle(.insetGrouped)
        } else {
            ContentUnavailableView("暂无核验结果", systemImage: "globe")
        }
    }

    private func checkRow(_ item: AuditCheckItem) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: item.passed ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(item.passed ? JingTheme.accent : JingTheme.danger)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 3) {
                Text(item.title)
                    .font(.subheadline.weight(.semibold))
                Text(item.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}
