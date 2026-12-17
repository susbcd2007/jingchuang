import SwiftUI
import AppKit
import JingCore

/// 顶部菜单栏快速状态面板（查看当前出口 IP/地区、一键开关全机隧道、快启 Chrome 或紧急熔断）。
struct MenuBarView: View {
    @Bindable var appState: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: appState.menuBarIconName)
                    .font(.title2)
                    .foregroundStyle(statusColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("净窗 · \(appState.tunnel.runtimeState.phase.displayTitle)")
                        .font(.headline)
                    if let snap = appState.tunnel.runtimeState.snapshot {
                        Text("\(snap.maskedIP) · \(snap.regionSummary)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else if let nic = appState.physicalSnapshot.primaryInterface {
                        Text("物理网口：\(nic.summaryText)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
            }

            if appState.tunnel.runtimeState.phase == .tripped,
               let fault = appState.tunnel.runtimeState.faultReason {
                Text(fault)
                    .font(.caption)
                    .foregroundStyle(JingTheme.danger)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(JingTheme.dangerSoft)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            Divider()

            // 主开关：全机防泄露隧道
            Button {
                Task { await appState.toggleSystemTunnel() }
            } label: {
                HStack {
                    Image(systemName: appState.tunnel.isActiveOrTripped ? "stop.circle.fill" : "play.circle.fill")
                    Text(appState.tunnel.isActiveOrTripped ? "关闭全机防泄露隧道" : "开启全机防泄露隧道")
                    Spacer()
                }
                .padding(.vertical, 4)
            }
            .buttonStyle(.borderedProminent)
            .tint(appState.tunnel.isActiveOrTripped ? JingTheme.danger : JingTheme.accent)
            .disabled(appState.tunnel.isBusy)

            // 快捷拉起隔离 Chrome
            if let chrome = appState.launcher.discoveredApps.first(where: { $0.kind == .chrome && $0.installed }) {
                Button {
                    Task {
                        await appState.launchDesktopApp(chrome, startURLText: appState.workspace.settings.defaultAuditURL)
                    }
                } label: {
                    HStack {
                        Image(systemName: "globe")
                        Text("隔离启动 Google Chrome")
                        Spacer()
                    }
                }
                .buttonStyle(.bordered)
                .disabled(appState.launcher.isLaunching || appState.selectedProfile == nil)
            }

            if appState.tunnel.isProtectedConnected {
                Button {
                    appState.tunnel.enterBlackholeKillSwitch(reason: "用户通过菜单栏手动触发紧急黑洞熔断。")
                } label: {
                    HStack {
                        Image(systemName: "hand.raised.fill")
                        Text("立即黑洞熔断（切断外网）")
                        Spacer()
                    }
                }
                .buttonStyle(.bordered)
                .tint(JingTheme.warning)
            }

            if !appState.launcher.runningSessions.isEmpty {
                Text("正在运行的隔离会话：\(appState.launcher.runningSessions.count) 个")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Divider()

            HStack {
                Button("打开主窗口") {
                    openWindow(id: "main")
                    NSApp.activate()
                }
                Spacer()
                Button("退出净窗") {
                    NSApp.terminate(nil)
                }
                .foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .frame(width: 310)
    }

    private var statusColor: Color {
        switch appState.tunnel.runtimeState.phase {
        case .connected: return JingTheme.accent
        case .tripped, .failed: return JingTheme.danger
        case .connecting, .stopping: return JingTheme.warning
        case .idle: return JingTheme.muted
        }
    }
}
