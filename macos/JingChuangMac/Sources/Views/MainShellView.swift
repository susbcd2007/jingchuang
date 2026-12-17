import SwiftUI
import JingCore

/// macOS 原生侧边栏主框架（控制中心 / 应用启动器 / 隔离浏览器 / 代理与设置）。
struct MainShellView: View {
    @Bindable var appState: AppState

    private var selectionBinding: Binding<SidebarSection?> {
        Binding(
            get: { appState.selectedSection },
            set: { if let section = $0 { appState.selectedSection = section } }
        )
    }

    var body: some View {
        NavigationSplitView {
            VStack(spacing: 0) {
                sidebarHeader

                List(SidebarSection.allCases, selection: selectionBinding) { section in
                    HStack {
                        Label(section.title, systemImage: section.systemImage)
                        Spacer()
                        if section == .appLauncher && !appState.launcher.runningSessions.isEmpty {
                            Text("\(appState.launcher.runningSessions.count)")
                                .font(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(JingTheme.accent.opacity(0.16))
                                .foregroundStyle(JingTheme.accent)
                                .clipShape(Capsule())
                        }
                    }
                    .tag(section)
                }
                .listStyle(.sidebar)

                sidebarFooter
            }
            .navigationSplitViewColumnWidth(min: 205, ideal: 220, max: 250)
        } detail: {
            Group {
                switch appState.selectedSection {
                case .dashboard:
                    DashboardView(appState: appState)
                case .appLauncher:
                    AppLauncherView(appState: appState)
                case .browser:
                    IsolatedBrowserView(appState: appState)
                case .profiles:
                    ProxyProfilesView(appState: appState)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(JingTheme.windowBackground)
        }
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                Button {
                    appState.runSelfCheck()
                } label: {
                    Label("本机自检", systemImage: "stethoscope")
                }
                .help("执行离线安全策略、DoH、STUN、物理网卡与钥匙串自检")

                Button {
                    Task { await appState.runExitAudit() }
                } label: {
                    if appState.isRunningAudit {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("出口核验", systemImage: "checkmark.seal")
                    }
                }
                .disabled(appState.isRunningAudit)
                .help("经物理网卡直连核对 IP123、Cloudflare、DoH 与公网 UDP 一致性")

                Button {
                    appState.showHelpSheet = true
                } label: {
                    Label("安全说明", systemImage: "questionmark.circle")
                }
            }
        }
        .sheet(isPresented: $appState.showAuditSheet) {
            AuditSheetView(
                selfCheck: appState.latestSelfCheck,
                exitAudit: appState.latestExitAudit
            )
        }
        .sheet(isPresented: $appState.showHelpSheet) {
            HelpSheetView()
        }
        .sheet(isPresented: $appState.showProfileEditor) {
            ProxyProfileEditorSheet(
                existing: appState.editingProfile,
                onSave: { name, kind, host, port, user, pass, udp in
                    try appState.saveProfile(
                        existingID: appState.editingProfile?.id,
                        name: name,
                        kind: kind,
                        host: host,
                        port: port,
                        username: user,
                        passwordInput: pass,
                        udpMode: udp
                    )
                }
            )
        }
    }

    private var sidebarHeader: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(JingTheme.headerGradient)
                        .frame(width: 34, height: 34)
                    Image(systemName: "square.grid.2x2.fill")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(JingTheme.mint)
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text("净窗 macOS")
                        .font(.headline)
                    Text("v1.0 · 三合一防泄露")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 14)
        .padding(.top, 14)
        .padding(.bottom, 10)
    }

    private var sidebarFooter: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider()
            HStack(spacing: 6) {
                Circle()
                    .fill(statusDotColor)
                    .frame(width: 8, height: 8)
                Text(appState.menuBarShortStatus)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            if let profile = appState.selectedProfile {
                Text("当前路线：\(profile.name)")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            } else {
                Text("尚未配置住宅代理路线")
                    .font(.caption2)
                    .foregroundStyle(JingTheme.warning)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var statusDotColor: Color {
        switch appState.tunnel.runtimeState.phase {
        case .connected: return JingTheme.accent
        case .tripped, .failed: return JingTheme.danger
        case .connecting, .stopping: return JingTheme.warning
        case .idle:
            return (!appState.launcher.runningSessions.isEmpty || appState.browserEngine.phase == .running)
                ? JingTheme.accent.opacity(0.75)
                : .secondary.opacity(0.5)
        }
    }
}
