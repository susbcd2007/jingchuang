import SwiftUI
import JingCore

/// 控制中心：展示全机防泄露隧道开关、物理网卡锁定状态、出口三方核验快照、实时统计与应急恢复入口。
struct DashboardView: View {
    @Bindable var appState: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                heroCard

                if appState.tunnel.runtimeState.phase == .tripped {
                    blackholeAlertCard
                }

                if let msg = appState.recoverBannerMessage {
                    HStack(spacing: 10) {
                        Image(systemName: "wrench.and.screwdriver.fill")
                            .foregroundStyle(JingTheme.accent)
                        Text(msg)
                            .font(.callout)
                        Spacer()
                        Button("关闭") { appState.recoverBannerMessage = nil }
                            .buttonStyle(.borderless)
                    }
                    .jingCard(highlightBorder: JingTheme.accent.opacity(0.4))
                }

                HStack(alignment: .top, spacing: 16) {
                    activeRouteCard
                        .frame(maxWidth: .infinity)
                    physicalNicCard
                        .frame(maxWidth: .infinity)
                }

                if appState.tunnel.isActiveOrTripped || appState.tunnel.runtimeState.snapshot != nil {
                    metricsGrid
                }

                quickModesCard
            }
            .padding(24)
        }
        .navigationTitle("控制中心")
    }

    // MARK: - 顶部主状态卡

    private var heroCard: some View {
        let state = appState.tunnel.runtimeState
        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Image(systemName: heroIcon)
                            .font(.title2)
                            .foregroundStyle(heroAccent)
                        Text(state.phase.displayTitle)
                            .font(.title2.bold())
                            .foregroundStyle(.white)
                    }
                    Text(state.statusMessage)
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.86))
                }
                Spacer()
                if let snap = state.snapshot {
                    VStack(alignment: .trailing, spacing: 3) {
                        Text(snap.maskedIP)
                            .font(.system(.title3, design: .monospaced).bold())
                            .foregroundStyle(JingTheme.mint)
                        Text("Cloudflare \(snap.cloudflareColo) · \(snap.timeZone)")
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.8))
                    }
                }
            }

            if let fault = state.faultReason, state.phase == .failed {
                Text(fault)
                    .font(.callout)
                    .foregroundStyle(.white)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.black.opacity(0.25))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            HStack(spacing: 12) {
                Button {
                    Task { await appState.toggleSystemTunnel() }
                } label: {
                    HStack(spacing: 6) {
                        if appState.tunnel.isBusy {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: appState.tunnel.isActiveOrTripped ? "stop.fill" : "bolt.shield.fill")
                        }
                        Text(primaryButtonTitle)
                            .fontWeight(.semibold)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
                .tint(appState.tunnel.isActiveOrTripped ? JingTheme.danger : JingTheme.accent)
                .disabled(appState.tunnel.isBusy)

                if state.phase == .connected {
                    Button {
                        Task { await appState.tunnel.forceRecheckNow() }
                    } label: {
                        Label("立即复核出口", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .tint(.white)

                    Button {
                        appState.tunnel.enterBlackholeKillSwitch(reason: "用户手动触发黑洞熔断保护。")
                    } label: {
                        Label("手动黑洞熔断", systemImage: "hand.raised.fill")
                    }
                    .buttonStyle(.bordered)
                    .tint(.orange)
                }

                Spacer()

                Button {
                    Task { await appState.runEmergencyNetworkRecovery() }
                } label: {
                    Label("修复系统网络与 DNS", systemImage: "wrench.adjustable")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
                .tint(.white.opacity(0.85))
                .help("如曾发生强制断电或异常退出，可一键清空 pf 锚点与残留路由")
            }
        }
        .padding(20)
        .background(JingTheme.headerGradient)
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var blackholeAlertCard: some View {
        HStack(spacing: 14) {
            Image(systemName: "exclamationmark.octagon.fill")
                .font(.largeTitle)
                .foregroundStyle(JingTheme.danger)
            VStack(alignment: .leading, spacing: 4) {
                Text("已进入内核级黑洞熔断（Kill Switch）")
                    .font(.headline)
                    .foregroundStyle(JingTheme.danger)
                Text(appState.tunnel.runtimeState.faultReason ?? "检测到出口漂移、切网或隧道中断，pf 锚点已阻断全部外网流量，绝未回退本机真实宽带。")
                    .font(.callout)
                    .foregroundStyle(.primary)
            }
            Spacer()
            Button("关闭隧道并恢复网络") {
                Task { await appState.tunnel.stopTunnel() }
            }
            .buttonStyle(.borderedProminent)
            .tint(JingTheme.danger)
            .disabled(appState.tunnel.isBusy)
        }
        .jingCard(highlightBorder: JingTheme.danger)
    }

    // MARK: - 代理路线与物理网卡状态卡

    private var activeRouteCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("当前出口路线", systemImage: "network")
                    .font(.headline)
                Spacer()
                Button("切换 / 管理") {
                    appState.selectedSection = .profiles
                }
                .buttonStyle(.link)
            }

            if let profile = appState.selectedProfile {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(profile.name)
                            .font(.title3.bold())
                        Text(profile.kind.shortBadge)
                            .font(.caption.bold())
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(JingTheme.mintSoft)
                            .foregroundStyle(JingTheme.accentDark)
                            .clipShape(Capsule())
                    }
                    Text("网关：\(profile.endpointSummary) · \(profile.effectiveUdpMode.displayName)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Text("凭据状态：\(profile.hasPassword ? "已由 macOS Keychain 加密保管" : "未配置密码")")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    Text("尚未配置任何住宅代理路线")
                        .font(.callout)
                        .foregroundStyle(JingTheme.warning)
                    Text("净窗不预置任何代理凭据，请先添加你的公网 IPv4 住宅 SOCKS5 网关。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("立即添加路线") {
                        appState.editingProfile = nil
                        appState.showProfileEditor = true
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(JingTheme.accent)
                }
            }
        }
        .jingCard()
    }

    private var physicalNicCard: some View {
        let snap = appState.physicalSnapshot
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("物理网卡锁定（IP_BOUND_IF）", systemImage: "wifi.router")
                    .font(.headline)
                Spacer()
                Button {
                    appState.refreshPhysicalNetwork()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("刷新本机活跃物理网口列表")
            }

            if let primary = snap.primaryInterface {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(primary.displayName)
                            .font(.title3.bold())
                        Text(primary.bsdName)
                            .font(.caption.monospaced())
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(JingTheme.accent.opacity(0.14))
                            .foregroundStyle(JingTheme.accent)
                            .clipShape(Capsule())
                    }
                    Text("本机 IPv4：\(primary.ipv4) · 路由器：\(primary.routerIPv4 ?? "未知")")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Text(
                        appState.workspace.settings.strictSinglePhysicalNIC
                            ? "严格单物理网卡模式（当前在线 \(snap.activeInterfaces.count) 个物理网口）"
                            : "智能锁定主路由网口 · 运行期切网自动熔断（当前在线 \(snap.activeInterfaces.count) 个物理网口）"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            } else {
                Text("未检测到在线物理网卡（已自动排除 utun / awdl / bridge 等虚拟接口）。")
                    .font(.callout)
                    .foregroundStyle(JingTheme.danger)
            }
        }
        .jingCard()
    }

    // MARK: - 实时隧道指标网格

    private var metricsGrid: some View {
        let stats = appState.tunnel.runtimeState.stats
        let utun = appState.tunnel.runtimeState.utunInterfaceName
        return LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12), count: 4), spacing: 12) {
            metricTile(title: "上行 / 下行流量", value: "\(JingTheme.formatBytes(stats.upBytes)) / \(JingTheme.formatBytes(stats.downBytes))", icon: "arrow.up.arrow.down")
            metricTile(title: "Cloudflare DoH 解析", value: "\(stats.dohQueryCount) 次", icon: "lock.shield")
            metricTile(title: "拦截非白名单 UDP", value: "\(stats.blockedUdpCount) 包", icon: "nosign")
            metricTile(title: "虚拟隧道 / STUN", value: "\(utun.isEmpty ? "-" : utun) · STUN \(stats.stunVerifiedReplies)", icon: "point.3.connected.trianglepath.dotted")
        }
    }

    private func metricTile(title: String, value: String, icon: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: icon)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(.headline, design: .monospaced))
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .jingCard()
    }

    // MARK: - 三合一防泄露能力快捷入口

    private var quickModesCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("三合一防泄露工作模式")
                .font(.headline)

            HStack(spacing: 14) {
                modeEntryCard(
                    title: "桌面应用隔离启动器",
                    badge: "免管理员密码 · CDP 时区对齐",
                    detail: "一键拉起独立无痕 Chrome / Edge 或 Claude / Codex / Antigravity；开启全机隧道后自动升级为内核零泄露叠加模式。",
                    actionLabel: "进入启动器"
                ) {
                    appState.selectedSection = .appLauncher
                }

                modeEntryCard(
                    title: "内置无痕隔离浏览器",
                    badge: "零弹窗 · WKWebView 独占代理",
                    detail: "基于 macOS 14 原生 nonPersistent 无痕存储与 proxyConfigurations，页面最早期注入时区并屏蔽 WebRTC，关闭即销毁痕迹。",
                    actionLabel: "打开内置浏览器"
                ) {
                    appState.selectedSection = .browser
                }
            }
        }
        .jingCard()
    }

    private func modeEntryCard(
        title: String,
        badge: String,
        detail: String,
        actionLabel: String,
        action: @escaping () -> Void
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.headline)
            Text(badge)
                .font(.caption)
                .foregroundStyle(JingTheme.accent)
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            Button(actionLabel, action: action)
                .buttonStyle(.bordered)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(JingTheme.windowBackground.opacity(0.6))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var heroIcon: String {
        switch appState.tunnel.runtimeState.phase {
        case .connected: return "checkmark.shield.fill"
        case .tripped, .failed: return "exclamationmark.shield.fill"
        case .connecting, .stopping: return "arrow.triangle.2.circlepath"
        case .idle: return "shield.lefthalf.filled"
        }
    }

    private var heroAccent: Color {
        switch appState.tunnel.runtimeState.phase {
        case .connected: return JingTheme.mint
        case .tripped, .failed: return Color.orange
        default: return .white
        }
    }

    private var primaryButtonTitle: String {
        switch appState.tunnel.runtimeState.phase {
        case .idle, .failed: return "核验出口并开启全机隧道"
        case .connecting: return "正在核验与挂载…"
        case .connected: return "关闭全机隧道"
        case .tripped: return "解除黑洞并关闭隧道"
        case .stopping: return "正在还原网络…"
        }
    }
}
