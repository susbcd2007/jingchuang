import SwiftUI
import JingCore

struct DashboardView: View {
    @Bindable var appState: AppState

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    heroHeader
                    if let notice = appState.bannerNotice {
                        noticeBanner(notice, isDanger: false) {
                            appState.bannerNotice = nil
                        }
                    }
                    if appState.tunnel.isTripped {
                        killSwitchAlertCard
                    }
                    vpnControlCard
                    if let snapshot = appState.tunnel.runtimeState.snapshot, appState.tunnel.isTunnelActive {
                        liveTelemetryCard(snapshot: snapshot, stats: appState.tunnel.runtimeState.stats)
                    }
                    isolatedBrowserShortcutCard
                    diagnosticActionsCard
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Text("净窗")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(JingTheme.ink)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        appState.showHelpSheet = true
                    } label: {
                        Image(systemName: "questionmark.circle")
                    }
                    .accessibilityLabel("使用说明")
                }
            }
        }
    }

    // MARK: - 顶部品牌与防护态势卡

    private var heroHeader: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text("净窗 iOS")
                            .font(.title2.weight(.bold))
                            .foregroundStyle(.white)
                        Text(AppGroupConfig.buildFlavor == .full ? "1.0 · 二合一" : "1.0 · 轻量版")
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(.white.opacity(0.16))
                            .foregroundStyle(JingTheme.mint)
                            .clipShape(Capsule())
                    }
                    Text("防泄露住宅专线隧道 · 免 VPN 隔离浏览器")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                }
                Spacer()
                statusPill
            }

            Divider().overlay(.white.opacity(0.18))

            HStack(spacing: 10) {
                Image(systemName: appState.selectedProfile == nil ? "exclamationmark.triangle.fill" : "network")
                    .foregroundStyle(JingTheme.mint)
                if let profile = appState.selectedProfile {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("当前选定：\(profile.name)（\(profile.kind.shortBadge)）")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.white)
                            .lineLimit(1)
                        Text("\(profile.endpointSummary) · \(profile.effectiveUdpMode.displayName)")
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.76))
                            .lineLimit(1)
                    }
                } else {
                    Text("尚未配置代理路线，请前往「代理路线」添加住宅 SOCKS5 网关。")
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.9))
                }
                Spacer()
                Button("切换") {
                    appState.selectedTab = .profiles
                }
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(.white.opacity(0.18))
                .foregroundStyle(.white)
                .clipShape(Capsule())
            }
        }
        .padding(18)
        .background(JingTheme.headerGradient)
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }

    private var statusPill: some View {
        let (title, dotColor): (String, Color) = {
            if appState.tunnel.isTripped {
                return ("黑洞熔断", Color.red)
            }
            switch appState.tunnel.systemStatus {
            case .connected: return ("全机防护中", JingTheme.mint)
            case .connecting, .reasserting: return ("核验连接中", Color.yellow)
            case .disconnecting: return ("关闭中", Color.orange)
            default:
                if appState.browserEngine.phase == .running {
                    return ("隔离浏览中", JingTheme.mint)
                }
                return ("空闲待命", Color.white.opacity(0.65))
            }
        }()

        return HStack(spacing: 6) {
            Circle()
                .fill(dotColor)
                .frame(width: 8, height: 8)
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(.black.opacity(0.22))
        .clipShape(Capsule())
    }

    // MARK: - 黑洞熔断告警卡

    private var killSwitchAlertCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "hand.raised.fill")
                    .foregroundStyle(JingTheme.danger)
                Text("已触发严格黑洞熔断（Kill Switch）")
                    .font(.headline)
                    .foregroundStyle(JingTheme.danger)
            }
            Text(appState.tunnel.runtimeState.faultReason ?? "检测到出口漂移或住宅网关中断。")
                .font(.subheadline)
                .foregroundStyle(.primary)
            Text("系统 VPN 仍保持占位并已丢弃全部外部流量，绝不会回退到本机蜂窝网络或 Wi-Fi。排查路线后可手动关闭或重新核验启动。")
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack(spacing: 10) {
                Button(role: .destructive) {
                    appState.tunnel.stopTunnel()
                } label: {
                    Text("关闭隧道并恢复本机网络")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(JingTheme.danger)
            }
        }
        .padding(16)
        .background(JingTheme.dangerSoft)
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(JingTheme.danger.opacity(0.45), lineWidth: 1.5)
        )
    }

    // MARK: - 系统级全机 VPN 控制卡

    private var vpnControlCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("全机防泄露 VPN 隧道")
                        .font(.headline)
                    Text("保护 Claude、Safari 等全部原生 App，强制 DoH + 阻断 IPv6/QUIC + 15 秒漂移黑洞熔断。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            if !appState.tunnel.isSupportedByBuild {
                Label("当前安装为「免 VPN 轻量版」，不含系统隧道扩展；请使用下方「免 VPN 隔离浏览器」或改用 Full 版安装包。", systemImage: "info.circle.fill")
                    .font(.caption)
                    .foregroundStyle(JingTheme.warning)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(JingTheme.warningSoft)
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            } else {
                if let err = appState.tunnel.lastError, !appState.tunnel.isTripped {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(JingTheme.danger)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(JingTheme.dangerSoft)
                        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                HStack(spacing: 12) {
                    if appState.tunnel.isTunnelActive {
                        Button {
                            appState.tunnel.stopTunnel()
                        } label: {
                            Label("停止全机隧道", systemImage: "stop.circle.fill")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 6)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(JingTheme.danger)

                        if !appState.tunnel.isTripped {
                            Button {
                                Task { await appState.tunnel.forceRecheckNow() }
                            } label: {
                                Label("复核", systemImage: "arrow.clockwise")
                                    .font(.subheadline.weight(.semibold))
                                    .padding(.vertical, 6)
                            }
                            .buttonStyle(.bordered)
                        }
                    } else {
                        Button {
                            guard let profile = appState.selectedProfile else {
                                appState.selectedTab = .profiles
                                return
                            }
                            Task { await appState.tunnel.startTunnel(with: profile) }
                        } label: {
                            HStack(spacing: 8) {
                                if appState.tunnel.isBusy {
                                    ProgressView().tint(.white)
                                } else {
                                    Image(systemName: "power")
                                }
                                Text(appState.selectedProfile == nil ? "先添加代理路线" : "核验出口并开启全机隧道")
                            }
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(JingTheme.accent)
                        .disabled(appState.tunnel.isBusy)
                    }
                }
            }
        }
        .jingCard(highlightBorder: appState.tunnel.isTunnelActive && !appState.tunnel.isTripped ? JingTheme.accent : nil)
    }

    // MARK: - 实时出口与遥测卡

    private func liveTelemetryCard(snapshot: ExitSnapshot, stats: TrafficStats) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("已核验住宅出口", systemImage: "checkmark.seal.fill")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(JingTheme.accent)
                Spacer()
                Text("复检于 \(JingTheme.formatTime(snapshot.verifiedAt))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text(snapshot.regionSummary)
                    .font(.subheadline.weight(.semibold))
                Text("出口 IP：\(snapshot.maskedIP) · Cloudflare \(snapshot.cloudflareColo) · \(snapshot.udpEnabled ? (snapshot.udpVerified ? "受控 STUN UDP 一致" : "STUN 核验中") : "UDP 已严格拦截")")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                metricCell(title: "上行 / 下行", value: "\(JingTheme.formatBytes(stats.upBytes)) / \(JingTheme.formatBytes(stats.downBytes))")
                metricCell(title: "加密 DoH 解析", value: "\(max(stats.dohQueryCount, snapshot.dohQueries)) 次")
                metricCell(title: "拦截越界 UDP", value: "\(stats.blockedUdpCount) 包")
                metricCell(title: "STUN 校验响应", value: "\(stats.stunVerifiedReplies) 次")
            }
        }
        .jingCard()
    }

    private func metricCell(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.weight(.semibold))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(uiColor: .tertiarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    // MARK: - 免 VPN 隔离浏览器快捷入口

    private var isolatedBrowserShortcutCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("免 VPN 防漏隔离浏览器")
                        .font(.headline)
                    Text("内置独立无痕 WKWebView + 回环 DoH 中转与时区语言同步，不开系统 VPN 也可独立使用。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            HStack(spacing: 10) {
                Button {
                    appState.selectedTab = .browser
                } label: {
                    Label("进入隔离浏览器", systemImage: "safari.fill")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(JingTheme.ink)

                Button {
                    appState.openBrowserWithURL(ExitAuditRunner.ip123CheckPageURL)
                } label: {
                    Text("打开 IP123")
                        .font(.subheadline.weight(.semibold))
                }
                .buttonStyle(.bordered)
            }
        }
        .jingCard()
    }

    // MARK: - 自检与出口核验

    private var diagnosticActionsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("安全自检与出口核验")
                .font(.headline)
            HStack(spacing: 10) {
                Button {
                    appState.runSelfCheck()
                } label: {
                    Label("本机自检", systemImage: "checklist.checked")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                }
                .buttonStyle(.bordered)

                Button {
                    Task { await appState.runExitAudit() }
                } label: {
                    Label("出口核验", systemImage: "checkmark.shield")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                }
                .buttonStyle(.borderedProminent)
                .tint(JingTheme.accent)
                .disabled(appState.selectedProfile == nil)
            }
        }
        .jingCard()
    }

    private func noticeBanner(_ text: String, isDanger: Bool, onDismiss: @escaping () -> Void) -> some View {
        HStack(spacing: 8) {
            Image(systemName: isDanger ? "exclamationmark.octagon.fill" : "info.circle.fill")
                .foregroundStyle(isDanger ? JingTheme.danger : JingTheme.warning)
            Text(text)
                .font(.caption)
                .foregroundStyle(.primary)
            Spacer()
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(isDanger ? JingTheme.dangerSoft : JingTheme.warningSoft)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}
