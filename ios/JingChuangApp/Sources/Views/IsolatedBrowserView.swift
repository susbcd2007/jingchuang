import SwiftUI
import JingCore

struct IsolatedBrowserView: View {
    @Bindable var appState: AppState
    @State private var urlInput: String = ExitAuditRunner.ip123CheckPageURL
    @State private var bridge = WebViewBridge()

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                sessionStatusStrip
                if appState.browserEngine.isReadyForWebView, let port = appState.browserEngine.relayPort {
                    addressBar
                    if bridge.isLoading {
                        ProgressView(value: max(0.08, bridge.estimatedProgress))
                            .tint(JingTheme.accent)
                    }
                    if let navErr = bridge.lastNavigationError {
                        Text(navErr)
                            .font(.caption)
                            .foregroundStyle(JingTheme.danger)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(JingTheme.dangerSoft)
                    }
                    WebViewContainer(
                        relayPort: port,
                        region: appState.browserEngine.region,
                        syncLocaleAndTimezone: appState.settings.browserSyncLocaleAndTimezone,
                        blockWebRTC: appState.settings.browserBlockWebRTC,
                        initialURL: urlInput,
                        bridge: bridge
                    )
                    .id(appState.browserEngine.sessionID)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    bottomNavBar
                } else {
                    coldStartPanel
                }
            }
            .navigationTitle("隔离浏览器")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if appState.browserEngine.isReadyForWebView {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("销毁会话", role: .destructive) {
                            appState.browserEngine.destroySession()
                            bridge.lastNavigationError = nil
                        }
                        .foregroundStyle(JingTheme.danger)
                    }
                }
            }
            .onAppear {
                handlePendingURLIfNeeded()
            }
            .onChange(of: appState.pendingBrowserURL) { _, _ in
                handlePendingURLIfNeeded()
            }
            .onChange(of: bridge.currentURLString) { _, newValue in
                if !newValue.isEmpty {
                    urlInput = newValue
                }
            }
        }
    }

    private func handlePendingURLIfNeeded() {
        guard let pending = appState.pendingBrowserURL else { return }
        appState.pendingBrowserURL = nil
        urlInput = pending
        if appState.browserEngine.phase == .running {
            bridge.load(urlString: pending)
        } else if let profile = appState.selectedProfile, appState.browserEngine.phase != .starting {
            Task {
                await appState.browserEngine.startSession(with: profile)
            }
        }
    }

    // MARK: - 顶部会话安全条

    private var sessionStatusStrip: some View {
        let engine = appState.browserEngine
        let bg: Color = {
            switch engine.phase {
            case .running: return JingTheme.mintSoft
            case .tripped, .failed: return JingTheme.dangerSoft
            default: return Color(uiColor: .secondarySystemGroupedBackground)
            }
        }()
        let fg: Color = {
            switch engine.phase {
            case .running: return JingTheme.accentDark
            case .tripped, .failed: return JingTheme.danger
            default: return .secondary
            }
        }()

        return HStack(spacing: 8) {
            Image(systemName: engine.phase == .running ? "lock.shield.fill" : (engine.phase == .tripped ? "hand.raised.fill" : "shield"))
                .foregroundStyle(fg)
            Text(engine.statusText)
                .font(.caption.weight(.medium))
                .foregroundStyle(fg)
                .lineLimit(2)
            Spacer()
            if engine.phase == .running {
                Button("WebRTC 测漏") {
                    Task {
                        let rtc = await bridge.runWebRtcProbe()
                        await appState.runExitAudit(webRtcProbeResult: rtc)
                    }
                }
                .font(.caption2.weight(.semibold))
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(.white.opacity(0.8))
                .foregroundStyle(JingTheme.accent)
                .clipShape(Capsule())
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(bg)
    }

    // MARK: - 地址栏与底栏

    private var addressBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "lock.fill")
                    .font(.caption)
                    .foregroundStyle(JingTheme.accent)
                TextField("仅支持 HTTPS 域名（如 claude.ai）", text: $urlInput)
                    .font(.subheadline)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .keyboardType(.URL)
                    .submitLabel(.go)
                    .onSubmit {
                        bridge.load(urlString: urlInput)
                    }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color(uiColor: .tertiarySystemBackground))
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(Color(uiColor: .separator).opacity(0.4), lineWidth: 0.8)
            )

            Button("前往") {
                bridge.load(urlString: urlInput)
            }
            .font(.subheadline.weight(.semibold))
            .buttonStyle(.borderedProminent)
            .tint(JingTheme.accent)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
    }

    private var bottomNavBar: some View {
        HStack {
            Button { bridge.goBack() } label: {
                Image(systemName: "chevron.backward")
                    .frame(width: 40, height: 34)
            }
            .disabled(!bridge.canGoBack)

            Button { bridge.goForward() } label: {
                Image(systemName: "chevron.forward")
                    .frame(width: 40, height: 34)
            }
            .disabled(!bridge.canGoForward)

            Spacer()

            Button("IP123 检测") {
                urlInput = ExitAuditRunner.ip123CheckPageURL
                bridge.load(urlString: ExitAuditRunner.ip123CheckPageURL)
            }
            .font(.caption.weight(.semibold))
            .buttonStyle(.bordered)

            Spacer()

            Button {
                if bridge.isLoading { bridge.stopLoading() } else { bridge.reload() }
            } label: {
                Image(systemName: bridge.isLoading ? "xmark" : "arrow.clockwise")
                    .frame(width: 40, height: 34)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .overlay(alignment: .top) { Divider() }
    }

    // MARK: - 未启动时的引导与隔离选项面板

    private var coldStartPanel: some View {
        ScrollView {
            VStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 10) {
                    Label("免 VPN 无痕防漏隔离窗口", systemImage: "safari.fill")
                        .font(.headline)
                        .foregroundStyle(JingTheme.ink)
                    Text("每次启动均创建全新非持久化无痕容器（关闭即清空 Cookie/缓存），通过 iOS 17 原生代理配置独占绑定至本机回环防漏中转，强制 Cloudflare DoH 并每 15 秒校验出口一致性。")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    if let err = appState.browserEngine.errorMessage {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(JingTheme.danger)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(JingTheme.dangerSoft)
                            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                }
                .jingCard()

                VStack(alignment: .leading, spacing: 12) {
                    Text("起始网址（仅 HTTPS 443）")
                        .font(.subheadline.weight(.semibold))
                    TextField("https://ip123.in/zh/claude-ai/", text: $urlInput)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .keyboardType(.URL)
                    HStack(spacing: 8) {
                        quickChip("IP123 检测页", url: ExitAuditRunner.ip123CheckPageURL)
                        quickChip("Claude", url: "https://claude.ai")
                        quickChip("ChatGPT", url: "https://chatgpt.com")
                    }
                }
                .jingCard()

                VStack(alignment: .leading, spacing: 10) {
                    Text("浏览器防漏选项")
                        .font(.subheadline.weight(.semibold))
                    Toggle("自动同步出口地区时区与首选语言", isOn: Binding(
                        get: { appState.settings.browserSyncLocaleAndTimezone },
                        set: { newVal in
                            var s = appState.settings
                            s.browserSyncLocaleAndTimezone = newVal
                            appState.saveSettings(s)
                        }
                    ))
                    .font(.subheadline)

                    Toggle("严格屏蔽 WebRTC（防免 VPN 模式下本地地址暴露）", isOn: Binding(
                        get: { appState.settings.browserBlockWebRTC },
                        set: { newVal in
                            var s = appState.settings
                            s.browserBlockWebRTC = newVal
                            appState.saveSettings(s)
                        }
                    ))
                    .font(.subheadline)
                }
                .jingCard()

                Button {
                    guard let profile = appState.selectedProfile else {
                        appState.selectedTab = .profiles
                        return
                    }
                    Task { await appState.browserEngine.startSession(with: profile) }
                } label: {
                    HStack(spacing: 8) {
                        if appState.browserEngine.phase == .starting {
                            ProgressView().tint(.white)
                        } else {
                            Image(systemName: "play.circle.fill")
                        }
                        Text(appState.selectedProfile == nil
                             ? "请先添加代理路线"
                             : "核验出口并打开隔离浏览器（\(appState.selectedProfile?.name ?? "")）")
                    }
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }
                .buttonStyle(.borderedProminent)
                .tint(JingTheme.accent)
                .disabled(appState.browserEngine.phase == .starting)
            }
            .padding(16)
        }
        .background(Color(uiColor: .systemGroupedBackground))
    }

    private func quickChip(_ title: String, url: String) -> some View {
        Button(title) {
            urlInput = url
        }
        .font(.caption.weight(.medium))
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(JingTheme.paper)
        .foregroundStyle(JingTheme.accent)
        .clipShape(Capsule())
    }
}
