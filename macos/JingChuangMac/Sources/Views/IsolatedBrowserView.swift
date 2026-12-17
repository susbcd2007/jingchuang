import SwiftUI
import JingCore

/// 免提权内置无痕隔离浏览器主界面（基于 macOS 14+ `WKWebsiteDataStore.proxyConfigurations`）。
struct IsolatedBrowserView: View {
    @Bindable var appState: AppState
    @State private var addressInput: String = ""

    var body: some View {
        VStack(spacing: 0) {
            browserTopBar

            Divider()

            if appState.browserEngine.isReadyForWebView, let port = appState.browserEngine.relayPort {
                if appState.browserEngine.phase == .tripped {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.octagon.fill")
                            .foregroundStyle(JingTheme.danger)
                        Text(appState.browserEngine.errorMessage ?? "出口漂移或切网已触发熔断，网页流量已阻断。")
                            .font(.callout)
                        Spacer()
                        Button("销毁并重新核验") {
                            Task { await appState.startIsolatedBrowser() }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(JingTheme.danger)
                    }
                    .padding(10)
                    .background(JingTheme.dangerSoft)
                }

                if let navErr = appState.webBridge.lastNavigationError {
                    HStack {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(JingTheme.warning)
                        Text(navErr)
                            .font(.caption)
                        Spacer()
                        Button("关闭") { appState.webBridge.lastNavigationError = nil }
                            .buttonStyle(.borderless)
                            .font(.caption)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(JingTheme.warningSoft)
                }

                WebViewContainer(
                    relayPort: port,
                    region: appState.browserEngine.region,
                    syncLocaleAndTimezone: appState.workspace.settings.browserSyncLocaleAndTimezone,
                    blockWebRTC: appState.workspace.settings.browserBlockWebRTC,
                    initialURL: addressInput.isEmpty ? appState.workspace.settings.defaultAuditURL : addressInput,
                    bridge: appState.webBridge
                )
                .id(appState.browserEngine.sessionID)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                emptyBrowserPlaceholder
            }
        }
        .navigationTitle("内置无痕隔离浏览器")
        .onAppear {
            if addressInput.isEmpty {
                addressInput = appState.workspace.settings.defaultAuditURL
            }
        }
        .onChange(of: appState.webBridge.currentURLString) { _, newValue in
            if !newValue.isEmpty {
                addressInput = newValue
            }
        }
    }

    private var browserTopBar: some View {
        VStack(spacing: 8) {
            HStack(spacing: 8) {
                Button { appState.webBridge.goBack() } label: {
                    Image(systemName: "chevron.left")
                }
                .disabled(!appState.webBridge.canGoBack)

                Button { appState.webBridge.goForward() } label: {
                    Image(systemName: "chevron.right")
                }
                .disabled(!appState.webBridge.canGoForward)

                Button {
                    if appState.webBridge.isLoading {
                        appState.webBridge.stopLoading()
                    } else {
                        appState.webBridge.reload()
                    }
                } label: {
                    Image(systemName: appState.webBridge.isLoading ? "xmark" : "arrow.clockwise")
                }
                .disabled(!appState.browserEngine.isReadyForWebView)

                TextField("仅支持 HTTPS 443 公网域名（例如 https://claude.ai）", text: $addressInput)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        if appState.browserEngine.isReadyForWebView {
                            appState.webBridge.load(urlString: addressInput)
                        } else {
                            Task { await appState.startIsolatedBrowser() }
                        }
                    }

                if appState.browserEngine.isReadyForWebView {
                    Button("前往") {
                        appState.webBridge.load(urlString: addressInput)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(JingTheme.accent)

                    Button("WebRTC 测漏") {
                        Task { await appState.runExitAudit(includeWebRtcProbe: true) }
                    }
                    .buttonStyle(.bordered)

                    Button("销毁会话") {
                        appState.browserEngine.destroySession()
                    }
                    .buttonStyle(.bordered)
                    .tint(JingTheme.danger)
                } else {
                    Button {
                        Task { await appState.startIsolatedBrowser() }
                    } label: {
                        if appState.browserEngine.phase == .starting {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("核验并启动无痕会话")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(JingTheme.accent)
                    .disabled(appState.browserEngine.phase == .starting)
                }
            }

            HStack(spacing: 10) {
                if let snap = appState.browserEngine.snapshot {
                    Label("\(snap.maskedIP) · \(snap.regionSummary)", systemImage: "checkmark.shield.fill")
                        .font(.caption)
                        .foregroundStyle(JingTheme.accent)
                } else {
                    Text(appState.browserEngine.statusText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                ForEach([
                    ("IP123", "https://ip123.in/zh/claude-ai/"),
                    ("WebRTC 测漏", "https://browserleaks.com/webrtc"),
                    ("Claude", "https://claude.ai"),
                    ("ChatGPT", "https://chatgpt.com")
                ], id: \.0) { label, url in
                    Button(label) {
                        addressInput = url
                        if appState.browserEngine.isReadyForWebView {
                            appState.webBridge.load(urlString: url)
                        }
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                    .foregroundStyle(JingTheme.accent)
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(JingTheme.cardBackground)
    }

    private var emptyBrowserPlaceholder: some View {
        VStack(spacing: 16) {
            Image(systemName: "safari.fill")
                .font(.system(size: 52))
                .foregroundStyle(JingTheme.accent)

            Text("免管理员密码 · 内置无痕隔离浏览器")
                .font(.title2.bold())

            Text("无需开启全机隧道或输入管理员密码。启动前自动绑定物理网卡并完成 IP123 + Cloudflare 核验，所有流量独占经本机回环中转与 Cloudflare DoH 出站，页面最早期同步出口时区/语言并默认禁用 WebRTC，销毁会话即彻底清空 Cookie 与缓存。")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 540)

            if let err = appState.browserEngine.errorMessage {
                Text(err)
                    .font(.callout)
                    .foregroundStyle(JingTheme.danger)
                    .padding(10)
                    .background(JingTheme.dangerSoft)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .frame(maxWidth: 520)
            }

            Button {
                Task { await appState.startIsolatedBrowser() }
            } label: {
                HStack(spacing: 6) {
                    if appState.browserEngine.phase == .starting {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "play.fill")
                    }
                    Text(appState.browserEngine.phase == .starting ? "正在核验出口…" : "核验出口并启动无痕会话")
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .tint(JingTheme.accent)
            .disabled(appState.browserEngine.phase == .starting)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }
}
