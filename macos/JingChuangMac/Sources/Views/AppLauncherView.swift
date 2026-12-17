import SwiftUI
import AppKit
import UniformTypeIdentifiers
import JingCore

/// 桌面应用隔离启动器界面：支持一键隔离启动 Chrome / Edge / Claude / Codex / Antigravity / ChatGPT / curl 与自定义 `.app`。
struct AppLauncherView: View {
    @Bindable var appState: AppState
    @State private var startURLText: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                modeBanner

                urlAndToolbarCard

                if let err = appState.launcher.lastError {
                    HStack(spacing: 10) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(JingTheme.danger)
                        Text(err)
                            .font(.callout)
                        Spacer()
                    }
                    .jingCard(highlightBorder: JingTheme.danger)
                }

                if !appState.launcher.runningSessions.isEmpty {
                    runningSessionsCard
                }

                appGridSection

                if let curlOut = appState.launcher.lastCurlOutput {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Label("系统 curl 单次 HTTPS 隔离探测输出", systemImage: "terminal")
                                .font(.headline)
                            Spacer()
                        }
                        Text(curlOut)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(10)
                            .background(Color.black.opacity(0.06))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .jingCard()
                }
            }
            .padding(24)
        }
        .navigationTitle("桌面应用隔离启动器")
        .onAppear {
            if startURLText.isEmpty {
                startURLText = appState.workspace.settings.defaultAuditURL
            }
            appState.launcher.refreshInstalledApps()
        }
    }

    private var modeBanner: some View {
        let tunnelOn = appState.tunnel.isProtectedConnected
        return HStack(spacing: 12) {
            Image(systemName: tunnelOn ? "checkmark.shield.fill" : "shield.lefthalf.filled")
                .font(.title2)
                .foregroundStyle(tunnelOn ? JingTheme.accent : JingTheme.warning)
            VStack(alignment: .leading, spacing: 3) {
                Text(tunnelOn ? "叠加模式：全机内核隧道 + 独立无痕 / CDP 时区对齐" : "独立模式：免管理员密码启动（应用层代理约束 + 15 秒漂移杀进程）")
                    .font(.headline)
                Text(
                    tunnelOn
                        ? "当前全机 utun + pf 防泄露已生效，在此启动 Chrome / Edge 将自动附带全新临时无痕 Profile 与匿名管道 CDP 时区语言同步。"
                        : "当前未开启全机隧道；Chrome / Edge 将通过 --host-resolver-rules + 禁 QUIC + CDP 时区对齐隔离启动。若需内核级绝对防漏，请先在控制中心开启全机隧道。"
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .jingCard(highlightBorder: tunnelOn ? JingTheme.accent.opacity(0.5) : JingTheme.warning.opacity(0.4))
    }

    private var urlAndToolbarCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Label("浏览器 / curl 初始访问网址", systemImage: "link")
                    .font(.subheadline.bold())
                TextField("https://ip123.in/zh/claude-ai/", text: $startURLText)
                    .textFieldStyle(.roundedBorder)
                Button("刷新扫描") {
                    appState.launcher.refreshInstalledApps()
                }
                Button("添加自定义 .app…") {
                    pickCustomApplication()
                }
                .buttonStyle(.bordered)
            }

            HStack(spacing: 8) {
                Text("快捷地址：")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ForEach([
                    ("IP123 检测", "https://ip123.in/zh/claude-ai/"),
                    ("WebRTC 测漏", "https://browserleaks.com/webrtc"),
                    ("Claude", "https://claude.ai"),
                    ("ChatGPT", "https://chatgpt.com")
                ], id: \.0) { label, url in
                    Button(label) { startURLText = url }
                        .buttonStyle(.borderless)
                        .font(.caption)
                        .foregroundStyle(JingTheme.accent)
                }
                Spacer()
                if !appState.launcher.lastStatusMessage.isEmpty {
                    Text(appState.launcher.lastStatusMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .jingCard()
    }

    private var runningSessionsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("运行中的隔离会话（\(appState.launcher.runningSessions.count)）", systemImage: "bolt.circle.fill")
                    .font(.headline)
                    .foregroundStyle(JingTheme.accent)
                Spacer()
                Button("全部终止") {
                    appState.launcher.terminateAllSessions()
                }
                .buttonStyle(.bordered)
                .tint(JingTheme.danger)
            }

            ForEach(appState.launcher.runningSessions) { session in
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text(session.appName)
                                .font(.subheadline.bold())
                            Text("PID \(session.pid)")
                                .font(.caption2.monospaced())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Color.secondary.opacity(0.15))
                                .clipShape(Capsule())
                            Text(session.viaSystemTunnel ? "全机隧道叠加" : "独立回环中转")
                                .font(.caption2)
                                .foregroundStyle(JingTheme.accent)
                        }
                        Text("\(session.regionSummary) · 启动于 \(JingTheme.formatTime(session.startedAt))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("终止并清理") {
                        appState.launcher.terminateSession(id: session.id)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .tint(JingTheme.danger)
                }
                .padding(10)
                .background(JingTheme.windowBackground.opacity(0.65))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
        }
        .jingCard(highlightBorder: JingTheme.accent.opacity(0.45))
    }

    private var appGridSection: some View {
        let columns = [GridItem(.adaptive(minimum: 270, maximum: 420), spacing: 14)]
        return LazyVGrid(columns: columns, spacing: 14) {
            ForEach(appState.launcher.discoveredApps) { app in
                appCard(app)
            }
        }
    }

    private func appCard(_ app: DesktopAppDescriptor) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(app.displayName)
                            .font(.headline)
                        if app.kind.supportsChromiumCDP {
                            Text("CDP 时区对齐")
                                .font(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(JingTheme.mintSoft)
                                .foregroundStyle(JingTheme.accentDark)
                                .clipShape(Capsule())
                        }
                    }
                    Text(app.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                if let customID = app.customAppID {
                    Button {
                        appState.removeCustomApp(id: customID)
                    } label: {
                        Image(systemName: "trash")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                    .help("移除此自定义应用")
                }
            }

            HStack {
                if app.installed {
                    Label("已安装", systemImage: "checkmark.circle.fill")
                        .font(.caption)
                        .foregroundStyle(JingTheme.accent)
                } else {
                    Label("未检测到", systemImage: "minus.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task {
                        await appState.launchDesktopApp(app, startURLText: startURLText)
                    }
                } label: {
                    if appState.launcher.isLaunching {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(app.kind == .curl ? "执行单次探测" : "隔离启动")
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(JingTheme.accent)
                .controlSize(.small)
                .disabled(!app.installed || appState.launcher.isLaunching)
            }
        }
        .jingCard()
    }

    private func pickCustomApplication() {
        let panel = NSOpenPanel()
        panel.title = "选择要加入净窗隔离启动器的 macOS 应用（.app）"
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")

        guard panel.runModal() == .OK, let url = panel.url else { return }
        let name = url.deletingPathExtension().lastPathComponent
        // 检测是否包含 Electron / Chromium 框架以自动决定是否附带 Chromium 代理参数
        let frameworksDir = url.appendingPathComponent("Contents/Frameworks")
        let isChromium = FileManager.default.fileExists(atPath: frameworksDir.appendingPathComponent("Electron Framework.framework").path)
            || FileManager.default.fileExists(atPath: frameworksDir.appendingPathComponent("Chromium Embedded Framework.framework").path)
        appState.addCustomApp(displayName: name, bundlePath: url.path, isChromiumBased: isChromium)
    }
}
