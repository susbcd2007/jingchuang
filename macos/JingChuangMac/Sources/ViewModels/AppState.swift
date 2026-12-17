import Foundation
import AppKit
import Observation
import JingCore

/// 主窗口侧边栏导航项。
enum SidebarSection: String, CaseIterable, Identifiable {
    case dashboard
    case appLauncher
    case browser
    case profiles

    var id: String { rawValue }

    var title: String {
        switch self {
        case .dashboard: return "控制中心"
        case .appLauncher: return "应用启动器"
        case .browser: return "隔离浏览器"
        case .profiles: return "代理与设置"
        }
    }

    var systemImage: String {
        switch self {
        case .dashboard: return "shield.lefthalf.filled"
        case .appLauncher: return "square.grid.2x2"
        case .browser: return "safari"
        case .profiles: return "slider.horizontal.3"
        }
    }
}

/// 净窗 macOS 主应用统一状态机（协调全机隧道、外部应用隔离启动器、内置无痕浏览器与多组代理路线）。
@MainActor
@Observable
final class AppState {
    let store: ProfileStore
    let tunnel: TunnelController
    let launcher: DesktopAppLauncher
    let browserEngine: IsolatedBrowserEngine
    let webBridge = WebViewBridge()

    var selectedSection: SidebarSection = .dashboard
    var workspace: StoredWorkspace
    var physicalSnapshot: PhysicalNetworkSnapshot

    var isRunningAudit = false
    var latestSelfCheck: SelfCheckReport?
    var latestExitAudit: ExitAuditReport?
    var showAuditSheet = false
    var showHelpSheet = false
    var showProfileEditor = false
    var editingProfile: ProxyProfile?
    var recoverBannerMessage: String?

    private let netMonitor = PhysicalNetworkMonitor()

    init() {
        let store = ProfileStore(
            directoryURL: AppGroupConfig.appSupportDirectoryURL(),
            credentials: KeychainStore()
        )
        self.store = store
        self.tunnel = TunnelController(store: store)
        self.launcher = DesktopAppLauncher(store: store)
        self.browserEngine = IsolatedBrowserEngine(store: store)
        self.workspace = store.loadWorkspace()
        self.physicalSnapshot = PhysicalNetworkMonitor().captureSnapshot()
    }

    var selectedProfile: ProxyProfile? {
        if let id = workspace.selectedProfileID,
           let match = workspace.profiles.first(where: { $0.id == id }) {
            return match
        }
        return workspace.profiles.first
    }

    var menuBarIconName: String {
        switch tunnel.runtimeState.phase {
        case .connected:
            return "checkmark.shield.fill"
        case .tripped:
            return "exclamationmark.shield.fill"
        case .connecting, .stopping:
            return "arrow.triangle.2.circlepath.circle.fill"
        default:
            if !launcher.runningSessions.isEmpty || browserEngine.phase == .running {
                return "shield.lefthalf.filled"
            }
            return "shield"
        }
    }

    var menuBarShortStatus: String {
        switch tunnel.runtimeState.phase {
        case .connected:
            if let snap = tunnel.runtimeState.snapshot {
                return "全机防护 · \(snap.countryCode) \(snap.maskedIP)"
            }
            return "全机防护运行中"
        case .tripped:
            return "黑洞熔断已触发"
        case .connecting:
            return "正在核验出口…"
        default:
            if !launcher.runningSessions.isEmpty {
                return "已隔离 \(launcher.runningSessions.count) 个应用"
            }
            if browserEngine.phase == .running {
                return "内置隔离浏览器运行中"
            }
            return "待机"
        }
    }

    func reloadWorkspace() {
        workspace = store.loadWorkspace()
        launcher.refreshInstalledApps()
        refreshPhysicalNetwork()
    }

    func refreshPhysicalNetwork() {
        physicalSnapshot = netMonitor.captureSnapshot()
    }

    func selectProfile(_ profile: ProxyProfile) {
        do {
            try store.selectProfile(id: profile.id)
            reloadWorkspace()
        } catch {
            // 忽略异常
        }
    }

    func deleteProfile(_ profile: ProxyProfile) {
        do {
            try store.deleteProfile(id: profile.id)
            reloadWorkspace()
        } catch {
            // 忽略异常
        }
    }

    func saveProfile(
        existingID: UUID?,
        name: String,
        kind: ProxyKind,
        host: String,
        port: UInt16,
        username: String,
        passwordInput: String,
        udpMode: UdpPolicyMode
    ) throws {
        _ = try store.upsertProfile(
            existingID: existingID,
            name: name,
            kind: kind,
            host: host,
            port: port,
            username: username,
            passwordInput: passwordInput,
            udpMode: udpMode
        )
        reloadWorkspace()
    }

    func updateSettings(_ mutate: (inout AppSettings) -> Void) {
        var next = workspace.settings
        mutate(&next)
        try? store.updateSettings(next)
        reloadWorkspace()
    }

    func addCustomApp(displayName: String, bundlePath: String, isChromiumBased: Bool) {
        let app = CustomDesktopApp(displayName: displayName, bundlePath: bundlePath, isChromiumBased: isChromiumBased)
        try? store.addCustomApp(app)
        reloadWorkspace()
    }

    func removeCustomApp(id: UUID) {
        try? store.removeCustomApp(id: id)
        reloadWorkspace()
    }

    // MARK: - 全机隧道控制

    func toggleSystemTunnel() async {
        if tunnel.isActiveOrTripped {
            await tunnel.stopTunnel()
            refreshPhysicalNetwork()
            return
        }
        guard let profile = selectedProfile else {
            editingProfile = nil
            showProfileEditor = true
            return
        }
        await tunnel.startTunnel(
            profile: profile,
            strictSingleNIC: workspace.settings.strictSinglePhysicalNIC
        )
        refreshPhysicalNetwork()
    }

    func emergencyStopAll() async {
        launcher.terminateAllSessions()
        browserEngine.destroySession()
        if tunnel.isActiveOrTripped {
            await tunnel.stopTunnel()
        }
        refreshPhysicalNetwork()
    }

    func runEmergencyNetworkRecovery() async {
        recoverBannerMessage = "正在请求管理员权限以清理 pf 锚点、分流路由并刷新 DNS 缓存…"
        let result = await tunnel.emergencyRecoverSystemNetwork()
        recoverBannerMessage = result
        refreshPhysicalNetwork()
    }

    // MARK: - 桌面应用启动器

    func launchDesktopApp(_ app: DesktopAppDescriptor, startURLText: String) async {
        guard let profile = selectedProfile else {
            editingProfile = nil
            showProfileEditor = true
            return
        }
        let activeTunnelRegion = tunnel.isProtectedConnected ? tunnel.activeRegion : nil
        await launcher.launch(
            app: app,
            profile: profile,
            startURLText: startURLText,
            settings: workspace.settings,
            activeTunnelRegion: activeTunnelRegion
        )
    }

    // MARK: - 内置隔离浏览器

    func startIsolatedBrowser() async {
        guard let profile = selectedProfile else {
            editingProfile = nil
            showProfileEditor = true
            return
        }
        await browserEngine.startSession(
            with: profile,
            strictSingleNIC: workspace.settings.strictSinglePhysicalNIC
        )
    }

    // MARK: - 本机自检与出口核验

    func runSelfCheck() {
        refreshPhysicalNetwork()
        latestSelfCheck = SelfCheckRunner.run(
            credentials: KeychainStore(),
            strictSingleNIC: workspace.settings.strictSinglePhysicalNIC
        )
        latestExitAudit = nil
        showAuditSheet = true
    }

    func runExitAudit(includeWebRtcProbe: Bool = false) async {
        guard let profile = selectedProfile else {
            editingProfile = nil
            showProfileEditor = true
            return
        }
        guard !isRunningAudit else { return }
        isRunningAudit = true
        defer { isRunningAudit = false }

        do {
            let creds = try store.loadCredentials(for: profile.id)
            let proxyHost = profile.host
            let gatewayIP = try await Task.detached(priority: .userInitiated) {
                try RawTcpStream.preResolveProxyGatewayIPv4(proxyHost)
            }.value
            let target = try ResolvedProxyTarget(profile: profile, resolvedIPv4: gatewayIP, credentials: creds)
            let rtcRecord = includeWebRtcProbe ? await webBridge.runWebRtcProbe() : nil
            let report = await ExitAuditRunner.runLiveAudit(
                target: target,
                strictSingleNIC: workspace.settings.strictSinglePhysicalNIC,
                webRtcProbeResult: rtcRecord
            )
            latestExitAudit = report
            latestSelfCheck = nil
            showAuditSheet = true
        } catch {
            latestExitAudit = ExitAuditReport(
                profileName: profile.name,
                physicalInterfaceSummary: physicalSnapshot.primaryInterface?.summaryText ?? "未检测",
                snapshot: nil,
                items: [AuditCheckItem(title: "配置校验", passed: false, detail: error.localizedDescription)],
                summaryTitle: "无法启动出口核验",
                summaryDetail: error.localizedDescription,
                hasWarning: true
            )
            latestSelfCheck = nil
            showAuditSheet = true
        }
    }

    /// 退出前同步清理全部子进程、无痕目录与全机隧道。
    func cleanupOnApplicationTerminate() {
        launcher.terminateAllSessions()
        browserEngine.destroySession()
        tunnel.shutdownSynchronouslyOnQuit()
    }
}
