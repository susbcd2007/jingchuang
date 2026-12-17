import Foundation
import Observation
import JingCore

enum AppTab: Hashable {
    case dashboard
    case browser
    case profiles
}

/// 净窗 iOS 全局应用状态中枢。
@MainActor
@Observable
final class AppState {
    let store: ProfileStore
    let tunnel: TunnelController
    let browserEngine: IsolatedBrowserEngine

    var selectedTab: AppTab = .dashboard
    var profiles: [ProxyProfile] = []
    var selectedProfileID: UUID?
    var settings: AppSettings = AppSettings()

    // 浏览器待打开的目标网址（便于从控制中心一键跳转到 IP123 检测页）
    var pendingBrowserURL: String?

    // 本机自检与出口核验弹窗状态
    var isRunningSelfCheck = false
    var selfCheckReport: SelfCheckReport?
    var isRunningExitAudit = false
    var exitAuditReport: ExitAuditReport?
    var showAuditSheet = false
    var showHelpSheet = false
    var auditSheetMode: AuditSheetMode = .selfCheck
    var bannerNotice: String?

    enum AuditSheetMode {
        case selfCheck
        case exitAudit
    }

    init() {
        let keychain = KeychainStore(accessGroup: AppGroupConfig.keychainAccessGroup)
        let profileStore = ProfileStore(credentials: keychain)
        self.store = profileStore
        self.tunnel = TunnelController(store: profileStore)
        self.browserEngine = IsolatedBrowserEngine(store: profileStore)
        reloadWorkspace()
    }

    var selectedProfile: ProxyProfile? {
        if let id = selectedProfileID, let match = profiles.first(where: { $0.id == id }) {
            return match
        }
        return profiles.first
    }

    func onLaunch() async {
        reloadWorkspace()
        await tunnel.refreshManager()
    }

    func reloadWorkspace() {
        let ws = store.loadWorkspace()
        profiles = ws.profiles
        selectedProfileID = ws.selectedProfileID ?? ws.profiles.first?.id
        settings = ws.settings
    }

    func selectProfile(_ id: UUID) {
        if tunnel.isTunnelActive {
            bannerNotice = "请先停止全机隧道后再切换代理路线。"
            return
        }
        do {
            try store.selectProfile(id: id)
            reloadWorkspace()
            bannerNotice = nil
        } catch {
            bannerNotice = error.localizedDescription
        }
    }

    func upsertProfile(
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

    func deleteProfile(_ id: UUID) {
        if tunnel.isTunnelActive && tunnel.runtimeState.profileID == id {
            bannerNotice = "该路线正在隧道运行中，请先停止隧道后再删除。"
            return
        }
        do {
            try store.deleteProfile(id: id)
            reloadWorkspace()
        } catch {
            bannerNotice = error.localizedDescription
        }
    }

    func saveSettings(_ updated: AppSettings) {
        settings = updated
        try? store.updateSettings(updated)
    }

    func runSelfCheck() {
        isRunningSelfCheck = true
        auditSheetMode = .selfCheck
        showAuditSheet = true
        let report = SelfCheckRunner.run(
            credentials: KeychainStore(accessGroup: AppGroupConfig.keychainAccessGroup)
        )
        selfCheckReport = report
        isRunningSelfCheck = false
    }

    func runExitAudit(webRtcProbeResult: String? = nil) async {
        guard let profile = selectedProfile else {
            bannerNotice = "请先在「代理路线」中添加至少一条住宅 SOCKS5 或代理配置。"
            return
        }
        isRunningExitAudit = true
        exitAuditReport = nil
        auditSheetMode = .exitAudit
        showAuditSheet = true
        defer { isRunningExitAudit = false }

        do {
            let credentials = try store.loadCredentials(for: profile.id)
            let hostToResolve = profile.host
            let gatewayIPv4 = try await Task.detached(priority: .userInitiated) {
                try RawTcpStream.preResolveProxyGatewayIPv4(hostToResolve)
            }.value
            let target = try ResolvedProxyTarget(
                profile: profile,
                resolvedIPv4: gatewayIPv4,
                credentials: credentials
            )
            let report = await ExitAuditRunner.runLiveAudit(
                target: target,
                webRtcProbeResult: webRtcProbeResult
            )
            exitAuditReport = report
        } catch {
            exitAuditReport = ExitAuditReport(
                profileName: profile.name,
                snapshot: nil,
                items: [
                    AuditCheckItem(title: "核验初始化失败", passed: false, detail: error.localizedDescription)
                ],
                summaryTitle: "出口核验未完成",
                summaryDetail: error.localizedDescription,
                hasWarning: true
            )
        }
    }

    func openBrowserWithURL(_ urlText: String) {
        pendingBrowserURL = urlText
        selectedTab = .browser
    }
}
