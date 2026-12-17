import Foundation
import Observation
import JingCore

/// 免 VPN 隔离浏览器会话引擎：
/// 在主 App 进程内启动独立的 `LocalRelayServer`（HTTP CONNECT 严格 443 模式）+ `SecureDnsClient` + `ExitRouteMonitor`（15 秒熔断），
/// 供 iOS 17+ `WKWebsiteDataStore.proxyConfigurations` 独占绑定；无需开启系统 VPN 即可实现无痕隔离浏览、地区时区同步与出口核验。
@MainActor
@Observable
final class IsolatedBrowserEngine {
    enum Phase: Equatable {
        case idle
        case starting
        case running
        case tripped
        case failed
    }

    private(set) var phase: Phase = .idle
    private(set) var sessionID = UUID()
    private(set) var relayPort: UInt16?
    private(set) var activeProfileName: String = ""
    private(set) var region: BrowserRegion?
    private(set) var snapshot: ExitSnapshot?
    private(set) var statusText: String = "未启动隔离浏览器会话"
    private(set) var errorMessage: String?

    private let store: ProfileStore
    private var relay: LocalRelayServer?
    private var monitor: ExitRouteMonitor?
    private var stunRelay: StunUdpRelay?
    private var activeTask: Task<Void, Never>?

    init(store: ProfileStore) {
        self.store = store
    }

    var isReadyForWebView: Bool {
        (phase == .running || phase == .tripped) && relayPort != nil
    }

    /// 启动一轮全新无痕隔离浏览器会话（强制完成启动前 IP123 + Cloudflare 核验）。
    func startSession(with profile: ProxyProfile) async {
        destroySession()
        phase = .starting
        errorMessage = nil
        activeProfileName = profile.name
        statusText = "正在经「\(profile.name)」核验出口并建立回环防漏中转…"

        let task = Task { @MainActor [weak self] in
            guard let self = self else { return }
            await self.runStartSession(with: profile)
        }
        activeTask = task
        await task.value
        if activeTask == task {
            activeTask = nil
        }
    }

    private func runStartSession(with profile: ProxyProfile) async {
        var openedStun: StunUdpRelay?
        var openedRelay: LocalRelayServer?
        var openedMonitor: ExitRouteMonitor?
        do {
            let credentials = try store.loadCredentials(for: profile.id)
            let hostToResolve = profile.host
            let gatewayIPv4 = try await Task.detached(priority: .userInitiated) {
                try RawTcpStream.preResolveProxyGatewayIPv4(hostToResolve)
            }.value
            try Task.checkCancellation()

            let target = try ResolvedProxyTarget(
                profile: profile,
                resolvedIPv4: gatewayIPv4,
                credentials: credentials
            )
            let dialer = UpstreamDialer(target: target)
            let dns = SecureDnsClient(dialer: dialer)

            // 浏览器免 VPN 模式默认以 TCP + DoH 核验为主；若路线开启受控 STUN 且网关支持，同时校验公网 UDP 一致性
            if profile.effectiveUdpMode == .residentialStun {
                openedStun = try? await StunUdpRelay.start(dialer: dialer)
                try Task.checkCancellation()
            }

            let exitMonitor = try await ExitRouteMonitor.openLive(
                dialer: dialer,
                dns: dns,
                stunRelay: openedStun
            )
            openedMonitor = exitMonitor
            try Task.checkCancellation()

            let snap = await exitMonitor.currentSnapshot()
            try Task.checkCancellation()

            let localRelay = LocalRelayServer(
                mode: .browserStrict,
                dialer: dialer,
                dns: dns,
                monitor: exitMonitor,
                stunRelay: openedStun,
                udpMode: .blockAll
            )
            openedRelay = localRelay
            let port = try await localRelay.start()
            try Task.checkCancellation()

            self.stunRelay = openedStun
            self.monitor = exitMonitor
            self.relay = localRelay
            self.relayPort = port
            self.region = exitMonitor.region
            self.snapshot = snap
            self.sessionID = UUID()
            self.phase = .running
            self.statusText = "隔离会话运行中 · \(snap.regionSummary)"

            exitMonitor.startWatchdog(
                intervalSeconds: ExitRouteMonitor.recheckIntervalSeconds,
                onHeartbeat: { [weak self] freshSnap in
                    Task { @MainActor in
                        guard let self = self, self.phase == .running else { return }
                        self.snapshot = freshSnap
                        self.statusText = "隔离会话运行中 · \(freshSnap.regionSummary)"
                    }
                },
                onTrip: { [weak self] reason in
                    Task { @MainActor in
                        self?.handleTrip(reason: reason)
                    }
                }
            )
        } catch {
            openedMonitor?.stopWatchdog()
            openedRelay?.stop()
            openedStun?.stop()
            if Task.isCancelled || (error is CancellationError) || ((error as? JingError) == .cancelled) {
                return
            }
            destroySession()
            self.phase = .failed
            self.errorMessage = error.localizedDescription
            self.statusText = "隔离会话启动失败"
        }
    }

    /// 彻底销毁当前无痕会话：停止本地防漏中转、关闭全部 TCP 隧道、重置 sessionID 促使 WKWebView 丢弃非持久化数据存储。
    func destroySession() {
        activeTask?.cancel()
        activeTask = nil
        monitor?.stopWatchdog()
        monitor = nil
        relay?.stop()
        relay = nil
        stunRelay?.stop()
        stunRelay = nil
        relayPort = nil
        region = nil
        snapshot = nil
        errorMessage = nil
        phase = .idle
        sessionID = UUID()
        statusText = "无痕会话已销毁，缓存与 Cookie 已清空。"
    }

    private func handleTrip(reason: String) {
        relay?.tripKillSwitch(reason: reason)
        stunRelay?.stop()
        phase = .tripped
        errorMessage = reason
        statusText = "已触发熔断：所有网页请求已拦截，请销毁后重新核验。"
    }
}
