import Foundation
import Observation
import JingCore

/// 免提权内置无痕隔离浏览器会话引擎：
/// 在主应用进程内启动独立 `LocalRelayServer`（严格 HTTPS 443 + Cloudflare DoH + 物理网卡强绑定 + 15 秒出口漂移熔断），
/// 供 macOS 14+ `WKWebsiteDataStore.proxyConfigurations` 独占绑定；零管理员密码、关闭即销毁全部无痕存储。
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
    private(set) var statusText: String = "未启动内置隔离浏览器会话"
    private(set) var errorMessage: String?

    private let store: ProfileStore
    private let netMonitor = PhysicalNetworkMonitor()
    private var relay: LocalRelayServer?
    private var monitor: ExitRouteMonitor?
    private var stunRelay: StunUdpRelay?
    private var activeTask: Task<Void, Never>?
    private var generation: UInt64 = 0

    init(store: ProfileStore) {
        self.store = store
    }

    var isReadyForWebView: Bool {
        (phase == .running || phase == .tripped) && relayPort != nil
    }

    func startSession(with profile: ProxyProfile, strictSingleNIC: Bool) async {
        destroySession()
        let myGen = generation
        phase = .starting
        errorMessage = nil
        activeProfileName = profile.name
        statusText = "正在锁定物理网卡并经「\(profile.name)」核验出口…"

        let task = Task { @MainActor [weak self] in
            guard let self = self else { return }
            await self.runStartSession(profile: profile, strictSingleNIC: strictSingleNIC, expectedGeneration: myGen)
        }
        activeTask = task
        await task.value
    }

    private func runStartSession(profile: ProxyProfile, strictSingleNIC: Bool, expectedGeneration: UInt64) async {
        var openedStun: StunUdpRelay?
        var openedMonitor: ExitRouteMonitor?
        var openedRelay: LocalRelayServer?

        func stopOpenedLocals() {
            openedMonitor?.stopWatchdog()
            openedMonitor = nil
            openedRelay?.stop()
            openedRelay = nil
            openedStun?.stop()
            openedStun = nil
        }

        do {
            let locked = try await netMonitor.resolveLockedInterface(strictSingleNIC: strictSingleNIC)
            try Task.checkCancellation()
            let credentials = try store.loadCredentials(for: profile.id)
            let proxyHost = profile.host
            let gatewayIPv4 = try await Task.detached(priority: .userInitiated) {
                try RawTcpStream.preResolveProxyGatewayIPv4(proxyHost)
            }.value
            try Task.checkCancellation()
            let target = try ResolvedProxyTarget(
                profile: profile,
                resolvedIPv4: gatewayIPv4,
                credentials: credentials
            )
            let dialer = UpstreamDialer(target: target, boundInterface: locked.nwInterface)
            let dns = SecureDnsClient(dialer: dialer)

            if profile.effectiveUdpMode == .residentialStun {
                openedStun = try? await StunUdpRelay.start(dialer: dialer)
                try Task.checkCancellation()
            }

            let lockedInfo = locked.info
            let netMon = self.netMonitor
            let physCheck: ExitRouteMonitor.PhysicalCheck = {
                PhysicalNetworkFilter.detectNetworkDrift(
                    locked: lockedInfo,
                    currentInterfaces: netMon.captureSnapshot().activeInterfaces,
                    strictSingleNIC: strictSingleNIC
                )
            }

            let exitMonitor = try await ExitRouteMonitor.openLive(
                dialer: dialer,
                dns: dns,
                stunRelay: openedStun,
                physicalCheck: physCheck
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

            guard !Task.isCancelled, self.generation == expectedGeneration else {
                stopOpenedLocals()
                return
            }

            self.stunRelay = openedStun
            self.monitor = exitMonitor
            self.relay = localRelay
            openedStun = nil
            openedMonitor = nil
            openedRelay = nil

            self.relayPort = port
            self.region = exitMonitor.region
            self.snapshot = snap
            self.sessionID = UUID()
            self.phase = .running
            self.statusText = "内置隔离会话运行中 · \(snap.regionSummary)"
            self.activeTask = nil

            exitMonitor.startWatchdog(
                intervalSeconds: ExitRouteMonitor.recheckIntervalSeconds,
                onHeartbeat: { [weak self] freshSnap in
                    Task { @MainActor [weak self] in
                        guard let self = self, self.generation == expectedGeneration, self.phase == .running else { return }
                        self.snapshot = freshSnap
                        self.statusText = "内置隔离会话运行中 · \(freshSnap.regionSummary)"
                    }
                },
                onTrip: { [weak self] reason in
                    Task { @MainActor [weak self] in
                        guard let self = self, self.generation == expectedGeneration else { return }
                        self.handleTrip(reason: reason)
                    }
                }
            )
        } catch {
            stopOpenedLocals()
            guard !Task.isCancelled, self.generation == expectedGeneration else {
                return
            }
            cleanupActiveResources()
            self.activeTask = nil
            self.phase = .failed
            self.errorMessage = error.localizedDescription
            self.statusText = "内置隔离会话启动失败"
        }
    }

    func destroySession() {
        generation &+= 1
        activeTask?.cancel()
        activeTask = nil
        cleanupActiveResources()
        errorMessage = nil
        phase = .idle
        sessionID = UUID()
        statusText = "无痕会话已销毁，缓存与 Cookie 已清空。"
    }

    private func cleanupActiveResources() {
        monitor?.stopWatchdog()
        monitor = nil
        relay?.stop()
        relay = nil
        stunRelay?.stop()
        stunRelay = nil
        relayPort = nil
        region = nil
        snapshot = nil
    }

    private func handleTrip(reason: String) {
        relay?.tripKillSwitch(reason: reason)
        stunRelay?.stop()
        phase = .tripped
        errorMessage = reason
        statusText = "已触发熔断：所有网页请求已拦截，请销毁后重新核验。"
    }
}
