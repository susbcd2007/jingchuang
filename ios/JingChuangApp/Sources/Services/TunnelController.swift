import Foundation
import NetworkExtension
import Observation
import UserNotifications
import JingCore

/// 系统级防泄露 VPN 隧道管理器（封装 `NETunnelProviderManager`、状态监听与扩展 IPC）。
@MainActor
@Observable
final class TunnelController {
    private(set) var systemStatus: NEVPNStatus = .disconnected
    private(set) var runtimeState = TunnelRuntimeState()
    private(set) var isBusy = false
    private(set) var lastError: String?

    var isSupportedByBuild: Bool {
        #if JING_LITE_ONLY
        return false
        #else
        return AppGroupConfig.buildFlavor == .full
        #endif
    }

    var isTunnelActive: Bool {
        systemStatus == .connected || systemStatus == .connecting || systemStatus == .reasserting
    }

    var isTripped: Bool {
        runtimeState.phase == .tripped && systemStatus == .connected
    }

    private let store: ProfileStore
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTask: Task<Void, Never>?
    private var pollTaskID: UUID?

    init(store: ProfileStore) {
        self.store = store
        self.runtimeState = store.loadRuntimeState()
        observeVPNStatus()
    }

    func refreshManager() async {
        guard isSupportedByBuild else { return }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            let targetBundle = AppGroupConfig.tunnelBundleID
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == targetBundle
            }) ?? managers.first {
                self.manager = existing
                self.systemStatus = existing.connection.status
                await syncStateFromExtension()
            } else {
                self.manager = nil
                self.systemStatus = .disconnected
            }
        } catch {
            self.lastError = "读取系统 VPN 配置失败：\(error.localizedDescription)"
        }
    }

    /// 按选定代理路线启动系统级全机防漏隧道。
    func startTunnel(with profile: ProxyProfile) async {
        guard isSupportedByBuild else {
            lastError = "当前安装的是免 VPN 轻量版，请在隔离浏览器标签页中直接使用代理浏览。"
            return
        }
        guard !isBusy else { return }
        isBusy = true
        lastError = nil
        defer { isBusy = false }

        // 请求通知权限，确保后台触发黑洞熔断时用户能第一时间收到系统提醒
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])

        do {
            let credentials = try store.loadCredentials(for: profile.id)
            if profile.kind.requiresAuth && credentials == nil {
                throw JingError.credentialsMissing
            }

            let mgr = try await loadOrCreateManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = AppGroupConfig.tunnelBundleID
            proto.serverAddress = profile.endpointSummary
            proto.username = credentials?.username ?? profile.username
            // 通过苹果官方 Keychain 持久引用传递密码（零明文落盘，且兼容第三方重签工具）
            if let ref = store.persistentPasswordRef(for: profile.id) {
                proto.passwordReference = ref
            }

            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let profileJSON = try encoder.encode(profile)
            proto.providerConfiguration = [
                "profileID": profile.id.uuidString,
                "profileJSON": profileJSON
            ]

            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "净窗 · \(profile.name)"
            mgr.isEnabled = true

            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()

            self.manager = mgr
            self.runtimeState = TunnelRuntimeState(
                phase: .connecting,
                profileID: profile.id,
                profileName: profile.name,
                proxyKind: profile.kind,
                udpMode: profile.effectiveUdpMode,
                statusMessage: "正在请求系统拉起隧道并核验三方出口…"
            )
            store.saveRuntimeState(runtimeState)

            try mgr.connection.startVPNTunnel()
            self.systemStatus = mgr.connection.status
            startPolling()
        } catch {
            self.lastError = error.localizedDescription
            self.runtimeState.phase = .failed
            self.runtimeState.faultReason = error.localizedDescription
        }
    }

    func stopTunnel() {
        guard isSupportedByBuild else { return }
        lastError = nil
        manager?.connection.stopVPNTunnel()
        stopPolling()
    }

    /// 主动通知运行中的隧道立即复检一次 Cloudflare 与 STUN 出口一致性。
    func forceRecheckNow() async {
        guard let session = manager?.connection as? NETunnelProviderSession,
              systemStatus == .connected else { return }
        await sendIPC(.forceRecheck, session: session)
    }

    // MARK: - 内部监听与轮询

    private func loadOrCreateManager() async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let targetBundle = AppGroupConfig.tunnelBundleID
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == targetBundle
        }) {
            return existing
        }
        return managers.first ?? NETunnelProviderManager()
    }

    private func observeVPNStatus() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            let status = connection.status
            Task { @MainActor in
                guard let self = self else { return }
                // 仅响应当前管理器对应的连接通知（或尚未加载 manager 时的首次同步），忽略无关 VPN 实例通知
                guard self.manager == nil || self.manager?.connection === connection else { return }
                self.systemStatus = status
                switch status {
                case .connected, .connecting, .reasserting:
                    self.startPolling()
                    await self.syncStateFromExtension()
                case .disconnected, .invalid:
                    self.stopPolling()
                    let diskState = self.store.loadRuntimeState()
                    if diskState.phase == .failed {
                        self.runtimeState = diskState
                        self.lastError = diskState.faultReason
                    } else {
                        self.runtimeState = TunnelRuntimeState(
                            phase: .idle,
                            statusMessage: "空闲中，未建立隧道。系统网络保持原有设置。"
                        )
                    }
                case .disconnecting:
                    self.runtimeState.phase = .stopping
                    self.runtimeState.statusMessage = "正在安全关闭隧道…"
                @unknown default:
                    break
                }
            }
        }
    }

    private func startPolling() {
        guard pollTask == nil else { return }
        let token = UUID()
        pollTaskID = token
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard let self = self, !Task.isCancelled else { break }
                if self.systemStatus == .disconnected || self.systemStatus == .invalid {
                    break
                }
                await self.syncStateFromExtension()
            }
            if let self = self, self.pollTaskID == token {
                self.pollTask = nil
                self.pollTaskID = nil
            }
        }
    }

    private func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
        pollTaskID = nil
    }

    private func syncStateFromExtension() async {
        if let session = manager?.connection as? NETunnelProviderSession,
           systemStatus == .connected || systemStatus == .connecting || systemStatus == .reasserting {
            await sendIPC(.getStatus, session: session)
        } else {
            let disk = store.loadRuntimeState()
            if disk.phase == .failed {
                runtimeState = disk
            }
        }
    }

    private func sendIPC(_ req: TunnelIPCRequest, session: NETunnelProviderSession) async {
        guard let reqData = try? JSONEncoder().encode(req) else { return }
        let replyData: Data? = await withCheckedContinuation { cont in
            let box = OnceReplyBox(cont)
            DispatchQueue.global().asyncAfter(deadline: .now() + 5.0) {
                box.resume(nil)
            }
            do {
                try session.sendProviderMessage(reqData) { response in
                    box.resume(response)
                }
            } catch {
                box.resume(nil)
            }
        }
        if let data = replyData {
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601
            if let decoded = try? dec.decode(TunnelRuntimeState.self, from: data) {
                self.runtimeState = decoded
                if decoded.phase == .tripped || decoded.phase == .failed {
                    self.lastError = decoded.faultReason
                }
                return
            }
        }
        // 回退读取 App Group 状态文件
        let fallback = store.loadRuntimeState()
        if fallback.updatedAt >= runtimeState.updatedAt {
            runtimeState = fallback
        }
    }
}

private final class OnceReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data?, Never>?

    init(_ continuation: CheckedContinuation<Data?, Never>) {
        self.continuation = continuation
    }

    func resume(_ value: Data?) {
        lock.lock()
        let cont = continuation
        continuation = nil
        lock.unlock()
        cont?.resume(returning: value)
    }
}
