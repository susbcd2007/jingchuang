import Foundation
import NetworkExtension
import UserNotifications
import JingCore
import Tun2SocksKit

/// 净窗 iOS 系统级防泄露 VPN 隧道扩展（`NEPacketTunnelProvider`）：
/// 1. 启动前经所选代理 + Cloudflare DoH 完成 IP123 / Cloudflare / STUN 公网 UDP 三方一致性基线核验；
/// 2. 通过 `NEPacketTunnelNetworkSettings` 排除上游网关 IPv4 防自环、捕获全部 IPv6 并重定向系统 DNS 至 `10.8.0.53`；
/// 3. 通过 `Tun2SocksKit`（`hev-socks5-tunnel`）将 TUN 流量低内存接入 `JingCore.LocalRelayServer`；
/// 4. 每 15 秒执行出口巡检，若检测到出口漂移、UDP 不一致或控制流断开，立即进入严格黑洞熔断（保持 VPN 占位但切断全部转发）。
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let store = ProfileStore(credentials: KeychainStore(accessGroup: AppGroupConfig.keychainAccessGroup))
    private let stateLock = NSLock()

    private var activeProfile: ProxyProfile?
    private var localRelay: LocalRelayServer?
    private var monitor: ExitRouteMonitor?
    private var stunRelay: StunUdpRelay?
    private var statsRefreshTask: Task<Void, Never>?
    private var runtimeState = TunnelRuntimeState()
    private var isStopping = false
    private var isBlackholed = false
    private var isSocks5TunnelRunning = false

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        stateLock.lock()
        isStopping = false
        isBlackholed = false
        isSocks5TunnelRunning = false
        stateLock.unlock()

        Task {
            do {
                try await performStartTunnel()
                completionHandler(nil)
            } catch {
                let message = error.localizedDescription
                self.cleanupResources()
                self.updateState { s in
                    s.phase = .failed
                    s.statusMessage = "隧道未能启动"
                    s.faultReason = message
                }
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stateLock.lock()
        isStopping = true
        stateLock.unlock()

        cleanupResources()
        updateState { s in
            s.phase = .idle
            s.statusMessage = "隧道已安全关闭，未残留代理规则。"
            s.faultReason = nil
            s.stats = TrafficStats()
        }
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let completionHandler = completionHandler else { return }
        let request = (try? JSONDecoder().decode(TunnelIPCRequest.self, from: messageData)) ?? .getStatus

        Task {
            if request == .forceRecheck, let mon = self.currentMonitor(), !self.checkBlackholed() {
                do {
                    try await mon.refresh()
                    let snap = await mon.currentSnapshot()
                    self.updateState { s in
                        s.snapshot = snap
                        s.statusMessage = "人工复核通过：\(snap.regionSummary)"
                    }
                } catch {
                    self.enterBlackholeKillSwitch(reason: error.localizedDescription)
                }
            }
            let fresh = await self.buildLiveState()
            self.store.saveRuntimeState(fresh)
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            completionHandler(try? encoder.encode(fresh))
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {
        // 休眠唤醒后（此前超过 30 秒已处于 fail-closed 拦截态）立即主动复检同一基线出口一致性；
        // 出口未变则恢复放行，若发生漂移、UDP 不一致或网关断联则触发永久黑洞熔断。
        Task {
            guard let mon = self.currentMonitor(), !self.checkStopping(), !self.checkBlackholed() else { return }
            do {
                try await mon.refresh()
                let snap = await mon.currentSnapshot()
                self.updateState { s in
                    s.snapshot = snap
                    s.statusMessage = "唤醒后复检一致：\(snap.regionSummary)"
                }
            } catch {
                self.enterBlackholeKillSwitch(reason: "设备唤醒后出口核验失效：\(error.localizedDescription)")
            }
        }
    }

    // MARK: - 核心启动编排

    private func performStartTunnel() async throws {
        let profile = try loadTargetProfile()
        let credentials = try loadCredentialsForTunnel(profile: profile)

        stateLock.lock()
        activeProfile = profile
        stateLock.unlock()

        updateState { s in
            s.phase = .connecting
            s.profileID = profile.id
            s.profileName = profile.name
            s.proxyKind = profile.kind
            s.udpMode = profile.effectiveUdpMode
            s.snapshot = nil
            s.faultReason = nil
            s.statusMessage = "正在解析网关并核验三方出口一致性…"
        }

        // 1. 隧道生效前锁定代理网关公网 IPv4（住宅专线强制要求原值为公网 IPv4，通用代理域名预解析一次防 TUN 自环）
        let gatewayIPv4 = try RawTcpStream.preResolveProxyGatewayIPv4(profile.host)
        let resolvedTarget = try ResolvedProxyTarget(
            profile: profile,
            resolvedIPv4: gatewayIPv4,
            credentials: credentials
        )
        let dialer = UpstreamDialer(target: resolvedTarget)
        let dns = SecureDnsClient(dialer: dialer)

        // 2. 若开启受控住宅 STUN UDP，预先建立 RFC 1928 UDP ASSOCIATE 并取得中继公网 IPv4
        var openedStun: StunUdpRelay?
        if profile.effectiveUdpMode == .residentialStun {
            openedStun = try await StunUdpRelay.start(dialer: dialer) { [weak self] fault in
                self?.enterBlackholeKillSwitch(reason: fault)
            }
        }

        do {
            // 3. 启动前强制三方一致基线校验（IP123 == Cloudflare == STUN UDP）
            let exitMonitor = try await ExitRouteMonitor.openLive(
                dialer: dialer,
                dns: dns,
                stunRelay: openedStun
            )
            let baselineSnapshot = await exitMonitor.currentSnapshot()

            // 4. 启动本机回环防漏中转（127.0.0.1:0）
            let relay = LocalRelayServer(
                mode: .packetTunnel(virtualDnsIP: HevConfigBuilder.virtualDnsIP),
                dialer: dialer,
                dns: dns,
                monitor: exitMonitor,
                stunRelay: openedStun,
                udpMode: profile.effectiveUdpMode
            )
            let localPort = try await relay.start()

            stateLock.lock()
            self.stunRelay = openedStun
            self.monitor = exitMonitor
            self.localRelay = relay
            stateLock.unlock()

            // 5. 下发 iOS TUN 网络路由与防漏设置（排除代理网关与 STUN 中继 IP 防回环，拦截全部 IPv6 与系统 DNS）
            var excludedIPs: [String] = [resolvedTarget.resolvedIPv4]
            if let stunIP = openedStun?.relayIPv4, !excludedIPs.contains(stunIP) {
                excludedIPs.append(stunIP)
            }
            let networkSettings = buildTunnelNetworkSettings(
                remoteAddress: resolvedTarget.resolvedIPv4,
                excludedIPv4s: excludedIPs
            )
            try await applyTunnelNetworkSettings(networkSettings)

            // 6. 启动轻量 C 协议栈 hev-socks5-tunnel，对接 127.0.0.1:<localPort>
            let yaml = HevConfigBuilder.buildYAML(localSocksPort: localPort)
            stateLock.lock()
            self.isSocks5TunnelRunning = true
            stateLock.unlock()
            Socks5Tunnel.run(withConfig: .string(content: yaml)) { [weak self] exitCode in
                guard let self = self else { return }
                self.stateLock.lock()
                self.isSocks5TunnelRunning = false
                self.stateLock.unlock()
                if !self.checkStopping() && !self.checkBlackholed() {
                    self.enterBlackholeKillSwitch(reason: "底层 TUN 协议栈意外退出（代码：\(exitCode)），已切入黑洞熔断保护。")
                }
            }

            // 7. 启动 15 秒出口巡检哨兵与状态同步
            exitMonitor.startWatchdog(
                intervalSeconds: ExitRouteMonitor.recheckIntervalSeconds,
                onHeartbeat: { [weak self] freshSnap in
                    self?.updateState { s in
                        guard s.phase == .connected else { return }
                        s.snapshot = freshSnap
                        s.statusMessage = "出口核验正常：\(freshSnap.regionSummary)"
                    }
                },
                onTrip: { [weak self] reason in
                    self?.enterBlackholeKillSwitch(reason: reason)
                }
            )

            updateState { s in
                s.phase = .connected
                s.snapshot = baselineSnapshot
                s.faultReason = nil
                s.statusMessage = "全机防泄露隧道已就绪：\(baselineSnapshot.regionSummary)"
            }
            startStatsSyncLoop()
        } catch {
            openedStun?.stop()
            throw error
        }
    }

    /// 严格黑洞熔断（Kill Switch）：
    /// 故意不退出 `NEPacketTunnelProvider`，让系统继续将全部流量送入 TUN，同时立即关闭全部上游转发并丢弃新连接，
    /// 确保 iPhone 绝不会悄悄回退到蜂窝移动网络或 Wi-Fi 直连泄露真实 IP。
    private func enterBlackholeKillSwitch(reason: String) {
        stateLock.lock()
        if isStopping || isBlackholed {
            stateLock.unlock()
            return
        }
        isBlackholed = true
        let relay = localRelay
        let mon = monitor
        let stun = stunRelay
        stateLock.unlock()

        mon?.stopWatchdog()
        relay?.tripKillSwitch(reason: reason)
        stun?.stop()

        updateState { s in
            s.phase = .tripped
            s.faultReason = reason
            s.statusMessage = "已触发严格黑洞熔断（流量已拦截，绝不回退本机网络）。请在净窗内手动关闭或重连。"
        }
        postKillSwitchNotification(reason: reason)
    }

    private func buildTunnelNetworkSettings(
        remoteAddress: String,
        excludedIPv4s: [String]
    ) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
        settings.mtu = NSNumber(value: HevConfigBuilder.tunnelMTU)

        let ipv4 = NEIPv4Settings(addresses: [HevConfigBuilder.tunnelIPv4], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = excludedIPv4s.map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        }
        settings.ipv4Settings = ipv4

        // 捕获全部 IPv6 流量进入 TUN，并在 LocalRelayServer 统一拒收 ATYP=4，彻底封堵双栈网络 IPv6 旁路
        let ipv6 = NEIPv6Settings(addresses: [HevConfigBuilder.tunnelIPv6], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        // 强制拦截全机 DNS 请求至虚拟 DNS 地址 10.8.0.53，由 LocalRelayServer 转 Cloudflare DoH
        let dns = NEDNSSettings(servers: [HevConfigBuilder.virtualDnsIP])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        return settings
    }

    private func applyTunnelNetworkSettings(_ settings: NEPacketTunnelNetworkSettings) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            setTunnelNetworkSettings(settings) { error in
                if let error = error {
                    cont.resume(throwing: JingError.gatewayBroken("下发系统 VPN 路由失败：\(error.localizedDescription)"))
                } else {
                    cont.resume(returning: ())
                }
            }
        }
    }

    private func loadTargetProfile() throws -> ProxyProfile {
        let ws = store.loadWorkspace()
        if let proto = protocolConfiguration as? NETunnelProviderProtocol {
            if let idStr = proto.providerConfiguration?["profileID"] as? String,
               let uuid = UUID(uuidString: idStr),
               let matched = ws.profiles.first(where: { $0.id == uuid }) {
                return matched
            }
            if let jsonData = proto.providerConfiguration?["profileJSON"] as? Data {
                let dec = JSONDecoder()
                dec.dateDecodingStrategy = .iso8601
                if let fallbackProfile = try? dec.decode(ProxyProfile.self, from: jsonData) {
                    return fallbackProfile
                }
            }
        }
        if let selected = store.loadSelectedProfile() {
            return selected
        }
        throw JingError.invalidProfile("未找到可用的代理路线，请先在净窗主应用中配置住宅 SOCKS5 或代理线路。")
    }

    /// 优先从共享 Keychain 读取凭据；若重签环境未启用 `keychain-access-groups`，则回退至苹果官方 `passwordReference` 持久引用。
    private func loadCredentialsForTunnel(profile: ProxyProfile) throws -> ProxyCredentials? {
        if let direct = try? store.loadCredentials(for: profile.id) {
            return direct
        }
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let ref = proto.passwordReference,
           let password = KeychainStore.loadPassword(fromPersistentRef: ref) {
            let username = proto.username ?? profile.username
            if !username.isEmpty || !password.isEmpty {
                return ProxyCredentials(username: username, password: password)
            }
        }
        if profile.kind.requiresAuth {
            throw JingError.credentialsMissing
        }
        return nil
    }

    private func startStatsSyncLoop() {
        statsRefreshTask?.cancel()
        statsRefreshTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                guard let self = self, !self.checkStopping() else { break }
                let fresh = await self.buildLiveState()
                self.store.saveRuntimeState(fresh)
            }
        }
    }

    private func buildLiveState() async -> TunnelRuntimeState {
        let relayStats = await currentRelay()?.currentTrafficStats() ?? TrafficStats()
        stateLock.lock()
        let tunnelRunning = isSocks5TunnelRunning
        stateLock.unlock()

        let tunUpBytes: Int64
        let tunDownBytes: Int64
        let tunUpPackets: Int64
        let tunDownPackets: Int64
        if tunnelRunning {
            let tunStats = Socks5Tunnel.stats
            tunUpBytes = Int64(tunStats.up.bytes)
            tunDownBytes = Int64(tunStats.down.bytes)
            tunUpPackets = Int64(tunStats.up.packets)
            tunDownPackets = Int64(tunStats.down.packets)
        } else {
            tunUpBytes = 0
            tunDownBytes = 0
            tunUpPackets = 0
            tunDownPackets = 0
        }

        let combined = TrafficStats(
            upBytes: max(relayStats.upBytes, tunUpBytes),
            downBytes: max(relayStats.downBytes, tunDownBytes),
            upPackets: tunUpPackets,
            downPackets: tunDownPackets,
            activeConnections: relayStats.activeConnections,
            blockedUdpCount: relayStats.blockedUdpCount,
            dohQueryCount: relayStats.dohQueryCount,
            stunVerifiedReplies: relayStats.stunVerifiedReplies
        )
        stateLock.lock()
        var copy = runtimeState
        copy.stats = combined
        copy.updatedAt = Date()
        runtimeState = copy
        stateLock.unlock()
        return copy
    }

    private func updateState(_ mutate: (inout TunnelRuntimeState) -> Void) {
        stateLock.lock()
        mutate(&runtimeState)
        runtimeState.updatedAt = Date()
        let copy = runtimeState
        stateLock.unlock()
        store.saveRuntimeState(copy)
    }

    private func cleanupResources() {
        stateLock.lock()
        let task = statsRefreshTask
        statsRefreshTask = nil
        let mon = monitor
        monitor = nil
        let relay = localRelay
        localRelay = nil
        let stun = stunRelay
        stunRelay = nil
        let shouldQuitTunnel = isSocks5TunnelRunning
        isSocks5TunnelRunning = false
        stateLock.unlock()

        task?.cancel()
        mon?.stopWatchdog()
        if shouldQuitTunnel {
            Socks5Tunnel.quit()
        }
        relay?.stop()
        stun?.stop()
    }

    private func postKillSwitchNotification(reason: String) {
        let content = UNMutableNotificationContent()
        content.title = "净窗已触发黑洞熔断"
        content.body = "\(reason) 全机网络已被拦截保护，不会回退至真实网络，请打开净窗检查路线。"
        content.sound = .default
        let req = UNNotificationRequest(
            identifier: "jing.killswitch.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)
    }

    private func currentMonitor() -> ExitRouteMonitor? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return monitor
    }

    private func currentRelay() -> LocalRelayServer? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return localRelay
    }

    private func checkStopping() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isStopping
    }

    private func checkBlackholed() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isBlackholed
    }
}
