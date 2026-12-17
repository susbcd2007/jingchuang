import Foundation
import AppKit
import Darwin
import Security
import Observation
import JingCore

/// 与 `jing-tunnel-helper` 共享的轻量 IPC 数据结构。
private struct HelperLaunchPayload: Codable {
    let parentPID: Int32
    let ownerUID: UInt32
    let ownerGID: UInt32
    let localSocksPort: UInt16
    let gatewayIPv4: String
    let gatewayPort: UInt16
    let stunRelayIPv4: String?
    let stunRelayPort: UInt16?
    let physicalInterface: String
    let routerIPv4: String
    let primaryServiceID: String?
    let virtualDnsIP: String
    let controlSocketPath: String
    let readyFilePath: String
    let hevBinaryPath: String
    let controlToken: String
}

private struct HelperReadyReply: Codable {
    let ok: Bool
    let utunInterface: String?
    let daemonPID: Int32?
    let pfToken: String?
    let errorMessage: String?
}

private struct HelperCommandMessage: Codable {
    let token: String
    let action: String
}

private struct HelperCommandReply: Codable {
    let ok: Bool
    let running: Bool
    let blackholed: Bool
    let hevAlive: Bool
    let utunInterface: String
    let message: String
}

/// 全机防泄露隧道控制器（`utun` + `hev-socks5-tunnel` + `pf` 锚点 + 按需管理员提权）：
/// - 所有上游代理凭据、TLS、Cloudflare DoH、STUN UDP 核验均留在非特权主应用内执行；
/// - 仅在开启全机隧道时通过 macOS 原生认证临时拉起 `jing-tunnel-helper`；
/// - 关闭隧道或退出主应用时经 Unix Domain Socket 无密码安全撤销 `pf`、路由与 DNS，零后台驻留。
@MainActor
@Observable
final class TunnelController {
    private(set) var runtimeState = TunnelRuntimeState()
    private(set) var activeRegion: BrowserRegion?
    private(set) var lockedPhysicalInterface: PhysicalInterfaceInfo?
    private(set) var lastError: String?
    private(set) var isBusy = false

    private let store: ProfileStore
    private let netMonitor = PhysicalNetworkMonitor()

    private var localRelay: LocalRelayServer?
    private var exitMonitor: ExitRouteMonitor?
    private var stunRelay: StunUdpRelay?
    private var statsTask: Task<Void, Never>?

    private var controlSocketPath: String?
    private var controlToken: String?
    private var readyFilePath: String?
    private var wakeObserver: NSObjectProtocol?

    init(store: ProfileStore) {
        self.store = store
        self.runtimeState = TunnelRuntimeState()
        registerWakeObserver()
    }

    var isActiveOrTripped: Bool {
        runtimeState.phase == .connected || runtimeState.phase == .tripped || runtimeState.phase == .connecting
    }

    var isProtectedConnected: Bool {
        runtimeState.phase == .connected
    }

    /// 开启全机防泄露隧道：物理网卡锁定 → 出口三方核验 → 本机回环中转 → 按需管理员授权启动 `utun + pf`。
    func startTunnel(profile: ProxyProfile, strictSingleNIC: Bool) async {
        guard !isBusy else { return }
        if isActiveOrTripped {
            await stopTunnel()
        }

        isBusy = true
        lastError = nil
        updateState { s in
            s.phase = .connecting
            s.profileID = profile.id
            s.profileName = profile.name
            s.proxyKind = profile.kind
            s.udpMode = profile.effectiveUdpMode
            s.faultReason = nil
            s.statusMessage = "正在锁定物理网卡并核验「\(profile.name)」出口一致性…"
        }

        defer { isBusy = false }

        do {
            guard let helperURL = AppGroupConfig.tunnelHelperURL else {
                throw JingError.helperUnavailable("未在应用包内找到 jing-tunnel-helper。请使用 ./scripts/build-dmg.sh 或 GitHub Actions 构建的完整 .app/.dmg。")
            }
            guard let hevURL = AppGroupConfig.hevTunnelBinaryURL else {
                throw JingError.helperUnavailable("未在应用包内找到 hev-socks5-tunnel 内核，无法建立 utun 隧道。")
            }

            // 1. 锁定物理网卡并获取默认路由器地址（用于主机直连路由防自环）
            let locked = try await netMonitor.resolveLockedInterface(strictSingleNIC: strictSingleNIC)
            guard let routerIP = locked.info.routerIPv4, Policy.isValidUnicastIPv4(routerIP) else {
                throw JingError.physicalNetworkUnavailable("未能识别物理网卡 \(locked.info.bsdName) 的默认路由器 IPv4，无法安全配置防环路由。")
            }

            // 2. 读取钥匙串凭据并在后台线程预解析上游网关公网 IPv4（不阻塞主线程，不把域名暴露给系统路由）
            let creds = try store.loadCredentials(for: profile.id)
            let proxyHost = profile.host
            let gatewayIP = try await Task.detached(priority: .userInitiated) {
                try RawTcpStream.preResolveProxyGatewayIPv4(proxyHost)
            }.value
            let target = try ResolvedProxyTarget(profile: profile, resolvedIPv4: gatewayIP, credentials: creds)

            let dialer = UpstreamDialer(target: target, boundInterface: locked.nwInterface)
            let dns = SecureDnsClient(dialer: dialer)

            // 3. 如启用受控公网 STUN UDP，提前建立 UDP ASSOCIATE 并获取中继 IP/端口供 pf 放行
            var openedStun: StunUdpRelay?
            if profile.effectiveUdpMode == .residentialStun {
                openedStun = try await StunUdpRelay.start(dialer: dialer) { [weak self] reason in
                    Task { @MainActor [weak self] in
                        self?.enterBlackholeKillSwitch(reason: reason)
                    }
                }
            }

            // 4. 启动前完成 IP123 + Cloudflare（+ STUN）+ 物理网卡一致性基线核验
            let lockedInfo = locked.info
            let netMon = self.netMonitor
            let physCheck: ExitRouteMonitor.PhysicalCheck = {
                let current = netMon.captureSnapshot()
                return PhysicalNetworkFilter.detectNetworkDrift(
                    locked: lockedInfo,
                    currentInterfaces: current.activeInterfaces,
                    strictSingleNIC: strictSingleNIC
                )
            }

            let monitor: ExitRouteMonitor
            do {
                monitor = try await ExitRouteMonitor.openLive(
                    dialer: dialer,
                    dns: dns,
                    stunRelay: openedStun,
                    physicalCheck: physCheck
                )
            } catch {
                openedStun?.stop()
                throw error
            }

            let baselineSnap = await monitor.currentSnapshot()

            // 5. 启动本机回环防漏中转（虚拟 DNS 10.8.0.53 -> Cloudflare DoH）
            let relay = LocalRelayServer(
                mode: .packetTunnel(virtualDnsIP: FirewallRuleBuilder.virtualDnsIP),
                dialer: dialer,
                dns: dns,
                monitor: monitor,
                stunRelay: openedStun,
                udpMode: profile.effectiveUdpMode
            )
            let localPort: UInt16
            do {
                localPort = try await relay.start()
            } catch {
                openedStun?.stop()
                throw error
            }

            updateState { s in
                s.physicalInterfaceName = locked.info.bsdName
                s.snapshot = baselineSnap
                s.statusMessage = "出口核验通过，请在系统弹窗中输入管理员密码或触控 ID 以挂载 utun 与 pf…"
            }

            // 6. 写入临时会话配置并通过按需管理员授权启动 jing-tunnel-helper
            let shortID = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8)).lowercased()
            let token = Self.generateHexToken(byteCount: 24)
            let cfgPath = "/tmp/jingchuang-cfg-\(shortID).json"
            let sockPath = "/tmp/jingchuang-ctrl-\(shortID).sock"
            let readyPath = "/tmp/jingchuang-ready-\(shortID).json"

            let payload = HelperLaunchPayload(
                parentPID: getpid(),
                ownerUID: getuid(),
                ownerGID: getgid(),
                localSocksPort: localPort,
                gatewayIPv4: gatewayIP,
                gatewayPort: profile.port,
                stunRelayIPv4: openedStun?.relayIPv4,
                stunRelayPort: openedStun?.relayPort,
                physicalInterface: locked.info.bsdName,
                routerIPv4: routerIP,
                primaryServiceID: locked.info.serviceID,
                virtualDnsIP: FirewallRuleBuilder.virtualDnsIP,
                controlSocketPath: sockPath,
                readyFilePath: readyPath,
                hevBinaryPath: hevURL.path,
                controlToken: token
            )
            let cfgData = try JSONEncoder().encode(payload)
            try cfgData.write(to: URL(fileURLWithPath: cfgPath), options: [.atomic])
            _ = chmod(cfgPath, 0o600)

            let readyReply: HelperReadyReply
            do {
                readyReply = try await launchHelperPrivileged(
                    helperPath: helperURL.path,
                    configPath: cfgPath,
                    readyPath: readyPath
                )
            } catch {
                try? FileManager.default.removeItem(atPath: cfgPath)
                try? FileManager.default.removeItem(atPath: readyPath)
                relay.stop()
                openedStun?.stop()
                throw error
            }
            try? FileManager.default.removeItem(atPath: readyPath)

            guard readyReply.ok, let utunName = readyReply.utunInterface else {
                relay.stop()
                openedStun?.stop()
                throw JingError.helperUnavailable(readyReply.errorMessage ?? "特权助手启动失败。")
            }

            // 防护竞态：若启动期间异步 STUN 故障已提前触发熔断，立即安全撤回助手并中止转入 connected
            if runtimeState.phase == .tripped {
                relay.stop()
                openedStun?.stop()
                _ = await Task.detached {
                    Self.sendHelperCommand(socketPath: sockPath, token: token, action: "stop")
                }.value
                throw JingError.killSwitchTripped(runtimeState.faultReason ?? "隧道启动期间触发熔断保护。")
            }

            // 管理员密码/触控 ID 授权耗时可能超过 15~30 秒，挂载完成后先刷新出口基线，避免进入 .connected 后误触 30 秒过期熔断
            updateState { s in
                s.statusMessage = "管理员授权已通过，正在复核挂载后的出口一致性基线…"
            }
            let verifiedSnap: ExitSnapshot
            do {
                try await monitor.refresh()
                verifiedSnap = await monitor.currentSnapshot()
            } catch {
                relay.stop()
                openedStun?.stop()
                _ = await Task.detached {
                    Self.sendHelperCommand(socketPath: sockPath, token: token, action: "stop")
                }.value
                throw error
            }

            if runtimeState.phase == .tripped {
                relay.stop()
                openedStun?.stop()
                _ = await Task.detached {
                    Self.sendHelperCommand(socketPath: sockPath, token: token, action: "stop")
                }.value
                throw JingError.killSwitchTripped(runtimeState.faultReason ?? "授权复核期间触发熔断保护。")
            }

            self.stunRelay = openedStun
            self.exitMonitor = monitor
            self.localRelay = relay
            self.lockedPhysicalInterface = locked.info
            self.activeRegion = monitor.region
            self.controlSocketPath = sockPath
            self.controlToken = token
            self.readyFilePath = readyPath

            updateState { s in
                s.phase = .connected
                s.physicalInterfaceName = locked.info.bsdName
                s.utunInterfaceName = utunName
                s.snapshot = verifiedSnap
                s.faultReason = nil
                s.statusMessage = "全机防泄露已生效（\(utunName) · \(verifiedSnap.regionSummary)）"
            }

            // 7. 启动 15 秒出口 + 物理网口双巡检看守
            monitor.startWatchdog(
                intervalSeconds: ExitRouteMonitor.recheckIntervalSeconds,
                onHeartbeat: { [weak self] freshSnap in
                    Task { @MainActor [weak self] in
                        guard let self = self, self.runtimeState.phase == .connected else { return }
                        self.updateState { s in
                            s.snapshot = freshSnap
                            s.statusMessage = "全机防泄露已生效（\(s.utunInterfaceName) · \(freshSnap.regionSummary)）"
                        }
                    }
                },
                onTrip: { [weak self] reason in
                    Task { @MainActor [weak self] in
                        self?.enterBlackholeKillSwitch(reason: reason)
                    }
                }
            )

            startStatsAndHelperWatchdog()
        } catch {
            let msg = error.localizedDescription
            self.lastError = msg
            updateState { s in
                s.phase = .failed
                s.faultReason = msg
                s.statusMessage = "隧道未能启动"
            }
        }
    }

    /// 人工触发一次立即复核。
    func forceRecheckNow() async {
        guard runtimeState.phase == .connected, let monitor = exitMonitor else { return }
        do {
            try await monitor.refresh()
            let fresh = await monitor.currentSnapshot()
            updateState { s in
                s.snapshot = fresh
                s.statusMessage = "人工复核通过：\(fresh.regionSummary)"
            }
        } catch {
            enterBlackholeKillSwitch(reason: error.localizedDescription)
        }
    }

    /// 立即进入严格黑洞熔断态：切断本地中转并通知特权助手将 `pf` 锚点切换为全封堵模式，绝不回退本机真实网络。
    func enterBlackholeKillSwitch(reason: String) {
        guard runtimeState.phase == .connected || runtimeState.phase == .connecting else { return }
        exitMonitor?.stopWatchdog()
        localRelay?.tripKillSwitch(reason: reason)
        stunRelay?.stop()
        lastError = reason

        if let sock = controlSocketPath, let tok = controlToken {
            Task.detached {
                _ = Self.sendHelperCommand(socketPath: sock, token: tok, action: "blackhole")
            }
        }

        updateState { s in
            s.phase = .tripped
            s.faultReason = reason
            s.statusMessage = "已触发黑洞熔断：所有出站流量已封堵，请排查后手动关闭隧道恢复网络。"
        }
    }

    /// 安全关闭全机隧道并自动撤销 `pf` 锚点、分流路由与系统 DNS（无需再次输入管理员密码）。
    func stopTunnel() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        statsTask?.cancel()
        statsTask = nil

        updateState { s in
            s.phase = .stopping
            s.statusMessage = "正在安全撤销 pf 锚点并还原系统路由与 DNS…"
        }

        exitMonitor?.stopWatchdog()
        exitMonitor = nil
        localRelay?.stop()
        localRelay = nil
        stunRelay?.stop()
        stunRelay = nil

        if let sock = controlSocketPath, let tok = controlToken {
            await Task.detached {
                _ = Self.sendHelperCommand(socketPath: sock, token: tok, action: "stop")
            }.value
        }

        controlSocketPath = nil
        controlToken = nil
        if let ready = readyFilePath {
            try? FileManager.default.removeItem(atPath: ready)
            readyFilePath = nil
        }
        activeRegion = nil
        lockedPhysicalInterface = nil
        lastError = nil

        updateState { s in
            s.phase = .idle
            s.utunInterfaceName = ""
            s.stats = TrafficStats()
            s.faultReason = nil
            s.statusMessage = "全机隧道已安全关闭，系统路由、DNS 与 pf 锚点已恢复。"
        }
    }

    /// 主应用退出前的同步安全清理（防止应用退出后残留特权助手或断网）。
    func shutdownSynchronouslyOnQuit() {
        statsTask?.cancel()
        exitMonitor?.stopWatchdog()
        localRelay?.stop()
        stunRelay?.stop()
        if let sock = controlSocketPath, let tok = controlToken {
            _ = Self.sendHelperCommand(socketPath: sock, token: tok, action: "stop")
        }
    }

    /// 一键应急修复系统网络与 DNS（弹一次管理员授权执行 `jing-tunnel-helper --recover`）。
    func emergencyRecoverSystemNetwork() async -> String {
        guard let helperURL = AppGroupConfig.tunnelHelperURL else {
            return "未找到内嵌助手 jing-tunnel-helper。若需手动清理，可在终端执行：sudo pfctl -a com.apple/000.jingchuang -F all"
        }
        let path = helperURL.path
        return await Task.detached {
            do {
                let output = try Self.runPrivilegedShell(command: "\(Self.posixSingleQuote(path)) --recover")
                return output.isEmpty ? "系统网络、pf 锚点与 DNS 缓存已清理还原。" : output
            } catch {
                return "修复未完成：\(error.localizedDescription)"
            }
        }.value
    }

    // MARK: - 内部监控、唤醒与 IPC 实现

    private func startStatsAndHelperWatchdog() {
        statsTask?.cancel()
        statsTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard let self = self, !Task.isCancelled else { break }
                guard self.runtimeState.phase == .connected || self.runtimeState.phase == .tripped else { break }

                if let relay = self.localRelay {
                    let liveStats = await relay.currentTrafficStats()
                    self.updateState { s in
                        s.stats = liveStats
                    }
                }

                // 每 2 秒检查物理网口与特权助手健康度
                if self.runtimeState.phase == .connected,
                   let locked = self.lockedPhysicalInterface {
                    let strict = self.store.loadWorkspace().settings.strictSinglePhysicalNIC
                    let currentSnap = self.netMonitor.captureSnapshot()
                    if let drift = PhysicalNetworkFilter.detectNetworkDrift(
                        locked: locked,
                        currentInterfaces: currentSnap.activeInterfaces,
                        strictSingleNIC: strict
                    ) {
                        self.enterBlackholeKillSwitch(reason: drift)
                        continue
                    }
                }

                if self.runtimeState.phase == .connected,
                   let sock = self.controlSocketPath,
                   let tok = self.controlToken {
                    let reply = await Task.detached {
                        Self.sendHelperCommand(socketPath: sock, token: tok, action: "status")
                    }.value
                    if let r = reply {
                        if !r.hevAlive || r.blackholed {
                            self.enterBlackholeKillSwitch(reason: r.message)
                        }
                    } else {
                        self.enterBlackholeKillSwitch(reason: "与隧道特权助手的控制连接已断开，已触发熔断。")
                    }
                }
            }
        }
    }

    private func registerWakeObserver() {
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self = self, self.runtimeState.phase == .connected else { return }
                await self.forceRecheckNow()
            }
        }
    }

    private func updateState(_ mutate: (inout TunnelRuntimeState) -> Void) {
        var next = runtimeState
        mutate(&next)
        next.updatedAt = Date()
        runtimeState = next
        store.saveRuntimeState(next)
    }

    private func launchHelperPrivileged(
        helperPath: String,
        configPath: String,
        readyPath: String
    ) async throws -> HelperReadyReply {
        let cmd = "\(Self.posixSingleQuote(helperPath)) --daemonize --config \(Self.posixSingleQuote(configPath))"
        let stdout = try await Task.detached {
            try Self.runPrivilegedShell(command: cmd)
        }.value

        if let data = stdout.data(using: .utf8),
           let parsed = try? JSONDecoder().decode(HelperReadyReply.self, from: data) {
            return parsed
        }
        if let fileData = try? Data(contentsOf: URL(fileURLWithPath: readyPath)),
           let parsed = try? JSONDecoder().decode(HelperReadyReply.self, from: fileData) {
            return parsed
        }
        throw JingError.helperUnavailable("特权助手未返回合法就绪回执。")
    }

    private nonisolated static func runPrivilegedShell(command: String) throws -> String {
        let escapedForAppleScript = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escapedForAppleScript)\" with prompt \"净窗需要管理员权限以建立防泄露 utun 隧道、重定向虚拟 DNS 并挂载 pf 锚点（关闭隧道即彻底退出，不安装后台常驻服务）。\" with administrator privileges"

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()

        let outText = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if proc.terminationStatus != 0 {
            if errText.contains("-128") || errText.lowercased().contains("user canceled") {
                throw JingError.privilegeDenied("你已取消管理员授权，全机隧道未开启。")
            }
            throw JingError.helperUnavailable(errText.isEmpty ? "特权助手执行失败（退出码 \(proc.terminationStatus)）。" : errText)
        }
        return outText
    }

    private nonisolated static func sendHelperCommand(
        socketPath: String,
        token: String,
        action: String
    ) -> HelperCommandReply? {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var noSigPipe: Int32 = 1
        _ = withUnsafePointer(to: &noSigPipe) {
            Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, $0, socklen_t(MemoryLayout<Int32>.size))
        }

        var tv = timeval(tv_sec: 3, tv_usec: 0)
        _ = withUnsafePointer(to: &tv) {
            Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }
        _ = withUnsafePointer(to: &tv) {
            Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: bytes.count) { dst in
                for i in 0..<bytes.count { dst[i] = bytes[i] }
            }
        }

        let connRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connRes == 0 else { return nil }

        let req = HelperCommandMessage(token: token, action: action)
        guard let reqData = try? JSONEncoder().encode(req) else { return nil }
        let wrote = reqData.withUnsafeBytes { raw -> Int in
            guard let ptr = raw.baseAddress else { return -1 }
            return Darwin.write(fd, ptr, reqData.count)
        }
        guard wrote == reqData.count else { return nil }

        var buf = [UInt8](repeating: 0, count: 4096)
        let bufLen = buf.count
        let n = Darwin.read(fd, &buf, bufLen)
        guard n > 0 else { return nil }
        return try? JSONDecoder().decode(HelperCommandReply.self, from: Data(buf[0..<n]))
    }

    private nonisolated static func posixSingleQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private nonisolated static func generateHexToken(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        if SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes) != errSecSuccess {
            for i in 0..<byteCount { bytes[i] = UInt8.random(in: 0...255) }
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}
