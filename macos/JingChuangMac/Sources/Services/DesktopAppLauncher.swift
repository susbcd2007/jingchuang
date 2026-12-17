import Foundation
import AppKit
import Darwin
import Observation
import JingCore

/// 单个正在运行的外部隔离桌面应用会话。
struct RunningIsolatedAppSession: Identifiable, Equatable {
    let id: UUID
    let appName: String
    let kind: DesktopAppKind
    let pid: Int32
    let viaSystemTunnel: Bool
    let regionSummary: String
    let startedAt: Date
    var statusNote: String
}

/// 桌面应用隔离启动器服务：
/// - 自动扫描 Google Chrome / Microsoft Edge / Claude / Codex / Antigravity / ChatGPT / curl 与自定义 `.app`；
/// - 可选离线 `codesign --verify` 签名检查；
/// - 独立免提权模式：锁定物理网卡 + 出口三方基线 + 专属 `LocalRelayServer` + 15 秒出口漂移即终止受控进程；
/// - 全机隧道叠加模式：复用内核级 `utun + pf` 零泄露通道，同时为 Chrome / Edge 提供临时无痕 Profile 与 CDP 时区语言同步。
@MainActor
@Observable
final class DesktopAppLauncher {
    private(set) var discoveredApps: [DesktopAppDescriptor] = []
    private(set) var runningSessions: [RunningIsolatedAppSession] = []
    private(set) var isLaunching = false
    private(set) var lastStatusMessage: String = ""
    private(set) var lastError: String?
    private(set) var lastCurlOutput: String?

    private let store: ProfileStore
    private let netMonitor = PhysicalNetworkMonitor()
    private var handles: [UUID: SessionHandle] = [:]

    private final class SessionHandle {
        let sessionID: UUID
        let pid: Int32
        let tempSessionDir: URL?
        let process: Process?
        let cdpController: ChromiumCdpController?
        let relay: LocalRelayServer?
        let monitor: ExitRouteMonitor?
        let stunRelay: StunUdpRelay?
        var exitWatchTask: Task<Void, Never>?

        init(
            sessionID: UUID,
            pid: Int32,
            tempSessionDir: URL?,
            process: Process?,
            cdpController: ChromiumCdpController?,
            relay: LocalRelayServer?,
            monitor: ExitRouteMonitor?,
            stunRelay: StunUdpRelay?
        ) {
            self.sessionID = sessionID
            self.pid = pid
            self.tempSessionDir = tempSessionDir
            self.process = process
            self.cdpController = cdpController
            self.relay = relay
            self.monitor = monitor
            self.stunRelay = stunRelay
        }

        func terminateAndCleanup() {
            exitWatchTask?.cancel()
            exitWatchTask = nil
            monitor?.stopWatchdog()
            relay?.stop()
            stunRelay?.stop()
            cdpController?.close()

            if let p = process {
                if p.isRunning {
                    p.terminate()
                }
            } else if pid > 1 {
                _ = Darwin.kill(pid, SIGTERM)
                // 非阻塞回收已退出子进程，防止 posix_spawn 子进程滞留为僵尸进程
                var wstatus: Int32 = 0
                _ = Darwin.waitpid(pid, &wstatus, WNOHANG)
                let targetPid = pid
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.0) {
                    var status: Int32 = 0
                    _ = Darwin.waitpid(targetPid, &status, WNOHANG)
                }
            }

            // 延时清理临时无痕 Profile，确保浏览器释放文件锁
            if let dir = tempSessionDir {
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5) {
                    try? FileManager.default.removeItem(at: dir)
                }
            }
        }
    }

    init(store: ProfileStore) {
        self.store = store
        refreshInstalledApps()
    }

    func refreshInstalledApps() {
        let custom = store.loadWorkspace().settings.customApps
        discoveredApps = DesktopAppPolicy.discoverInstalledApps(customApps: custom)
    }

    /// 隔离启动指定桌面应用（自动感知当前是否已开启全机防泄露隧道）。
    func launch(
        app: DesktopAppDescriptor,
        profile: ProxyProfile,
        startURLText: String,
        settings: AppSettings,
        activeTunnelRegion: BrowserRegion?
    ) async {
        guard !isLaunching else { return }
        guard app.installed else {
            lastError = "未在常见应用目录检测到「\(app.displayName)」，请先安装或通过自定义应用手动指定。"
            return
        }

        if app.kind == .curl {
            await runIsolatedCurlProbe(
                profile: profile,
                urlText: startURLText,
                settings: settings,
                viaSystemTunnel: activeTunnelRegion != nil
            )
            return
        }

        isLaunching = true
        lastError = nil
        lastStatusMessage = "正在为「\(app.displayName)」准备防泄露隔离环境…"
        defer { isLaunching = false }

        do {
            let validatedURLString: String
            if app.kind.needsStartURL {
                let raw = startURLText.trimmingCharacters(in: .whitespacesAndNewlines)
                let url = try Policy.validateBrowserURL(raw.isEmpty ? settings.defaultAuditURL : raw)
                validatedURLString = url.absoluteString
            } else {
                validatedURLString = settings.defaultAuditURL
            }

            // 0. 非全机隧道模式下，检查单实例桌面/Electron 应用是否已在外部未隔离运行，避免静默转交旧进程导致代理失效
            if activeTunnelRegion == nil,
               !app.kind.supportsChromiumCDP,
               app.bundlePath.hasSuffix(".app"),
               let bundleID = Bundle(path: app.bundlePath)?.bundleIdentifier,
               !bundleID.isEmpty {
                let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
                    .filter { !$0.isTerminated }
                if !running.isEmpty {
                    let pids = running.map { String($0.processIdentifier) }.joined(separator: ", ")
                    throw JingError.appIsolationFailed(
                        "检测到「\(app.displayName)」已有未隔离实例正在运行（PID \(pids)）。单实例 Electron/桌面应用在未开启全机隧道时会静默转交旧实例导致代理失效，请先完全退出（⌘Q）旧实例，或先开启「全机防泄露隧道」后再启动。"
                    )
                }
            }

            // 1. 可选离线代码签名检查（防止启动被篡改的应用副本）
            if settings.verifyAppCodeSignature && app.bundlePath.hasSuffix(".app") {
                try await verifyCodeSignature(bundlePath: app.bundlePath)
            }

            let sessionID = UUID()
            var localRelay: LocalRelayServer?
            var localMonitor: ExitRouteMonitor?
            var relayPort: UInt16?
            let resolvedRegion: BrowserRegion
            let viaSystemTunnel = (activeTunnelRegion != nil)

            if let tunnelRegion = activeTunnelRegion {
                // 叠加在全机 utun + pf 隧道之上：共享内核防漏，不再重复启二级中转
                resolvedRegion = tunnelRegion
            } else {
                // 独立免提权隔离模式：物理网卡强绑定 + 出口核验 + 专属回环中转 + 15 秒熔断
                let locked = try await netMonitor.resolveLockedInterface(strictSingleNIC: settings.strictSinglePhysicalNIC)
                let creds = try store.loadCredentials(for: profile.id)
                let proxyHost = profile.host
                let gatewayIP = try await Task.detached(priority: .userInitiated) {
                    try RawTcpStream.preResolveProxyGatewayIPv4(proxyHost)
                }.value
                let target = try ResolvedProxyTarget(profile: profile, resolvedIPv4: gatewayIP, credentials: creds)

                let dialer = UpstreamDialer(target: target, boundInterface: locked.nwInterface)
                let dns = SecureDnsClient(dialer: dialer)

                let lockedInfo = locked.info
                let strictNIC = settings.strictSinglePhysicalNIC
                let netMon = self.netMonitor
                let physCheck: ExitRouteMonitor.PhysicalCheck = {
                    PhysicalNetworkFilter.detectNetworkDrift(
                        locked: lockedInfo,
                        currentInterfaces: netMon.captureSnapshot().activeInterfaces,
                        strictSingleNIC: strictNIC
                    )
                }

                let monitor = try await ExitRouteMonitor.openLive(
                    dialer: dialer,
                    dns: dns,
                    stunRelay: nil,
                    physicalCheck: physCheck
                )
                let allowAllPorts = !app.kind.supportsChromiumCDP
                let relay = LocalRelayServer(
                    mode: .desktopApp(allowAllPorts: allowAllPorts),
                    dialer: dialer,
                    dns: dns,
                    monitor: monitor,
                    stunRelay: nil,
                    udpMode: .blockAll
                )
                let port = try await relay.start()
                localRelay = relay
                localMonitor = monitor
                relayPort = port
                resolvedRegion = monitor.region
            }

            // 2. 为 Chrome / Edge 创建独立临时无痕 Profile 目录
            var tempDir: URL?
            if app.kind.supportsChromiumCDP {
                let dir = AppGroupConfig.isolatedSessionsRootURL()
                    .appendingPathComponent("session-\(sessionID.uuidString.prefix(8))", isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                tempDir = dir
            }

            let env = DesktopAppPolicy.buildIsolatedEnvironment(
                base: ProcessInfo.processInfo.environment,
                localRelayPort: relayPort,
                region: settings.browserSyncLocaleAndTimezone ? resolvedRegion : nil
            )

            let spawnedPID: Int32
            var spawnedProc: Process?
            var cdpCtrl: ChromiumCdpController?

            if app.kind.supportsChromiumCDP, let userDir = tempDir {
                let useCdp = settings.browserSyncLocaleAndTimezone
                let args = DesktopAppPolicy.buildChromiumBrowserArguments(
                    userDataDir: userDir.path,
                    localRelayPort: relayPort,
                    region: useCdp ? resolvedRegion : nil,
                    useRemoteDebuggingPipe: useCdp,
                    initialURL: validatedURLString
                )

                if useCdp {
                    let ctrl = try ChromiumCdpController.spawn(
                        executablePath: app.executablePath,
                        arguments: args,
                        environment: env,
                        region: resolvedRegion
                    ) { [weak self] _ in
                        Task { @MainActor [weak self] in
                            self?.handleSessionExited(sessionID: sessionID, note: "浏览器窗口已关闭")
                        }
                    }
                    do {
                        try await ctrl.attachVerifyAndNavigate(targetURL: validatedURLString)
                    } catch {
                        ctrl.close()
                        _ = Darwin.kill(ctrl.childPID, SIGTERM)
                        localRelay?.stop()
                        localMonitor?.stopWatchdog()
                        try? FileManager.default.removeItem(at: userDir)
                        throw error
                    }
                    spawnedPID = ctrl.childPID
                    cdpCtrl = ctrl
                } else {
                    let proc = Process()
                    proc.executableURL = URL(fileURLWithPath: app.executablePath)
                    proc.arguments = args
                    proc.environment = env
                    proc.standardOutput = FileHandle.nullDevice
                    proc.standardError = FileHandle.nullDevice
                    try proc.run()
                    spawnedPID = proc.processIdentifier
                    spawnedProc = proc
                }
            } else {
                let args = DesktopAppPolicy.buildDesktopAppArguments(
                    isChromiumBased: app.isChromiumBased,
                    localRelayPort: relayPort,
                    region: settings.browserSyncLocaleAndTimezone ? resolvedRegion : nil
                )
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: app.executablePath)
                proc.arguments = args
                proc.environment = env
                proc.standardOutput = FileHandle.nullDevice
                proc.standardError = FileHandle.nullDevice
                try proc.run()
                spawnedPID = proc.processIdentifier
                spawnedProc = proc
            }

            let handle = SessionHandle(
                sessionID: sessionID,
                pid: spawnedPID,
                tempSessionDir: tempDir,
                process: spawnedProc,
                cdpController: cdpCtrl,
                relay: localRelay,
                monitor: localMonitor,
                stunRelay: nil
            )
            handles[sessionID] = handle

            let sessionRecord = RunningIsolatedAppSession(
                id: sessionID,
                appName: app.displayName,
                kind: app.kind,
                pid: spawnedPID,
                viaSystemTunnel: viaSystemTunnel,
                regionSummary: resolvedRegion.summary,
                startedAt: Date(),
                statusNote: viaSystemTunnel ? "叠加全机隧道运行中" : "独立回环中转运行中"
            )
            runningSessions.insert(sessionRecord, at: 0)
            lastStatusMessage = "已隔离启动「\(app.displayName)」（PID \(spawnedPID) · \(resolvedRegion.summary)）"

            // 3. 独立中转模式下，启动 15 秒出口/物理网卡看守，异常立即断流并结束受控进程
            localMonitor?.startWatchdog(
                intervalSeconds: ExitRouteMonitor.recheckIntervalSeconds,
                onTrip: { [weak self] reason in
                    Task { @MainActor [weak self] in
                        self?.lastError = "隔离会话「\(app.displayName)」已熔断并终止：\(reason)"
                        self?.terminateSession(id: sessionID)
                    }
                }
            )

            // 4. 轮询子进程存活，用户手动关闭目标软件后自动回收中转端口与临时无痕目录
            handle.exitWatchTask = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 1_500_000_000)
                    guard !Task.isCancelled else { break }
                    let alive: Bool
                    if let p = spawnedProc {
                        alive = p.isRunning
                    } else {
                        var wstatus: Int32 = 0
                        let reaped = Darwin.waitpid(spawnedPID, &wstatus, WNOHANG)
                        if reaped == spawnedPID || (reaped < 0 && errno == ECHILD) {
                            alive = false
                        } else {
                            alive = (Darwin.kill(spawnedPID, 0) == 0 || errno == EPERM)
                        }
                    }
                    if !alive {
                        await MainActor.run {
                            self?.handleSessionExited(sessionID: sessionID, note: "应用已退出并清理临时目录")
                        }
                        break
                    }
                }
            }
        } catch {
            lastError = error.localizedDescription
            lastStatusMessage = "隔离启动失败"
        }
    }

    /// 终止单个隔离会话并回收全部资源与临时无痕目录。
    func terminateSession(id: UUID) {
        if let handle = handles.removeValue(forKey: id) {
            handle.terminateAndCleanup()
        }
        runningSessions.removeAll { $0.id == id }
    }

    /// 终止全部正在运行的隔离会话（例如主应用退出或紧急停止）。
    func terminateAllSessions() {
        let all = Array(handles.values)
        handles.removeAll()
        runningSessions.removeAll()
        for h in all {
            h.terminateAndCleanup()
        }
    }

    // MARK: - 系统 curl 单次隔离 HTTPS HEAD 检测

    private func runIsolatedCurlProbe(
        profile: ProxyProfile,
        urlText: String,
        settings: AppSettings,
        viaSystemTunnel: Bool
    ) async {
        isLaunching = true
        lastError = nil
        lastCurlOutput = nil
        lastStatusMessage = "正在通过系统 curl 执行单次 HTTPS HEAD 隔离检测…"
        defer { isLaunching = false }

        var tempRelay: LocalRelayServer?
        var tempMonitor: ExitRouteMonitor?
        defer {
            tempMonitor?.stopWatchdog()
            tempRelay?.stop()
        }

        do {
            let raw = urlText.trimmingCharacters(in: .whitespacesAndNewlines)
            let url = try Policy.validateBrowserURL(raw.isEmpty ? settings.defaultAuditURL : raw)

            var port: UInt16?
            if !viaSystemTunnel {
                let locked = try await netMonitor.resolveLockedInterface(strictSingleNIC: settings.strictSinglePhysicalNIC)
                let creds = try store.loadCredentials(for: profile.id)
                let proxyHost = profile.host
                let gatewayIP = try await Task.detached(priority: .userInitiated) {
                    try RawTcpStream.preResolveProxyGatewayIPv4(proxyHost)
                }.value
                let target = try ResolvedProxyTarget(profile: profile, resolvedIPv4: gatewayIP, credentials: creds)
                let dialer = UpstreamDialer(target: target, boundInterface: locked.nwInterface)
                let dns = SecureDnsClient(dialer: dialer)
                let monitor = try await ExitRouteMonitor.openLive(dialer: dialer, dns: dns, stunRelay: nil)
                let relay = LocalRelayServer(
                    mode: .desktopApp(allowAllPorts: false),
                    dialer: dialer,
                    dns: dns,
                    monitor: monitor,
                    stunRelay: nil,
                    udpMode: .blockAll
                )
                port = try await relay.start()
                tempMonitor = monitor
                tempRelay = relay
            }

            let args = DesktopAppPolicy.buildCurlArguments(url: url, localRelayPort: port)
            var cleanEnv = DesktopAppPolicy.buildIsolatedEnvironment(
                base: ProcessInfo.processInfo.environment,
                localRelayPort: nil,
                region: nil
            )
            cleanEnv.removeValue(forKey: "CURL_HOME")
            let curlEnv = cleanEnv
            let result = await Task.detached { () -> (Int32, String) in
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
                proc.arguments = args
                proc.environment = curlEnv
                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    return (proc.terminationStatus, (out + "\n" + err).trimmingCharacters(in: .whitespacesAndNewlines))
                } catch {
                    return (-1, error.localizedDescription)
                }
            }.value

            lastCurlOutput = result.1
            if result.0 == 0 {
                lastStatusMessage = "curl 单次隔离探测成功（\(url.host ?? "")）"
            } else {
                lastError = "curl 探测返回非零退出码（\(result.0)）。"
                lastStatusMessage = "curl 探测未通过"
            }
        } catch {
            lastError = error.localizedDescription
            lastStatusMessage = "curl 隔离探测失败"
        }
    }

    // MARK: - 内部辅助

    private func handleSessionExited(sessionID: UUID, note: String) {
        if let handle = handles.removeValue(forKey: sessionID) {
            handle.terminateAndCleanup()
        }
        runningSessions.removeAll { $0.id == sessionID }
        lastStatusMessage = note
    }

    private func verifyCodeSignature(bundlePath: String) async throws {
        let status: (Int32, String) = await Task.detached {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            proc.arguments = ["--verify", "--no-strict", bundlePath]
            let errPipe = Pipe()
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = errPipe
            do {
                try proc.run()
                proc.waitUntilExit()
                let msg = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                return (proc.terminationStatus, msg)
            } catch {
                return (-1, error.localizedDescription)
            }
        }.value

        if status.0 != 0 {
            throw JingError.appIsolationFailed("应用代码签名离线校验未通过（\(status.1.prefix(120))）。若为自签/无签工具，可在设置中关闭签名校验。")
        }
    }
}
