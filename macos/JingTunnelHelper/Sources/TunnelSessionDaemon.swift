import Foundation
import Darwin
import JingCore

/// 全机隧道特权会话守护体（在 `--serve` 子进程中运行，零 `/Library/LaunchDaemons` 驻留）：
/// 1. 脱离调用终端会话（`setsid`），按配置拉起 `hev-socks5-tunnel`；
/// 2. 通过 `SystemNetworkManager` 配置 `utun`、防自环主机路由、split-default 路由、动态 DNS 与 `pf` 锚点；
/// 3. 启动仅限所属用户访问的 Unix Domain Socket 控制面（校验 `LOCAL_PEERPID` + 32 字节随机令牌）；
/// 4. 每秒看守主应用存活状态与 `hev-socks5-tunnel` 存活状态，关闭或异常退出时原子恢复全部网络状态。
final class TunnelSessionDaemon {
    private static let solLocal: Int32 = 0
    private static let localPeerPID: Int32 = 0x002

    private let config: HelperLaunchConfig
    private let netManager = SystemNetworkManager()
    private let stateLock = NSLock()

    private var hevProcess: Process?
    private var hevYamlTempPath: String?
    private var utunName: String = ""
    private var controlListenFd: Int32 = -1
    private var shouldStop = false
    private var isBlackholed = false

    private var sigTermSource: DispatchSourceSignal?
    private var sigIntSource: DispatchSourceSignal?

    init(config: HelperLaunchConfig) {
        self.config = config
    }

    func run() -> Int32 {
        _ = setsid()
        signal(SIGPIPE, SIG_IGN)
        installSignalHandlers()

        do {
            try config.validate()
            try startTunnelCore()
            writeReadyPayload(HelperReadyPayload(
                ok: true,
                utunInterface: utunName,
                daemonPID: getpid(),
                pfToken: netManager.currentPfToken,
                errorMessage: nil
            ))
            runEventLoop()
            cleanup()
            return 0
        } catch {
            cleanup()
            writeReadyPayload(HelperReadyPayload(
                ok: false,
                utunInterface: nil,
                daemonPID: nil,
                pfToken: nil,
                errorMessage: error.localizedDescription
            ))
            return 1
        }
    }

    // MARK: - 启动隧道数据面、路由、DNS、pf 与控制通道

    private func startTunnelCore() throws {
        let pinnedHevPath = try HelperSecureStorage.resolvePinnedHevBinaryPath()
        let runDir = try HelperSecureStorage.ensureSecureRootDirectory()

        let beforeUtuns = SystemNetworkManager.listUtunInterfaces()
        let preferredUtun = SystemNetworkManager.pickFreeUtunName()

        let hevYAML = try FirewallRuleBuilder.buildHevMacYAML(
            utunName: preferredUtun,
            localSocksPort: config.localSocksPort
        )
        let yamlPath = "\(runDir)/hev-\(getpid()).yml"
        guard let yamlData = hevYAML.data(using: .ascii) else {
            throw JingError.helperUnavailable("生成的 hev-socks5-tunnel YAML 包含非 ASCII 字符。")
        }
        try HelperSecureStorage.writeSecureRootFile(data: yamlData, toPath: yamlPath)
        self.hevYamlTempPath = yamlPath

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: pinnedHevPath)
        proc.arguments = [yamlPath]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        self.hevProcess = proc

        guard let detectedUtun = SystemNetworkManager.waitForUtun(
            preferred: preferredUtun,
            beforeSet: beforeUtuns,
            timeoutSeconds: 4.5
        ) else {
            throw JingError.helperUnavailable("hev-socks5-tunnel 未能按期创建 macOS utun 虚拟网卡。")
        }
        self.utunName = detectedUtun

        try netManager.applyTunnelNetworking(
            config: config,
            utunName: detectedUtun,
            hevPID: proc.processIdentifier
        )

        try startControlSocket()
    }

    private func startControlSocket() throws {
        unlink(config.controlSocketPath)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw JingError.helperUnavailable("无法创建助手控制套接字。")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(config.controlSocketPath.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            Darwin.close(fd)
            throw JingError.helperUnavailable("控制套接字路径过长。")
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: pathBytes.count) { dst in
                for i in 0..<pathBytes.count {
                    dst[i] = pathBytes[i]
                }
            }
        }

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0, Darwin.listen(fd, 8) == 0 else {
            Darwin.close(fd)
            throw JingError.helperUnavailable("监听助手控制套接字失败（errno=\(errno)）。")
        }

        // 仅允许发起隧道的当前桌面用户访问套接字（0600 + chown ownerUID:ownerGID）
        _ = chown(config.controlSocketPath, uid_t(config.ownerUID), gid_t(config.ownerGID))
        _ = chmod(config.controlSocketPath, 0o600)

        var tv = timeval(tv_sec: 1, tv_usec: 0)
        _ = withUnsafePointer(to: &tv) {
            Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }

        controlListenFd = fd
    }

    private func runEventLoop() {
        var lastDnsCheck = Date.distantPast
        while !isStopping() {
            // 1. 看守主应用是否仍在运行（主应用异常崩溃时自动清理 pf/DNS/路由，绝不残留断网状态）
            if Darwin.kill(config.parentPID, 0) != 0 && errno == ESRCH {
                requestStop()
                break
            }

            // 2. 若 hev-socks5-tunnel 异常退出，立即将 pf 切入黑洞模式防止任何明文流量泄露
            if let proc = hevProcess, !proc.isRunning, !getBlackholed() {
                setBlackholed(true)
                try? netManager.enterBlackholeMode()
            } else if !getBlackholed() && Date().timeIntervalSince(lastDnsCheck) >= 2.0 {
                // 守护内存态虚拟 DNS（兼容 Setup: 手动 DNS 且内部已按 10 秒冷却限频刷新 mDNSResponder）
                lastDnsCheck = Date()
                netManager.ensureDynamicDnsPinned()
            }

            // 3. 阻塞至多 1 秒等待主应用控制指令（status / blackhole / stop）
            guard controlListenFd >= 0 else {
                usleep(250_000)
                continue
            }
            let clientFd = Darwin.accept(controlListenFd, nil, nil)
            if clientFd < 0 {
                continue
            }
            handleControlClient(clientFd)
            Darwin.close(clientFd)
        }
    }

    private func handleControlClient(_ clientFd: Int32) {
        var noSigPipe: Int32 = 1
        _ = withUnsafePointer(to: &noSigPipe) {
            Darwin.setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, $0, socklen_t(MemoryLayout<Int32>.size))
        }
        var rcvTv = timeval(tv_sec: 2, tv_usec: 0)
        _ = withUnsafePointer(to: &rcvTv) {
            Darwin.setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
        }

        // 校验对端真实 PID 为授权主应用进程（或 root 本身）
        var peerPid: pid_t = 0
        var peerLen = socklen_t(MemoryLayout<pid_t>.size)
        let pidOK = withUnsafeMutablePointer(to: &peerPid) {
            Darwin.getsockopt(clientFd, Self.solLocal, Self.localPeerPID, $0, &peerLen) == 0
        }
        guard pidOK && (peerPid == config.parentPID || peerPid == getpid()) else {
            return
        }

        var buffer = [UInt8](repeating: 0, count: 4096)
        let bufLen = buffer.count
        let n = Darwin.read(clientFd, &buffer, bufLen)
        guard n > 0 else { return }
        let reqData = Data(buffer[0..<n])
        guard let req = try? JSONDecoder().decode(HelperControlRequest.self, from: reqData),
              req.token == config.controlToken else {
            sendControlResponse(HelperControlResponse(
                ok: false,
                running: !isStopping(),
                blackholed: getBlackholed(),
                hevAlive: hevProcess?.isRunning ?? false,
                utunInterface: utunName,
                message: "令牌校验未通过。"
            ), to: clientFd)
            return
        }

        switch req.action {
        case "status":
            let alive = hevProcess?.isRunning ?? false
            sendControlResponse(HelperControlResponse(
                ok: true,
                running: !isStopping(),
                blackholed: getBlackholed(),
                hevAlive: alive,
                utunInterface: utunName,
                message: getBlackholed() ? "已处于 pf 黑洞熔断保护状态。" : (alive ? "全机隧道运行正常。" : "TUN 转发进程异常退出。")
            ), to: clientFd)

        case "blackhole":
            setBlackholed(true)
            var msg = "已切换至 pf 黑洞熔断态，全部非回环出站流量已封堵。"
            do {
                try netManager.enterBlackholeMode()
            } catch {
                msg = "切换 pf 黑洞态失败：\(error.localizedDescription)"
            }
            sendControlResponse(HelperControlResponse(
                ok: true,
                running: true,
                blackholed: true,
                hevAlive: hevProcess?.isRunning ?? false,
                utunInterface: utunName,
                message: msg
            ), to: clientFd)

        case "stop":
            requestStop()
            sendControlResponse(HelperControlResponse(
                ok: true,
                running: false,
                blackholed: false,
                hevAlive: false,
                utunInterface: utunName,
                message: "正在安全关闭全机隧道并还原系统网络。"
            ), to: clientFd)

        default:
            sendControlResponse(HelperControlResponse(
                ok: false,
                running: !isStopping(),
                blackholed: getBlackholed(),
                hevAlive: hevProcess?.isRunning ?? false,
                utunInterface: utunName,
                message: "未知控制指令。"
            ), to: clientFd)
        }
    }

    private func sendControlResponse(_ resp: HelperControlResponse, to fd: Int32) {
        guard let data = try? JSONEncoder().encode(resp) else { return }
        data.withUnsafeBytes { raw in
            guard let ptr = raw.baseAddress else { return }
            _ = Darwin.write(fd, ptr, data.count)
        }
    }

    private func cleanup() {
        if controlListenFd >= 0 {
            Darwin.close(controlListenFd)
            controlListenFd = -1
        }
        unlink(config.controlSocketPath)

        // 先撤销 pf、DNS 与路由，再优雅终止 hev-socks5-tunnel
        netManager.teardown()

        if let proc = hevProcess {
            if proc.isRunning {
                proc.terminate()
                let deadline = Date().addingTimeInterval(2.0)
                while proc.isRunning && Date() < deadline {
                    usleep(50_000)
                }
                if proc.isRunning {
                    _ = Darwin.kill(proc.processIdentifier, SIGKILL)
                }
            }
            hevProcess = nil
        }

        if let yaml = hevYamlTempPath {
            try? FileManager.default.removeItem(atPath: yaml)
            hevYamlTempPath = nil
        }
    }

    private func writeReadyPayload(_ payload: HelperReadyPayload) {
        guard let data = try? JSONEncoder().encode(payload) else { return }
        let url = URL(fileURLWithPath: config.readyFilePath)
        try? data.write(to: url, options: [.atomic])
        _ = chown(config.readyFilePath, uid_t(config.ownerUID), gid_t(config.ownerGID))
        _ = chmod(config.readyFilePath, 0o600)
    }

    private func installSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let queue = DispatchQueue(label: "com.jingchuang.helper.signals")

        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        term.setEventHandler { [weak self] in self?.requestStop() }
        term.resume()
        self.sigTermSource = term

        let intr = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
        intr.setEventHandler { [weak self] in self?.requestStop() }
        intr.resume()
        self.sigIntSource = intr
    }

    private func requestStop() {
        stateLock.lock()
        shouldStop = true
        stateLock.unlock()
    }

    private func isStopping() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return shouldStop
    }

    private func setBlackholed(_ value: Bool) {
        stateLock.lock()
        isBlackholed = value
        stateLock.unlock()
    }

    private func getBlackholed() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isBlackholed
    }
}
