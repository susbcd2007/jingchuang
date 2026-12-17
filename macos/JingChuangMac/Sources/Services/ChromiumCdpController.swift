import Foundation
import Darwin
import JingCore

/// macOS POSIX 匿名管道 Chromium 调试控制器（1:1 复刻 Windows 桌面版 `Browser.cs`）：
/// 通过 `posix_spawn` 将两条匿名管道精确映射至子进程的 `fd 3`（读命令）与 `fd 4`（写回执），
/// 不监听任何本地调试端口，同步覆盖主页面、跨进程 iframe 与 Web Worker / SharedWorker 的时区和首选语言。
final class ChromiumCdpController: @unchecked Sendable {
    let childPID: pid_t
    private let region: BrowserRegion
    private let toBrowserFd: Int32
    private let fromBrowserFd: Int32
    private let lock = NSLock()
    private let writeLock = NSLock()
    private let readerQueue = DispatchQueue(label: "com.jingchuang.cdp.reader", qos: .userInitiated)

    private var nextCommandID: Int = 0
    private var pending: [Int: CheckedContinuation<[String: Any], Error>] = [:]
    private var activeSessions: Set<String> = []
    private var cachedUserAgent: String?
    private var firstPageContinuation: CheckedContinuation<String, Error>?
    private var firstPageResolved: String?
    private var isClosed = false
    private var faultReason: String?
    private var onFault: (@Sendable (String) -> Void)?

    private init(
        childPID: pid_t,
        region: BrowserRegion,
        toBrowserFd: Int32,
        fromBrowserFd: Int32,
        onFault: (@Sendable (String) -> Void)?
    ) {
        self.childPID = childPID
        self.region = region
        self.toBrowserFd = toBrowserFd
        self.fromBrowserFd = fromBrowserFd
        self.onFault = onFault
    }

    /// 使用 `posix_spawn` 启动带 `--remote-debugging-pipe`（fd 3/4）的隔离 Chrome / Edge 实例。
    static func spawn(
        executablePath: String,
        arguments: [String],
        environment: [String: String],
        region: BrowserRegion,
        onFault: (@Sendable (String) -> Void)? = nil
    ) throws -> ChromiumCdpController {
        var toPipe: [Int32] = [-1, -1]
        var fromPipe: [Int32] = [-1, -1]
        guard Darwin.pipe(&toPipe) == 0 else {
            throw JingError.appIsolationFailed("无法创建浏览器匿名控制写入管道。")
        }
        guard Darwin.pipe(&fromPipe) == 0 else {
            Darwin.close(toPipe[0]); Darwin.close(toPipe[1])
            throw JingError.appIsolationFailed("无法创建浏览器匿名控制读取管道。")
        }

        // 关键安全迁移：先将子进程所需的管道端移动到 >= 5 的描述符，防止 dup2 到 fd 3/4 时彼此覆盖。
        let childReadFd = relocateAboveFour(toPipe[0])
        let parentWriteFd = relocateAboveFour(toPipe[1])
        let parentReadFd = relocateAboveFour(fromPipe[0])
        let childWriteFd = relocateAboveFour(fromPipe[1])

        guard childReadFd >= 5, parentWriteFd >= 5, parentReadFd >= 5, childWriteFd >= 5 else {
            if childReadFd >= 0 { Darwin.close(childReadFd) }
            if parentWriteFd >= 0 { Darwin.close(parentWriteFd) }
            if parentReadFd >= 0 { Darwin.close(parentReadFd) }
            if childWriteFd >= 0 { Darwin.close(childWriteFd) }
            throw JingError.appIsolationFailed("迁移匿名管道描述符失败。")
        }

        var actions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else {
            Darwin.close(childReadFd)
            Darwin.close(parentWriteFd)
            Darwin.close(parentReadFd)
            Darwin.close(childWriteFd)
            throw JingError.appIsolationFailed("初始化子进程文件动作表失败。")
        }
        defer { posix_spawn_file_actions_destroy(&actions) }

        // 配合 POSIX_SPAWN_CLOEXEC_DEFAULT：仅显式打开标准流 (/dev/null) 并映射 fd 3/4，
        // 其余全部描述符（含父端管道与网络套接字）在子进程 exec 时自动关闭，零 fcntl 可变参调用。
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_adddup2(&actions, childReadFd, 3)
        posix_spawn_file_actions_adddup2(&actions, childWriteFd, 4)
        posix_spawn_file_actions_addclose(&actions, childReadFd)
        posix_spawn_file_actions_addclose(&actions, childWriteFd)

        var attr: posix_spawnattr_t?
        guard posix_spawnattr_init(&attr) == 0 else {
            Darwin.close(childReadFd)
            Darwin.close(parentWriteFd)
            Darwin.close(parentReadFd)
            Darwin.close(childWriteFd)
            throw JingError.appIsolationFailed("初始化子进程属性失败。")
        }
        defer { posix_spawnattr_destroy(&attr) }

        guard posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0 else {
            Darwin.close(childReadFd)
            Darwin.close(parentWriteFd)
            Darwin.close(parentReadFd)
            Darwin.close(childWriteFd)
            throw JingError.appIsolationFailed("设置子进程 POSIX_SPAWN_CLOEXEC_DEFAULT 标志失败。")
        }

        let argvStrings = [executablePath] + arguments
        let envStrings = environment.map { "\($0.key)=\($0.value)" }

        let cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) } + [nil]
        let cEnvp: [UnsafeMutablePointer<CChar>?] = envStrings.map { strdup($0) } + [nil]
        defer {
            for ptr in cArgv { free(ptr) }
            for ptr in cEnvp { free(ptr) }
        }

        var pid: pid_t = 0
        let spawnStatus = posix_spawn(&pid, executablePath, &actions, &attr, cArgv, cEnvp)

        // 无论成败，立即关闭父进程持有的子端描述符副本
        Darwin.close(childReadFd)
        Darwin.close(childWriteFd)

        guard spawnStatus == 0, pid > 0 else {
            Darwin.close(parentWriteFd)
            Darwin.close(parentReadFd)
            throw JingError.appIsolationFailed("启动隔离浏览器进程失败（posix_spawn=\(spawnStatus)）。")
        }

        let controller = ChromiumCdpController(
            childPID: pid,
            region: region,
            toBrowserFd: parentWriteFd,
            fromBrowserFd: parentReadFd,
            onFault: onFault
        )
        controller.startReaderLoop()
        return controller
    }

    /// 接管初始空白页、强制应用并校验出口时区与语言，确认一致后再导航到目标网址。
    func attachVerifyAndNavigate(targetURL: String) async throws {
        _ = await resolveBrowserUserAgent()
        _ = try await send(method: "Target.setAutoAttach", params: CdpProtocolCodec.rootAutoAttachParams())
        let mainSession = try await waitForInitialBlankPage(timeoutSeconds: 20.0)
        try await checkRegion(sessionId: mainSession)

        if targetURL != "about:blank" {
            let nav = try await send(
                method: "Page.navigate",
                params: ["url": targetURL],
                sessionId: mainSession
            )
            if let errText = nav["errorText"] as? String, !errText.isEmpty {
                throw JingError.appIsolationFailed("浏览器导航失败（\(errText)），请检查住宅节点或网址。")
            }
        }
    }

    /// 关闭匿名管道并释放全部挂起回调。
    func close() {
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        isClosed = true
        let pendingList = Array(pending.values)
        pending.removeAll()
        let firstCont = firstPageContinuation
        firstPageContinuation = nil
        activeSessions.removeAll()
        onFault = nil
        lock.unlock()

        Darwin.close(toBrowserFd)
        Darwin.close(fromBrowserFd)

        firstCont?.resume(throwing: JingError.cancelled)
        for cont in pendingList {
            cont.resume(throwing: JingError.cancelled)
        }
    }

    // MARK: - CDP 命令收发与目标配置

    @discardableResult
    private func send(
        method: String,
        params: [String: Any] = [:],
        sessionId: String? = nil
    ) async throws -> [String: Any] {
        lock.lock()
        if isClosed {
            let err = faultReason ?? "浏览器控制通道已关闭。"
            lock.unlock()
            throw JingError.appIsolationFailed(err)
        }
        nextCommandID += 1
        let cmdID = nextCommandID
        lock.unlock()

        let frame = try CdpProtocolCodec.encodeCommand(id: cmdID, method: method, params: params, sessionId: sessionId)

        let rawResponse: [String: Any] = try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if isClosed {
                lock.unlock()
                cont.resume(throwing: JingError.appIsolationFailed("浏览器控制通道已关闭。"))
                return
            }
            pending[cmdID] = cont
            lock.unlock()

            let writeOK = writeAll(frame)
            if !writeOK {
                lock.lock()
                let removed = pending.removeValue(forKey: cmdID)
                lock.unlock()
                removed?.resume(throwing: JingError.appIsolationFailed("向浏览器控制管道写入指令失败（\(method)）。"))
                return
            }

            readerQueue.asyncAfter(deadline: .now() + 12.0) { [weak self] in
                guard let self = self else { return }
                self.lock.lock()
                let timedOut = self.pending.removeValue(forKey: cmdID)
                self.lock.unlock()
                timedOut?.resume(throwing: JingError.timeout("浏览器时区操作超时（\(method)）。"))
            }
        }

        if let errDict = rawResponse["error"] as? [String: Any] {
            let msg = errDict["message"] as? String ?? "未知错误"
            throw JingError.appIsolationFailed("浏览器拒绝 CDP 指令（\(method): \(msg)）。")
        }
        return (rawResponse["result"] as? [String: Any]) ?? [:]
    }

    private func evaluate(sessionId: String, js: String) async throws -> String {
        let res = try await send(
            method: "Runtime.evaluate",
            params: [
                "expression": js,
                "returnByValue": true,
                "awaitPromise": true
            ],
            sessionId: sessionId
        )
        if res["exceptionDetails"] != nil {
            throw JingError.appIsolationFailed("无法读取浏览器的实际时区与语言。")
        }
        let resultObj = res["result"] as? [String: Any]
        return resultObj?["value"] as? String ?? ""
    }

    private func checkRegion(sessionId: String) async throws {
        let actual = try await evaluate(
            sessionId: sessionId,
            js: "[navigator.language,navigator.languages[0],Intl.DateTimeFormat().resolvedOptions().timeZone].join('|')"
        )
        let expected = "\(region.language)|\(region.language)|\(region.timeZone)"
        if actual.caseInsensitiveCompare(expected) != .orderedSame {
            throw JingError.appIsolationFailed("浏览器首选语言或时区（\(actual)）与出口地区（\(expected)）不一致，已阻止继续访问。")
        }

        if !(try await formattingMatches(sessionId: sessionId)) {
            for candidate in CdpProtocolCodec.localeCandidates(for: region.language) {
                _ = try? await send(
                    method: "Emulation.setLocaleOverride",
                    params: ["locale": candidate],
                    sessionId: sessionId
                )
                if (try? await formattingMatches(sessionId: sessionId)) == true {
                    return
                }
            }
        }
    }

    private func formattingMatches(sessionId: String) async throws -> Bool {
        let js = """
        (() => {
          const same = (t) => { const x = new Intl.Locale(t).maximize(); return x.language + '-' + x.region; };
          const expected = same(navigator.language);
          return String(same(Intl.DateTimeFormat().resolvedOptions().locale) === expected && same(Intl.NumberFormat().resolvedOptions().locale) === expected);
        })()
        """
        return try await evaluate(sessionId: sessionId, js: js) == "true"
    }

    private func configureAttachedTarget(sessionId: String, kind: String, url: String, paused: Bool) async {
        let isWorker = CdpProtocolCodec.isWorkerKind(kind)
        var needTzVerify = false
        do {
            if kind == "page" || kind == "iframe" || isWorker {
                do {
                    _ = try await send(
                        method: "Emulation.setTimezoneOverride",
                        params: ["timezoneId": region.timeZone],
                        sessionId: sessionId
                    )
                } catch {
                    needTzVerify = true
                }
                if let primaryLocale = CdpProtocolCodec.localeCandidates(for: region.language).first {
                    _ = try? await send(
                        method: "Emulation.setLocaleOverride",
                        params: ["locale": primaryLocale],
                        sessionId: sessionId
                    )
                }
                let ua = await resolveBrowserUserAgent()
                _ = try? await send(
                    method: "Emulation.setUserAgentOverride",
                    params: [
                        "userAgent": ua,
                        "acceptLanguage": region.acceptLanguageHeader
                    ],
                    sessionId: sessionId
                )
                if !isWorker {
                    _ = try await send(
                        method: "Target.setAutoAttach",
                        params: CdpProtocolCodec.childAutoAttachParams(),
                        sessionId: sessionId
                    )
                }
            }

            if paused {
                _ = try await send(method: "Runtime.runIfWaitingForDebugger", sessionId: sessionId)
            }

            if needTzVerify {
                let currentTz = try await evaluate(sessionId: sessionId, js: "Intl.DateTimeFormat().resolvedOptions().timeZone")
                if currentTz.caseInsensitiveCompare(region.timeZone) != .orderedSame {
                    throw JingError.appIsolationFailed("渲染进程时区覆盖失败。")
                }
            }

            if kind == "page" {
                try await checkRegion(sessionId: sessionId)
                if url.isEmpty || url == "about:blank" {
                    resolveFirstPage(sessionId)
                }
            } else if isWorker && (url.hasPrefix("https://") || url.hasPrefix("blob:https://")) {
                let wz = try await evaluate(sessionId: sessionId, js: "Intl.DateTimeFormat().resolvedOptions().timeZone")
                if wz.caseInsensitiveCompare(region.timeZone) != .orderedSame {
                    throw JingError.appIsolationFailed("Worker 时区与出口地区不一致。")
                }
            }
        } catch {
            lock.lock()
            let stillActive = !isClosed && activeSessions.contains(sessionId)
            lock.unlock()
            guard stillActive else { return }
            if isWorker && !(url.hasPrefix("https://") || url.hasPrefix("blob:https://")) {
                return
            }
            fail(reason: "隔离浏览器时区/语言校验中断：\(error.localizedDescription)")
        }
    }

    private func waitForInitialBlankPage(timeoutSeconds: TimeInterval) async throws -> String {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if let existing = firstPageResolved {
                lock.unlock()
                cont.resume(returning: existing)
                return
            }
            if isClosed {
                let msg = faultReason ?? "浏览器已关闭。"
                lock.unlock()
                cont.resume(throwing: JingError.appIsolationFailed(msg))
                return
            }
            firstPageContinuation = cont
            lock.unlock()

            readerQueue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                guard let self = self else { return }
                self.lock.lock()
                let pendingFirst = self.firstPageContinuation
                self.firstPageContinuation = nil
                self.lock.unlock()
                pendingFirst?.resume(throwing: JingError.timeout("浏览器未能建立可验证的初始空白页。"))
            }
        }
    }

    private func resolveFirstPage(_ sessionId: String) {
        lock.lock()
        if firstPageResolved == nil {
            firstPageResolved = sessionId
        }
        let cont = firstPageContinuation
        firstPageContinuation = nil
        lock.unlock()
        cont?.resume(returning: sessionId)
    }

    private func startReaderLoop() {
        readerQueue.async { [weak self] in
            guard let self = self else { return }
            var buffer = [UInt8](repeating: 0, count: 16384)
            var accumulator = CdpProtocolCodec.FrameAccumulator()

            let readCapacity = buffer.count
            while true {
                let n = Darwin.read(self.fromBrowserFd, &buffer, readCapacity)
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if n == 0 { break }
                do {
                    let frames = try accumulator.append(Data(buffer[0..<n]))
                    for frameData in frames {
                        if let obj = try? JSONSerialization.jsonObject(with: frameData) as? [String: Any] {
                            self.handleIncomingMessage(obj)
                        }
                    }
                } catch {
                    self.fail(reason: error.localizedDescription)
                    return
                }
            }
            self.fail(reason: "隔离浏览器控制管道已关闭。")
        }
    }

    private func handleIncomingMessage(_ msg: [String: Any]) {
        if let id = msg["id"] as? Int {
            lock.lock()
            let cont = pending.removeValue(forKey: id)
            lock.unlock()
            cont?.resume(returning: msg)
            return
        }

        guard let method = msg["method"] as? String,
              let params = msg["params"] as? [String: Any] else {
            return
        }
        let sessionId = params["sessionId"] as? String ?? ""

        if method == "Target.detachedFromTarget" {
            lock.lock()
            activeSessions.remove(sessionId)
            lock.unlock()
            return
        }

        guard method == "Target.attachedToTarget", !sessionId.isEmpty else { return }
        let targetInfo = params["targetInfo"] as? [String: Any] ?? [:]
        let kind = targetInfo["type"] as? String ?? ""
        let url = targetInfo["url"] as? String ?? ""
        let paused = (params["waitingForDebugger"] as? Bool) ?? false

        lock.lock()
        activeSessions.insert(sessionId)
        lock.unlock()

        Task { [weak self] in
            await self?.configureAttachedTarget(sessionId: sessionId, kind: kind, url: url, paused: paused)
        }
    }

    private func fail(reason: String) {
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        isClosed = true
        faultReason = reason
        let pendingList = Array(pending.values)
        pending.removeAll()
        let firstCont = firstPageContinuation
        firstPageContinuation = nil
        let cb = onFault
        onFault = nil
        lock.unlock()

        firstCont?.resume(throwing: JingError.appIsolationFailed(reason))
        for cont in pendingList {
            cont.resume(throwing: JingError.appIsolationFailed(reason))
        }
        cb?(reason)
    }

    private func writeAll(_ data: Data) -> Bool {
        writeLock.lock()
        defer { writeLock.unlock() }
        return data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            var written = 0
            while written < data.count {
                let n = Darwin.write(toBrowserFd, base.advanced(by: written), data.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                if n == 0 { return false }
                written += n
            }
            return true
        }
    }

    private func resolveBrowserUserAgent() async -> String {
        lock.lock()
        let existing = cachedUserAgent
        lock.unlock()
        if let existing = existing, !existing.isEmpty {
            return existing
        }
        if let res = try? await send(method: "Browser.getVersion"),
           let ua = res["userAgent"] as? String,
           !ua.isEmpty {
            lock.lock()
            cachedUserAgent = ua
            lock.unlock()
            return ua
        }
        let fallback = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        lock.lock()
        if cachedUserAgent == nil {
            cachedUserAgent = fallback
        }
        let result = cachedUserAgent ?? fallback
        lock.unlock()
        return result
    }

    private static func relocateAboveFour(_ fd: Int32) -> Int32 {
        guard fd >= 0 else { return -1 }
        if fd >= 5 { return fd }
        var tempFds: [Int32] = []
        var relocated: Int32 = -1
        while true {
            let duped = Darwin.dup(fd)
            if duped < 0 {
                relocated = -1
                break
            }
            if duped >= 5 {
                relocated = duped
                break
            }
            tempFds.append(duped)
        }
        for tmp in tempFds {
            Darwin.close(tmp)
        }
        Darwin.close(fd)
        return relocated
    }
}
