import Foundation

/// 出口一致性基线与 15 秒周期巡检哨兵（1:1 复刻桌面版 ExitRoute.cs，并支持附加物理网卡漂移核验）：
/// - 启动前核对 IP123 + Cloudflare Trace（+ 住宅 STUN UDP）三方完全一致；
/// - 运行中每 15 秒复检物理网口、Cloudflare 与 STUN 公网 UDP，同时校验单调时钟与系统时钟防止休眠/时钟回拨绕过；
/// - 一旦发生网卡切换、出口漂移、UDP 不一致或超时失效，立即置位熔断标志并触发回调。
public final class ExitRouteMonitor: @unchecked Sendable {
    public static let recheckIntervalSeconds: TimeInterval = 15.0
    public static let expirySeconds: TimeInterval = 30.0

    public typealias Ip123Probe = @Sendable () async throws -> BrowserRegion
    public typealias CloudflareProbe = @Sendable () async throws -> (ip: String, colo: String)
    public typealias UdpProbe = @Sendable () async throws -> String
    public typealias PhysicalCheck = @Sendable () -> String?

    public let baselineIP: String
    public let region: BrowserRegion
    public let udpEnabled: Bool

    private let cloudflareProbe: CloudflareProbe
    private let udpProbe: UdpProbe?
    private let physicalCheck: PhysicalCheck?
    private let dohCounter: @Sendable () async -> Int
    private let clock = ContinuousClock()
    private let lock = NSLock()

    private var lastCheckedMonotonic: ContinuousClock.Instant
    private var lastCheckedWall: Date
    private var lastColo: String
    private var _udpVerified: Bool = false
    private var _trippedReason: String?
    private var watchdogTask: Task<Void, Never>?

    private init(
        region: BrowserRegion,
        colo: String,
        udpEnabled: Bool,
        udpVerified: Bool,
        cloudflareProbe: @escaping CloudflareProbe,
        udpProbe: UdpProbe?,
        physicalCheck: PhysicalCheck?,
        dohCounter: @escaping @Sendable () async -> Int
    ) {
        self.baselineIP = region.ip
        self.region = region
        self.lastColo = colo
        self.udpEnabled = udpEnabled
        self._udpVerified = udpVerified
        self.cloudflareProbe = cloudflareProbe
        self.udpProbe = udpProbe
        self.physicalCheck = physicalCheck
        self.dohCounter = dohCounter
        self.lastCheckedMonotonic = clock.now
        self.lastCheckedWall = Date()
    }

    /// 真实网络环境启动核验：经当前代理与加密 DoH 访问 IP123、Cloudflare 及（可选）STUN UDP。
    public static func openLive(
        dialer: UpstreamTunnelDialing,
        dns: SecureDnsClient,
        stunRelay: StunUdpRelay?,
        physicalCheck: PhysicalCheck? = nil
    ) async throws -> ExitRouteMonitor {
        let ip123Probe: Ip123Probe = {
            let text = try await fetchTextOverProxy(
                host: "ip123.in",
                path: "/ip.json",
                dialer: dialer,
                dns: dns
            )
            return try BrowserRegion.parse(jsonText: text)
        }
        let cfProbe: CloudflareProbe = {
            let text = try await fetchTextOverProxy(
                host: "www.cloudflare.com",
                path: "/cdn-cgi/trace",
                dialer: dialer,
                dns: dns
            )
            return try BrowserRegion.parseCloudflareTrace(text)
        }
        let udpProbe: UdpProbe? = stunRelay.map { relay in
            { try await relay.probePublicIPv4(using: dns) }
        }
        let monitor = try await open(
            ip123Probe: ip123Probe,
            cloudflareProbe: cfProbe,
            udpProbe: udpProbe,
            physicalCheck: physicalCheck,
            dohCounter: { await dns.completedCount }
        )
        stunRelay?.setExpectedBaselineIP(monitor.baselineIP)
        return monitor
    }

    /// 通用基线建立入口（支持单元测试注入模拟探针）。
    public static func open(
        ip123Probe: Ip123Probe,
        cloudflareProbe: @escaping CloudflareProbe,
        udpProbe: UdpProbe? = nil,
        physicalCheck: PhysicalCheck? = nil,
        dohCounter: @escaping @Sendable () async -> Int = { 2 }
    ) async throws -> ExitRouteMonitor {
        if let drift = physicalCheck?() {
            throw JingError.physicalNetworkChanged(drift)
        }

        let region: BrowserRegion
        do {
            region = try await ip123Probe()
        } catch let e as JingError {
            throw e
        } catch {
            throw JingError.exitUnavailable("无法经所选代理取得 IP123 公网 IPv4、时区或语言，已阻止启动。")
        }

        let cf: (ip: String, colo: String)
        do {
            cf = try await cloudflareProbe()
        } catch let e as JingError {
            throw e
        } catch {
            throw JingError.exitUnavailable("无法经所选代理核对 Cloudflare 出口，已阻止启动。")
        }

        guard cf.ip == region.ip else {
            throw JingError.exitMismatch("IP123 与 Cloudflare 观测到的出口 IP 不同，已阻止启动。请检查代理是否分流或轮换出口。")
        }

        var udpVerified = false
        if let udpProbe = udpProbe {
            let udpIP: String
            do {
                udpIP = try await udpProbe()
            } catch let e as JingError {
                throw e
            } catch {
                throw JingError.exitUnavailable("无法经住宅代理核对公网 UDP 出口，已阻止启动。")
            }
            guard udpIP == region.ip else {
                throw JingError.stunMismatch("住宅公网 UDP 与 TCP 出口不同，已阻止开启受控 UDP。请改用“严格拦截全部 UDP”。")
            }
            udpVerified = true
        }

        return ExitRouteMonitor(
            region: region,
            colo: cf.colo,
            udpEnabled: udpProbe != nil,
            udpVerified: udpVerified,
            cloudflareProbe: cloudflareProbe,
            udpProbe: udpProbe,
            physicalCheck: physicalCheck,
            dohCounter: dohCounter
        )
    }

    public var isHealthyNow: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isFreshLocked(maxSeconds: Self.expirySeconds)
    }

    public var trippedReason: String? {
        lock.lock()
        defer { lock.unlock() }
        return _trippedReason
    }

    public var isTripped: Bool {
        trippedReason != nil
    }

    public var udpVerified: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _udpVerified
    }

    public func trip(reason: String) {
        lock.lock()
        if _trippedReason == nil {
            _trippedReason = reason
        }
        lock.unlock()
    }

    /// 执行一次运行期出口与物理网卡复检：
    /// - 超过 30 秒未复检（如 macOS 休眠唤醒或管理员授权耗时较长）期间，`isHealthyNow` 始终保持 `false`（fail-closed）；
    /// - 本方法在尚未触发熔断的前提下，按启动基线 IP 重新核验物理网卡、Cloudflare 与受控 UDP：
    ///   若全部一致则刷新有效期；一旦发生 IP 漂移、UDP 不一致或探测异常，立即触发黑洞熔断。
    public func refresh() async throws {
        lock.lock()
        if let reason = _trippedReason {
            lock.unlock()
            throw JingError.killSwitchTripped(reason)
        }
        lock.unlock()

        if let drift = physicalCheck?() {
            trip(reason: drift)
            throw JingError.physicalNetworkChanged(drift)
        }

        let cf: (ip: String, colo: String)
        do {
            cf = try await cloudflareProbe()
        } catch {
            let reason = "运行期无法经代理核对 Cloudflare 出口，已切断转发。"
            trip(reason: reason)
            throw JingError.exitUnavailable(reason)
        }

        guard cf.ip == baselineIP else {
            let reason = "检测到出口 IP 与本次启动基线不同（发生漂移），已触发黑洞熔断。"
            trip(reason: reason)
            throw JingError.exitMismatch(reason)
        }

        var udpOK = false
        if let udpProbe = udpProbe {
            let udpIP: String
            do {
                udpIP = try await udpProbe()
            } catch {
                let reason = "运行期无法经住宅代理核对公网 UDP 出口，已切断转发。"
                trip(reason: reason)
                throw JingError.exitUnavailable(reason)
            }
            guard udpIP == baselineIP else {
                let reason = "检测到公网 UDP 出口与住宅 TCP 出口不一致，已触发黑洞熔断。"
                trip(reason: reason)
                throw JingError.stunMismatch(reason)
            }
            udpOK = true
        }

        lock.lock()
        defer { lock.unlock() }
        if let reason = _trippedReason {
            throw JingError.killSwitchTripped(reason)
        }
        lastColo = cf.colo
        if udpOK { _udpVerified = true }
        lastCheckedMonotonic = clock.now
        lastCheckedWall = Date()
    }

    public func startWatchdog(
        intervalSeconds: TimeInterval = ExitRouteMonitor.recheckIntervalSeconds,
        onHeartbeat: (@Sendable (ExitSnapshot) -> Void)? = nil,
        onTrip: @escaping @Sendable (String) -> Void
    ) {
        stopWatchdog()
        let task = Task { [weak self] in
            let sleepNanos = UInt64(max(1.0, intervalSeconds) * 1_000_000_000)
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: sleepNanos)
                } catch {
                    break
                }
                guard let self = self, !Task.isCancelled else { break }
                do {
                    try await self.refresh()
                    let snap = await self.currentSnapshot()
                    onHeartbeat?(snap)
                } catch {
                    let reason = self.trippedReason ?? error.localizedDescription
                    self.trip(reason: reason)
                    onTrip(reason)
                    break
                }
            }
        }
        lock.lock()
        watchdogTask = task
        lock.unlock()
    }

    public func stopWatchdog() {
        lock.lock()
        let task = watchdogTask
        watchdogTask = nil
        lock.unlock()
        task?.cancel()
    }

    public func currentSnapshot() async -> ExitSnapshot {
        let queries = await dohCounter()
        lock.lock()
        let colo = lastColo
        let verifiedAt = lastCheckedWall
        let udpOk = _udpVerified
        lock.unlock()
        return ExitSnapshot(
            maskedIP: ExitSnapshot.maskIPv4(baselineIP),
            countryCode: region.countryCode,
            regionName: region.regionName,
            city: region.city,
            language: region.language,
            timeZone: region.timeZone,
            zoneCorrected: region.zoneCorrected,
            cloudflareColo: colo,
            dohQueries: queries,
            udpEnabled: udpEnabled,
            udpVerified: udpOk,
            verifiedAt: verifiedAt
        )
    }

    public func expireForTesting() {
        lock.lock()
        lastCheckedWall = Date().addingTimeInterval(-(Self.expirySeconds + 5.0))
        lock.unlock()
    }

    private func isFreshLocked(maxSeconds: TimeInterval) -> Bool {
        if _trippedReason != nil { return false }
        let wallElapsed = Date().timeIntervalSince(lastCheckedWall)
        if wallElapsed < 0 || wallElapsed >= maxSeconds { return false }
        let monoDuration = lastCheckedMonotonic.duration(to: clock.now)
        let monoSeconds = Double(monoDuration.components.seconds) + Double(monoDuration.components.attoseconds) / 1e18
        return monoSeconds >= 0 && monoSeconds < maxSeconds
    }

    /// 经选定代理与加密 DoH 访问纯文本/JSON 诊断端点（不使用系统代理、系统 DNS 或重定向）。
    public static func fetchTextOverProxy(
        host: String,
        path: String,
        dialer: UpstreamTunnelDialing,
        dns: SecureDnsClient
    ) async throws -> String {
        let answer = try await dns.resolvePublicIPv4(host: host)
        let raw = try await dialer.openRawTunnel(toIPv4: answer.ipv4, port: 443, timeoutSeconds: 8.0)
        let reqText =
            "GET \(path) HTTP/1.1\r\n" +
            "Host: \(host)\r\n" +
            "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 JingChuang/1.0\r\n" +
            "Accept: application/json, text/plain\r\n" +
            "Accept-Encoding: identity\r\n" +
            "Cache-Control: no-cache\r\n" +
            "Connection: close\r\n\r\n"
        let rawResp = try await LoopbackTlsClient.exchangeHTTPS(
            over: raw,
            sniHost: host,
            httpRequest: Data(reqText.utf8),
            timeoutSeconds: 8.5
        )
        let body = try HttpResponseParser.parseBody(from: rawResp, requiredContentType: nil)
        guard let text = String(data: body, encoding: .utf8) else {
            throw JingError.gatewayBroken("诊断端点返回非 UTF-8 文本。")
        }
        return text
    }
}
