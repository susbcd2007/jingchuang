import Foundation

/// 加密 DNS 客户端（1:1 复刻桌面版 SecureDns.cs）：
/// 所有域名仅通过当前代理隧道直连 Cloudflare `1.1.1.1:443`（TLS SNI `cloudflare-dns.com`）以 RFC 8484 查询 A 记录，
/// 绝不调用系统解析器，拒绝私网与保留段 IP，并使用单调时钟驱动缓存过期。
public actor SecureDnsClient {
    public static let serverIP = "1.1.1.1"
    public static let tlsHost = "cloudflare-dns.com"

    private struct CacheEntry {
        let ipv4: String
        let expiresAt: ContinuousClock.Instant
    }

    private struct SlotWaiter {
        let id: UUID
        let continuation: CheckedContinuation<Void, Error>
    }

    private let dialer: UpstreamTunnelDialing
    private let fixture: (@Sendable (Data) async throws -> Data)?
    private let clock = ContinuousClock()
    private var cache: [String: CacheEntry] = [:]
    private var inFlight: [String: Task<DnsAnswer, Error>] = [:]
    private var inFlightCallers: [String: Set<UUID>] = [:]
    private var completedQueries: Int = 0
    private var activeSlots: Int = 0
    private let maxConcurrentSlots = 5
    private var slotWaiters: [SlotWaiter] = []

    public init(
        dialer: UpstreamTunnelDialing,
        fixture: (@Sendable (Data) async throws -> Data)? = nil
    ) {
        self.dialer = dialer
        self.fixture = fixture
    }

    public var completedCount: Int {
        completedQueries
    }

    public func clearCache() {
        cache.removeAll()
    }

    /// 解析公网域名的 A 记录并校验返回为公网 IPv4。
    public func resolvePublicIPv4(host rawHost: String) async throws -> DnsAnswer {
        let host = try Policy.validateHost(rawHost, allowPublicIP: false)
        let now = clock.now
        if let hit = cache[host], hit.expiresAt > now {
            let remaining = max(1, Int(now.duration(to: hit.expiresAt).components.seconds))
            return DnsAnswer(ipv4: hit.ipv4, ttl: min(remaining, 60))
        }

        let callerID = UUID()
        let task: Task<DnsAnswer, Error>
        if let existing = inFlight[host] {
            task = existing
        } else {
            let created = Task<DnsAnswer, Error> {
                try await self.performLookup(host: host)
            }
            inFlight[host] = created
            task = created
        }
        inFlightCallers[host, default: []].insert(callerID)

        defer {
            detachCaller(host: host, callerID: callerID, task: task, cancelIfLast: false)
        }
        return try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            Task { await self.detachCaller(host: host, callerID: callerID, task: task, cancelIfLast: true) }
        }
    }

    private func detachCaller(host: String, callerID: UUID, task: Task<DnsAnswer, Error>, cancelIfLast: Bool) {
        guard var callers = inFlightCallers[host], callers.remove(callerID) != nil else {
            return
        }
        if callers.isEmpty {
            inFlightCallers.removeValue(forKey: host)
            if inFlight[host] == task {
                inFlight.removeValue(forKey: host)
                if cancelIfLast {
                    task.cancel()
                }
            }
        } else {
            inFlightCallers[host] = callers
        }
    }

    private func performLookup(host: String) async throws -> DnsAnswer {
        try await acquireSlot()
        defer { releaseSlot() }
        try Task.checkCancellation()

        let queryPacket = try DnsWireCodec.buildAQuery(host: host)
        let responseBody: Data
        if let fixture = fixture {
            responseBody = try await fixture(queryPacket)
        } else {
            responseBody = try await exchangeDoH(queryPacket: queryPacket)
        }

        let answer = try DnsWireCodec.parseAResponse(responseBody, expectedHost: host)
        completedQueries += 1

        if answer.ttl > 0 {
            if cache.count >= 512 {
                cache.removeAll(keepingCapacity: true)
            }
            let boundedTTL = min(max(answer.ttl, 1), 60)
            cache[host] = CacheEntry(
                ipv4: answer.ipv4,
                expiresAt: clock.now.advanced(by: .seconds(boundedTTL))
            )
        }
        return answer
    }

    private func exchangeDoH(queryPacket: Data) async throws -> Data {
        let rawTunnel = try await dialer.openRawTunnel(toIPv4: Self.serverIP, port: 443, timeoutSeconds: 7.5)
        var head = "POST /dns-query HTTP/1.1\r\n"
        head += "Host: \(Self.tlsHost)\r\n"
        head += "Content-Type: application/dns-message\r\n"
        head += "Accept: application/dns-message\r\n"
        head += "Accept-Encoding: identity\r\n"
        head += "Connection: close\r\n"
        head += "Content-Length: \(queryPacket.count)\r\n\r\n"
        var req = Data(head.utf8)
        req.append(queryPacket)

        let rawResponse = try await LoopbackTlsClient.exchangeHTTPS(
            over: rawTunnel,
            sniHost: Self.tlsHost,
            httpRequest: req,
            timeoutSeconds: 7.5
        )
        return try HttpResponseParser.parseBody(from: rawResponse, requiredContentType: "application/dns-message")
    }

    private func acquireSlot() async throws {
        try Task.checkCancellation()
        if activeSlots < maxConcurrentSlots {
            activeSlots += 1
            return
        }
        let waiterID = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                if Task.isCancelled {
                    cont.resume(throwing: JingError.cancelled)
                    return
                }
                if activeSlots < maxConcurrentSlots && slotWaiters.isEmpty {
                    activeSlots += 1
                    cont.resume(returning: ())
                    return
                }
                slotWaiters.append(SlotWaiter(id: waiterID, continuation: cont))
            }
        } onCancel: {
            Task { await self.cancelWaiter(id: waiterID) }
        }
    }

    private func cancelWaiter(id: UUID) {
        if let idx = slotWaiters.firstIndex(where: { $0.id == id }) {
            let waiter = slotWaiters.remove(at: idx)
            waiter.continuation.resume(throwing: JingError.cancelled)
        }
    }

    private func releaseSlot() {
        if !slotWaiters.isEmpty {
            // 直接将当前槽位所有权移交队首等待者，不递减 activeSlots，防止 actor 重入导致并发突破上限
            let next = slotWaiters.removeFirst()
            next.continuation.resume(returning: ())
        } else {
            activeSlots = max(0, activeSlots - 1)
        }
    }
}
