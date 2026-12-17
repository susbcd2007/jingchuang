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

    private struct InFlightEntry {
        let task: Task<DnsAnswer, Error>
        var activeCallers: Int
    }

    private let dialer: UpstreamTunnelDialing
    private let fixture: (@Sendable (Data) async throws -> Data)?
    private let clock = ContinuousClock()
    private var cache: [String: CacheEntry] = [:]
    private var inFlight: [String: InFlightEntry] = [:]
    private var completedQueries: Int = 0
    private var activeSlots: Int = 0
    private let maxConcurrentSlots = 6
    private var slotWaiters: [SlotWaiter] = []
    private var pendingEnqueueIDs: Set<UUID> = []
    private var cancelledWaiterIDs: Set<UUID> = []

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

        let task: Task<DnsAnswer, Error>
        if var existing = inFlight[host] {
            existing.activeCallers += 1
            inFlight[host] = existing
            task = existing.task
        } else {
            let created = Task<DnsAnswer, Error> {
                try await self.performLookup(host: host)
            }
            inFlight[host] = InFlightEntry(task: created, activeCallers: 1)
            task = created
        }

        defer {
            if var entry = inFlight[host], entry.task == task {
                entry.activeCallers -= 1
                if entry.activeCallers <= 0 {
                    inFlight.removeValue(forKey: host)
                    entry.task.cancel()
                } else {
                    inFlight[host] = entry
                }
            }
        }

        return try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            Task { await self.cancelInFlightIfSoleCaller(host: host, task: task) }
        }
    }

    private func cancelInFlightIfSoleCaller(host: String, task: Task<DnsAnswer, Error>) {
        if let entry = inFlight[host], entry.task == task, entry.activeCallers <= 1 {
            entry.task.cancel()
        }
    }

    private func performLookup(host: String) async throws -> DnsAnswer {
        try await acquireSlot()
        defer { releaseSlot() }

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
        if Task.isCancelled {
            throw JingError.cancelled
        }
        if activeSlots < maxConcurrentSlots {
            activeSlots += 1
            return
        }
        let waiterID = UUID()
        pendingEnqueueIDs.insert(waiterID)
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                pendingEnqueueIDs.remove(waiterID)
                if cancelledWaiterIDs.remove(waiterID) != nil || Task.isCancelled {
                    cont.resume(throwing: JingError.cancelled)
                    return
                }
                slotWaiters.append(SlotWaiter(id: waiterID, continuation: cont))
            }
        } onCancel: {
            Task { await self.cancelSlotWaiter(id: waiterID) }
        }
        // 若在 releaseSlot() 交接槽位的瞬间恰好被取消，立即归还槽位，防止槽位泄漏
        if Task.isCancelled {
            releaseSlot()
            throw JingError.cancelled
        }
    }

    private func cancelSlotWaiter(id: UUID) {
        if let idx = slotWaiters.firstIndex(where: { $0.id == id }) {
            let waiter = slotWaiters.remove(at: idx)
            waiter.continuation.resume(throwing: JingError.cancelled)
        } else if pendingEnqueueIDs.remove(id) != nil {
            cancelledWaiterIDs.insert(id)
        }
    }

    private func releaseSlot() {
        if !slotWaiters.isEmpty {
            // 原子交接槽位给队首等待者，不递减 activeSlots，避免并发窗口超额
            let next = slotWaiters.removeFirst()
            next.continuation.resume(returning: ())
        } else {
            activeSlots = max(0, activeSlots - 1)
        }
    }
}
