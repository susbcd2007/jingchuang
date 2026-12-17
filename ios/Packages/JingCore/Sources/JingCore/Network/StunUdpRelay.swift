import Foundation
import Network

/// 受控住宅公网 STUN UDP 中转（1:1 复刻桌面版 StunUdp.cs）：
/// 管理 RFC 1928 `UDP ASSOCIATE` 控制连接，仅转发 RFC 5389 STUN Binding 请求，
/// 并实时比对返回的公网 UDP 映射地址与本轮 TCP 住宅出口完全一致（不一致立即熔断）。
public final class StunUdpRelay: @unchecked Sendable {
    public let relayIPv4: String
    public let relayPort: UInt16

    private let controlStream: RawTcpStream
    private let udpConnection: NWConnection
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var pendingProbes: [String: PendingWaiter] = [:]
    private var isStopped = false
    private var _verifiedReplies: Int = 0
    private var _forwardedRequests: Int = 0
    private var expectedBaselineIP: String?
    private var onFault: (@Sendable (String) -> Void)?
    private var controlWatchTask: Task<Void, Never>?

    private struct PendingWaiter {
        let targetIPv4: String
        let targetPort: UInt16
        let continuation: OnceContinuation<(payload: Data, mappedIPv4: String)>
        let timer: DispatchWorkItem
    }

    public var verifiedReplies: Int {
        lock.lock()
        defer { lock.unlock() }
        return _verifiedReplies
    }

    public var forwardedRequests: Int {
        lock.lock()
        defer { lock.unlock() }
        return _forwardedRequests
    }

    private init(
        controlStream: RawTcpStream,
        relayIPv4: String,
        relayPort: UInt16,
        udpConnection: NWConnection,
        queue: DispatchQueue
    ) {
        self.controlStream = controlStream
        self.relayIPv4 = relayIPv4
        self.relayPort = relayPort
        self.udpConnection = udpConnection
        self.queue = queue
    }

    /// 打开住宅 SOCKS5 `UDP ASSOCIATE` 关联并启动控制流看守与上游 UDP 接收循环。
    public static func start(
        dialer: UpstreamTunnelDialing,
        onFault: (@Sendable (String) -> Void)? = nil
    ) async throws -> StunUdpRelay {
        let assoc = try await dialer.openUdpAssociate(timeoutSeconds: 9.0)
        guard let nwPort = NWEndpoint.Port(rawValue: assoc.relayPort) else {
            assoc.control.close()
            throw JingError.stunUnsupported
        }
        let queue = RawTcpStream.nextSharedQueue()
        let udpConn = NWConnection(
            to: .hostPort(host: NWEndpoint.Host(assoc.relayIPv4), port: nwPort),
            using: .udp
        )

        let relay = StunUdpRelay(
            controlStream: assoc.control,
            relayIPv4: assoc.relayIPv4,
            relayPort: assoc.relayPort,
            udpConnection: udpConn,
            queue: queue
        )
        relay.onFault = onFault

        let startCancelBox = CancelBox<Void>()
        do {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                    let once = OnceContinuation(cont)
                    let timer = DispatchWorkItem {
                        udpConn.stateUpdateHandler = nil
                        udpConn.cancel()
                        once.resume(throwing: JingError.timeout("住宅 UDP 中转通道建立超时。"))
                    }
                    guard startCancelBox.attach(once: once, timer: timer), !Task.isCancelled else {
                        timer.cancel()
                        once.resume(throwing: JingError.cancelled)
                        return
                    }
                    queue.asyncAfter(deadline: .now() + 5.0, execute: timer)
                    udpConn.stateUpdateHandler = { state in
                        switch state {
                        case .ready:
                            timer.cancel()
                            udpConn.stateUpdateHandler = nil
                            once.resume(returning: ())
                        case .failed(let err):
                            timer.cancel()
                            udpConn.stateUpdateHandler = nil
                            once.resume(throwing: JingError.gatewayBroken("住宅 UDP 通道失败：\(err.localizedDescription)"))
                        case .cancelled:
                            timer.cancel()
                            udpConn.stateUpdateHandler = nil
                            once.resume(throwing: JingError.cancelled)
                        default:
                            break
                        }
                    }
                    udpConn.start(queue: queue)
                }
            } onCancel: {
                startCancelBox.cancel(with: JingError.cancelled)
                relay.stop()
            }
        } catch {
            relay.stop()
            throw error
        }

        relay.startReceiveLoop()
        relay.startControlWatch()
        return relay
    }

    /// 绑定本轮核验后的 TCP 出口基线 IP；后续所有 STUN 响应均须严格一致。
    public func setExpectedBaselineIP(_ ip: String) {
        lock.lock()
        expectedBaselineIP = ip
        lock.unlock()
    }

    /// 主动向白名单 STUN 节点发送一次探针，返回住宅网关对应的公网 UDP IPv4。
    public func probePublicIPv4(using dns: SecureDnsClient) async throws -> String {
        var lastError: Error = JingError.exitUnavailable("无法经住宅代理核对公网 UDP 出口。")
        for endpoint in StunCatalog.probeEndpoints {
            if Task.isCancelled { throw JingError.cancelled }
            do {
                let answer = try await dns.resolvePublicIPv4(host: endpoint.host)
                let (packet, txKey) = StunCodec.buildBindingRequest()
                let result = try await exchangeStun(
                    txKey: txKey,
                    payload: packet,
                    targetIPv4: answer.ipv4,
                    targetPort: endpoint.port,
                    enforceBaseline: false,
                    timeoutSeconds: 3.5
                )
                return result.mappedIPv4
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// 转发来自受控应用的合法 STUN Binding 请求，并在返回前实时核验公网 UDP 出口与 TCP 基线一致。
    public func forwardBindingRequest(
        _ payload: Data,
        targetIPv4: String,
        targetPort: UInt16
    ) async throws -> Data {
        guard let txKey = StunCodec.isValidBindingRequest(payload) else {
            throw JingError.policyViolation("非法的 STUN Binding 请求报文，已丢弃。")
        }
        guard Policy.isCanonicalPublicIPv4(targetIPv4),
              StunCatalog.allowedPorts.contains(targetPort) else {
            throw JingError.policyViolation("非白名单 STUN 目标地址或端口，已阻断。")
        }
        let result = try await exchangeStun(
            txKey: txKey,
            payload: payload,
            targetIPv4: targetIPv4,
            targetPort: targetPort,
            enforceBaseline: true,
            timeoutSeconds: 4.0
        )
        return result.payload
    }

    public func stop() {
        lock.lock()
        if isStopped {
            lock.unlock()
            return
        }
        isStopped = true
        let waiters = Array(pendingProbes.values)
        pendingProbes.removeAll()
        let task = controlWatchTask
        controlWatchTask = nil
        lock.unlock()

        task?.cancel()
        controlStream.close()
        udpConnection.stateUpdateHandler = nil
        udpConnection.cancel()
        for w in waiters {
            w.timer.cancel()
            w.continuation.resume(throwing: JingError.cancelled)
        }
    }

    // MARK: - 内部收发与控制连接看守

    private func exchangeStun(
        txKey: String,
        payload: Data,
        targetIPv4: String,
        targetPort: UInt16,
        enforceBaseline: Bool,
        timeoutSeconds: TimeInterval
    ) async throws -> (payload: Data, mappedIPv4: String) {
        guard let wrapped = Socks5UdpPacket.wrap(ipv4: targetIPv4, port: targetPort, payload: payload) else {
            throw JingError.policyViolation("无法封装 SOCKS5 UDP 报文。")
        }

        let cancelBox = CancelBox<(payload: Data, mappedIPv4: String)>()
        let response = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<(payload: Data, mappedIPv4: String), Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem { [weak self] in
                    _ = self?.removePending(txKey: txKey)
                    once.resume(throwing: JingError.timeout("等待 STUN 响应超时。"))
                }

                guard cancelBox.attach(once: once, timer: timer), !Task.isCancelled else {
                    timer.cancel()
                    once.resume(throwing: JingError.cancelled)
                    return
                }

                lock.lock()
                if isStopped {
                    lock.unlock()
                    timer.cancel()
                    once.resume(throwing: JingError.stunControlClosed)
                    return
                }
                _forwardedRequests += 1
                pendingProbes[txKey] = PendingWaiter(
                    targetIPv4: targetIPv4,
                    targetPort: targetPort,
                    continuation: once,
                    timer: timer
                )
                lock.unlock()

                queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)
                udpConnection.send(content: wrapped, completion: .contentProcessed { [weak self] err in
                    if let err = err {
                        timer.cancel()
                        _ = self?.removePending(txKey: txKey)
                        once.resume(throwing: JingError.gatewayBroken("发送住宅 STUN UDP 失败：\(err.localizedDescription)"))
                    }
                })
            }
        } onCancel: { [weak self] in
            if let waiter = self?.removePending(txKey: txKey) {
                waiter.timer.cancel()
                waiter.continuation.resume(throwing: JingError.cancelled)
            }
            cancelBox.cancel(with: JingError.cancelled)
        }

        if enforceBaseline {
            lock.lock()
            let baseline = expectedBaselineIP
            lock.unlock()
            if let baseline = baseline, response.mappedIPv4 != baseline {
                let reason = "检测到公网 UDP 出口与住宅 TCP 出口不一致，已阻止 UDP 并触发熔断。"
                triggerFault(reason)
                throw JingError.stunMismatch(reason)
            }
        }
        return response
    }

    private func startReceiveLoop() {
        udpConnection.receiveMessage { [weak self] content, _, _, error in
            guard let self = self else { return }
            if let data = content, !data.isEmpty {
                self.handleUpstreamDatagram(data)
            }
            self.lock.lock()
            let stopped = self.isStopped
            self.lock.unlock()
            if stopped { return }
            if error != nil {
                self.triggerFault("住宅 UDP 接收通道中断，已触发熔断。")
                return
            }
            self.startReceiveLoop()
        }
    }

    private func handleUpstreamDatagram(_ data: Data) {
        guard let unwrapped = Socks5UdpPacket.unwrap(data) else { return }
        guard let parsed = StunCodec.parseBindingSuccess(unwrapped.payload) else { return }

        lock.lock()
        guard let waiter = pendingProbes[parsed.txKey] else {
            lock.unlock()
            return
        }
        // 核对回包来源 IP 与端口匹配原目标，防止 spoof 注入
        guard waiter.targetIPv4 == unwrapped.address, waiter.targetPort == unwrapped.port else {
            lock.unlock()
            return
        }
        pendingProbes.removeValue(forKey: parsed.txKey)
        let baseline = expectedBaselineIP
        if baseline == nil || baseline == parsed.mappedIPv4 {
            _verifiedReplies += 1
        }
        lock.unlock()

        waiter.timer.cancel()
        waiter.continuation.resume(returning: (unwrapped.payload, parsed.mappedIPv4))
    }

    private func startControlWatch() {
        controlWatchTask = Task { [weak self] in
            guard let self = self else { return }
            while !Task.isCancelled {
                do {
                    let chunk = try await self.controlStream.readSome(maxBytes: 64, timeoutSeconds: 300.0)
                    if chunk.isEmpty {
                        self.triggerFault(JingError.stunControlClosed.localizedDescription)
                        break
                    }
                } catch JingError.timeout(_) {
                    continue
                } catch {
                    self.triggerFault(JingError.stunControlClosed.localizedDescription)
                    break
                }
            }
        }
    }

    @discardableResult
    private func removePending(txKey: String) -> PendingWaiter? {
        lock.lock()
        let waiter = pendingProbes.removeValue(forKey: txKey)
        lock.unlock()
        waiter?.timer.cancel()
        return waiter
    }

    private func triggerFault(_ reason: String) {
        lock.lock()
        if isStopped {
            lock.unlock()
            return
        }
        let callback = onFault
        onFault = nil
        lock.unlock()
        stop()
        callback?(reason)
    }
}
