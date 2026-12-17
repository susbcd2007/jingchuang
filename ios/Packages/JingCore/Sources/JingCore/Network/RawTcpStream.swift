import Foundation
import Network
import Darwin

/// 保证 CheckedContinuation 至多只会被恢复一次，避免取消、超时与回调竞态触发崩溃。
internal final class OnceContinuation<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?

    init(_ continuation: CheckedContinuation<T, Error>) {
        self.continuation = continuation
    }

    func resume(returning value: T) {
        lock.lock()
        let cont = continuation
        continuation = nil
        lock.unlock()
        cont?.resume(returning: value)
    }

    func resume(throwing error: Error) {
        lock.lock()
        let cont = continuation
        continuation = nil
        lock.unlock()
        cont?.resume(throwing: error)
    }
}

/// 协调 Task 取消、超时计时器与 OnceContinuation，确保取消时立即停止计时并恢复 continuation。
internal final class CancelBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var once: OnceContinuation<T>?
    private var timer: DispatchWorkItem?

    /// 注册 continuation 与超时计时器；若在注册前已被取消则返回 false。
    func attach(once: OnceContinuation<T>, timer: DispatchWorkItem) -> Bool {
        lock.lock()
        if cancelled {
            lock.unlock()
            return false
        }
        self.once = once
        self.timer = timer
        lock.unlock()
        return true
    }

    func cancel(with error: Error) {
        lock.lock()
        cancelled = true
        let t = timer
        let o = once
        timer = nil
        once = nil
        lock.unlock()
        t?.cancel()
        o?.resume(throwing: error)
    }
}

/// 基于 Apple `Network.framework` 的可控超时与取消 TCP 字节流封装。
public final class RawTcpStream: @unchecked Sendable {
    private static let sharedQueuePool: [DispatchQueue] = (0..<4).map { idx in
        DispatchQueue(label: "com.jingchuang.tcp.pool.\(idx)", qos: .userInitiated)
    }
    private static let poolLock = NSLock()
    private static var poolCursor: Int = 0

    /// 复用小型固定串行队列池，避免每条 TCP 连接创建独立 DispatchQueue 消耗线程与内核句柄。
    internal static func nextSharedQueue() -> DispatchQueue {
        poolLock.lock()
        let idx = poolCursor
        poolCursor = (poolCursor + 1) % sharedQueuePool.count
        poolLock.unlock()
        return sharedQueuePool[idx]
    }

    /// 校验对端地址是否为本机 IPv4 回环（比较原始 4 字节，自动忽略 `%lo0` 等接口作用域后缀）。
    internal static func isLoopbackIPv4(_ endpoint: NWEndpoint) -> Bool {
        guard case .hostPort(let host, _) = endpoint else { return false }
        if case .ipv4(let addr) = host {
            return addr.rawValue == IPv4Address.loopback.rawValue
        }
        let text = "\(host)"
        let withoutScope = text.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)
            .first.map(String.init) ?? text
        return withoutScope == "127.0.0.1"
    }

    public let connection: NWConnection
    private let queue: DispatchQueue
    private let bufferLock = NSLock()
    private var readBuffer = Data()
    private var isClosed = false
    private var reachedEOF = false

    public init(connection: NWConnection, queue: DispatchQueue) {
        self.connection = connection
        self.queue = queue
    }

    /// 建立 TCP（或 TLS-over-TCP）连接，受严格超时与 Task 取消约束。
    public static func connect(
        host: String,
        port: UInt16,
        parameters: NWParameters = .tcp,
        timeoutSeconds: TimeInterval = 8.0
    ) async throws -> RawTcpStream {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw JingError.invalidProfile("端口号非法：\(port)")
        }
        let queue = nextSharedQueue()
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        let conn = NWConnection(to: endpoint, using: parameters)
        let stream = RawTcpStream(connection: conn, queue: queue)
        let cancelBox = CancelBox<Void>()

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem {
                    conn.stateUpdateHandler = nil
                    conn.cancel()
                    once.resume(throwing: JingError.timeout("连接 \(host):\(port) 超时。"))
                }
                guard cancelBox.attach(once: once, timer: timer), !Task.isCancelled else {
                    timer.cancel()
                    stream.close()
                    once.resume(throwing: JingError.cancelled)
                    return
                }
                queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)

                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        timer.cancel()
                        conn.stateUpdateHandler = nil
                        once.resume(returning: ())
                    case .failed(let error):
                        timer.cancel()
                        conn.stateUpdateHandler = nil
                        once.resume(throwing: JingError.gatewayBroken("连接失败：\(error.localizedDescription)"))
                    case .cancelled:
                        timer.cancel()
                        conn.stateUpdateHandler = nil
                        once.resume(throwing: JingError.cancelled)
                    case .waiting:
                        // 短暂 Wi-Fi / 5G 切换可能进入 .waiting，统一交由 timeoutSeconds 兜底避免误判失败
                        break
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            }
        } onCancel: {
            cancelBox.cancel(with: JingError.cancelled)
            stream.close()
        }

        return stream
    }

    /// 精确写入全部字节。
    public func write(_ data: Data, timeoutSeconds: TimeInterval = 6.0) async throws {
        guard !data.isEmpty else { return }
        let cancelBox = CancelBox<Void>()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem { [weak self] in
                    self?.close()
                    once.resume(throwing: JingError.timeout("写入数据超时。"))
                }
                guard cancelBox.attach(once: once, timer: timer), !Task.isCancelled else {
                    timer.cancel()
                    once.resume(throwing: JingError.cancelled)
                    return
                }
                queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)
                connection.send(content: data, completion: .contentProcessed { error in
                    timer.cancel()
                    if let error = error {
                        once.resume(throwing: JingError.gatewayBroken("发送失败：\(error.localizedDescription)"))
                    } else {
                        once.resume(returning: ())
                    }
                })
            }
        } onCancel: { [weak self] in
            cancelBox.cancel(with: JingError.cancelled)
            self?.close()
        }
    }

    /// 精确读取指定字节数（带内部预读缓存）。
    public func readExact(_ count: Int, timeoutSeconds: TimeInterval = 7.0) async throws -> Data {
        guard count > 0 else { return Data() }
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while true {
            bufferLock.lock()
            if readBuffer.count >= count {
                let slice = Data(readBuffer.prefix(count))
                readBuffer.removeFirst(count)
                bufferLock.unlock()
                return slice
            }
            bufferLock.unlock()

            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                throw JingError.timeout("读取数据超时。")
            }
            let chunk = try await receiveChunk(maxLength: max(count, 4096), timeoutSeconds: remaining)
            guard !chunk.isEmpty else {
                throw JingError.gatewayBroken("对端提前关闭连接。")
            }
            bufferLock.lock()
            readBuffer.append(chunk)
            bufferLock.unlock()
        }
    }

    /// 读取直到出现分隔符（例如 HTTP 头的 `\r\n\r\n`），同时保护最大字节上限。
    public func readUntil(delimiter: Data, maxBytes: Int = 8192, timeoutSeconds: TimeInterval = 7.0) async throws -> Data {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while true {
            bufferLock.lock()
            if let range = readBuffer.range(of: delimiter) {
                let end = range.upperBound
                let slice = Data(readBuffer[..<end])
                readBuffer.removeSubrange(..<end)
                bufferLock.unlock()
                return slice
            }
            if readBuffer.count > maxBytes {
                bufferLock.unlock()
                throw JingError.gatewayBroken("协议头超出 \(maxBytes) 字节限制。")
            }
            bufferLock.unlock()

            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                throw JingError.timeout("等待协议头超时。")
            }
            let chunk = try await receiveChunk(maxLength: 4096, timeoutSeconds: remaining)
            guard !chunk.isEmpty else {
                throw JingError.gatewayBroken("等待协议头时对端已关闭。")
            }
            bufferLock.lock()
            readBuffer.append(chunk)
            bufferLock.unlock()
        }
    }

    /// 读取全部剩余数据直至 EOF（仅用于短报文 HTTPS 诊断端点，上限 128KB）。
    public func readAllToEOF(maxBytes: Int = 131072, timeoutSeconds: TimeInterval = 8.0) async throws -> Data {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        var (collected, alreadyEOF) = drainBufferAndCheckEOF()
        if alreadyEOF {
            return collected
        }
        while collected.count <= maxBytes {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                if !collected.isEmpty { return collected }
                throw JingError.timeout("读取响应正文超时。")
            }
            let (chunk, isComplete) = try await receiveChunkWithEOF(maxLength: 16384, timeoutSeconds: remaining)
            if !chunk.isEmpty {
                collected.append(chunk)
                if collected.count > maxBytes {
                    throw JingError.gatewayBroken("响应体超过最大允许长度。")
                }
            }
            if isComplete {
                markEOF()
                return collected
            }
        }
        throw JingError.gatewayBroken("响应体超过最大允许长度。")
    }

    /// 读取下一块可用数据（优先吐出内部缓存）。返回空 Data 表示 EOF。
    public func readSome(maxBytes: Int = 16384, timeoutSeconds: TimeInterval = 60.0) async throws -> Data {
        let (buffered, alreadyEOF) = drainBufferAndCheckEOF()
        if !buffered.isEmpty {
            return buffered
        }
        if alreadyEOF {
            return Data()
        }
        let (chunk, isComplete) = try await receiveChunkWithEOF(maxLength: maxBytes, timeoutSeconds: timeoutSeconds)
        if isComplete {
            markEOF()
        }
        if chunk.isEmpty && isComplete {
            return Data()
        }
        return chunk
    }

    public func drainBuffer() -> Data {
        bufferLock.lock()
        defer { bufferLock.unlock() }
        let out = readBuffer
        readBuffer.removeAll(keepingCapacity: false)
        return out
    }

    /// 优雅半关闭写方向（发送 TCP FIN 而非 RST），避免对端尚未读完已缓冲的 TLS/HTTP 响应就被重置。
    public func shutdownWrite() {
        bufferLock.lock()
        let closed = isClosed
        bufferLock.unlock()
        guard !closed else { return }
        connection.send(
            content: nil,
            contentContext: .finalMessage,
            isComplete: true,
            completion: .contentProcessed { _ in }
        )
    }

    /// 优雅半关闭写方向并等待协议栈完成 FIN 提交，避免紧随其后的 `close()` 抢先重置连接。
    internal func shutdownWriteAndWait(timeoutSeconds: TimeInterval = 1.5) async {
        bufferLock.lock()
        let closed = isClosed
        bufferLock.unlock()
        guard !closed else { return }
        let cancelBox = CancelBox<Void>()
        _ = try? await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem {
                    once.resume(returning: ())
                }
                guard cancelBox.attach(once: once, timer: timer), !Task.isCancelled else {
                    timer.cancel()
                    once.resume(returning: ())
                    return
                }
                queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)
                connection.send(
                    content: nil,
                    contentContext: .finalMessage,
                    isComplete: true,
                    completion: .contentProcessed { _ in
                        timer.cancel()
                        once.resume(returning: ())
                    }
                )
            }
        } onCancel: {
            cancelBox.cancel(with: JingError.cancelled)
        }
    }

    public func close() {
        bufferLock.lock()
        if isClosed {
            bufferLock.unlock()
            return
        }
        isClosed = true
        bufferLock.unlock()
        connection.stateUpdateHandler = nil
        connection.cancel()
    }

    /// 在两条已就绪 TCP 流之间双向拷贝：任一方向收到正常 EOF 时对另一端优雅半关闭写方向（TCP FIN），
    /// 待两个方向均结束后再彻底释放双端连接。
    public static func pipe(_ a: RawTcpStream, _ b: RawTcpStream, onBytes: (@Sendable (Int64, Int64) -> Void)? = nil) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                let hitEOF = await copyLoop(from: a, to: b) { n in onBytes?(n, 0) }
                if hitEOF {
                    await b.shutdownWriteAndWait()
                } else {
                    b.close()
                }
            }
            group.addTask {
                let hitEOF = await copyLoop(from: b, to: a) { n in onBytes?(0, n) }
                if hitEOF {
                    await a.shutdownWriteAndWait()
                } else {
                    a.close()
                }
            }
            await group.waitForAll()
        }
        a.close()
        b.close()
    }

    private static func copyLoop(from src: RawTcpStream, to dst: RawTcpStream, onChunk: @Sendable (Int64) -> Void) async -> Bool {
        while !Task.isCancelled {
            do {
                let data = try await src.readSome(maxBytes: 16384, timeoutSeconds: 180.0)
                if data.isEmpty { return true }
                try await dst.write(data, timeoutSeconds: 30.0)
                onChunk(Int64(data.count))
            } catch {
                return false
            }
        }
        return false
    }

    private func drainBufferAndCheckEOF() -> (Data, Bool) {
        bufferLock.lock()
        defer { bufferLock.unlock() }
        let out = readBuffer
        readBuffer.removeAll(keepingCapacity: false)
        return (out, reachedEOF)
    }

    private func markEOF() {
        bufferLock.lock()
        reachedEOF = true
        bufferLock.unlock()
    }

    private func receiveChunk(maxLength: Int, timeoutSeconds: TimeInterval) async throws -> Data {
        let (data, isComplete) = try await receiveChunkWithEOF(maxLength: maxLength, timeoutSeconds: timeoutSeconds)
        if isComplete {
            markEOF()
        }
        return data
    }

    private func receiveChunkWithEOF(maxLength: Int, timeoutSeconds: TimeInterval) async throws -> (Data, Bool) {
        let cancelBox = CancelBox<(Data, Bool)>()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<(Data, Bool), Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem { [weak self] in
                    self?.close()
                    once.resume(throwing: JingError.timeout("接收数据超时。"))
                }
                guard cancelBox.attach(once: once, timer: timer), !Task.isCancelled else {
                    timer.cancel()
                    once.resume(throwing: JingError.cancelled)
                    return
                }
                queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)
                connection.receive(minimumIncompleteLength: 1, maximumLength: maxLength) { [weak self] data, _, isComplete, error in
                    timer.cancel()
                    if let error = error {
                        if let data = data, !data.isEmpty {
                            self?.markEOF()
                            once.resume(returning: (data, true))
                        } else {
                            once.resume(throwing: JingError.gatewayBroken("接收中断：\(error.localizedDescription)"))
                        }
                        return
                    }
                    if isComplete {
                        self?.markEOF()
                    }
                    once.resume(returning: (data ?? Data(), isComplete))
                }
            }
        } onCancel: { [weak self] in
            cancelBox.cancel(with: JingError.cancelled)
            self?.close()
        }
    }

    /// 仅用于通用代理在开启 VPN 隧道之前预解析域名型代理网关，返回首个合法公网 IPv4（防止 VPN 路由自环）。
    public static func preResolveProxyGatewayIPv4(_ host: String) throws -> String {
        if Policy.isCanonicalPublicIPv4(host) {
            return host
        }
        let validated = try Policy.validateHost(host, allowPublicIP: false)
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(validated, nil, &hints, &result)
        guard status == 0, let first = result else {
            throw JingError.invalidProfile("无法在建立隧道前解析代理服务器域名 \(validated)。")
        }
        defer { freeaddrinfo(first) }
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let node = cursor {
            if node.pointee.ai_family == AF_INET, let sa = node.pointee.ai_addr {
                var sin = sockaddr_in()
                memcpy(&sin, sa, MemoryLayout<sockaddr_in>.size)
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    if Policy.isCanonicalPublicIPv4(ip) {
                        return ip
                    }
                }
            }
            cursor = node.pointee.ai_next
        }
        throw JingError.invalidProfile("代理服务器域名 \(validated) 未解析到有效公网 IPv4，已阻止连接。")
    }
}
