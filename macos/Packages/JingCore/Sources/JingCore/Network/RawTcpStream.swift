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

/// 线程安全的单次取消钩子：避免 `withTaskCancellationHandler` 在取消时漏恢复 continuation 或遗留定时器。
internal final class CancelBox: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var handler: (@Sendable () -> Void)?

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    @discardableResult
    func setHandler(_ block: @escaping @Sendable () -> Void) -> Bool {
        lock.lock()
        if cancelled {
            lock.unlock()
            block()
            return false
        }
        handler = block
        lock.unlock()
        return true
    }

    func cancel() {
        lock.lock()
        if cancelled {
            lock.unlock()
            return
        }
        cancelled = true
        let block = handler
        handler = nil
        lock.unlock()
        block?()
    }
}

/// 基于 Apple `Network.framework` 的可控超时与取消 TCP 字节流封装（支持 `requiredInterface` 物理网卡绑定）。
public final class RawTcpStream: @unchecked Sendable {
    public let connection: NWConnection
    private let queue: DispatchQueue
    private let bufferLock = NSLock()
    private var readBuffer = Data()
    private var isClosed = false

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
        let queue = DispatchQueue(label: "com.jingchuang.rawtcp.\(UUID().uuidString.prefix(8))")
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        let conn = NWConnection(to: endpoint, using: parameters)
        let stream = RawTcpStream(connection: conn, queue: queue)

        let cancelBox = CancelBox()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem {
                    conn.stateUpdateHandler = nil
                    conn.cancel()
                    once.resume(throwing: JingError.timeout("连接 \(host):\(port) 超时。"))
                }
                let installed = cancelBox.setHandler {
                    timer.cancel()
                    stream.close()
                    once.resume(throwing: JingError.cancelled)
                }
                guard installed else { return }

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
                    case .waiting(let error):
                        timer.cancel()
                        conn.stateUpdateHandler = nil
                        conn.cancel()
                        once.resume(throwing: JingError.gatewayBroken("网络不可达：\(error.localizedDescription)"))
                    default:
                        break
                    }
                }
                if cancelBox.isCancelled {
                    timer.cancel()
                    stream.close()
                    once.resume(throwing: JingError.cancelled)
                    return
                }
                conn.start(queue: queue)
            }
        } onCancel: {
            cancelBox.cancel()
        }

        return stream
    }

    public func write(_ data: Data, timeoutSeconds: TimeInterval = 6.0) async throws {
        guard !data.isEmpty else { return }
        let cancelBox = CancelBox()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem { [weak self] in
                    self?.close()
                    once.resume(throwing: JingError.timeout("写入数据超时。"))
                }
                let installed = cancelBox.setHandler { [weak self] in
                    timer.cancel()
                    self?.close()
                    once.resume(throwing: JingError.cancelled)
                }
                guard installed else { return }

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
        } onCancel: {
            cancelBox.cancel()
        }
    }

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

    public func readAllToEOF(maxBytes: Int = 131072, timeoutSeconds: TimeInterval = 8.0) async throws -> Data {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        var collected = drainBuffer()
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
                return collected
            }
        }
        throw JingError.gatewayBroken("响应体超过最大允许长度。")
    }

    public func readSome(maxBytes: Int = 16384, timeoutSeconds: TimeInterval = 60.0) async throws -> Data {
        let buffered = drainBuffer()
        if !buffered.isEmpty {
            return buffered
        }
        let (chunk, isComplete) = try await receiveChunkWithEOF(maxLength: maxBytes, timeoutSeconds: timeoutSeconds)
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

    /// 向对端优雅发送 TCP FIN（半关闭写方向），确保对端读完缓冲响应后收到正常 EOF，避免 `cancel()` 触发 TCP RST (`ECONNRESET`)。
    public func shutdownWrite() {
        bufferLock.lock()
        let alreadyClosed = isClosed
        bufferLock.unlock()
        guard !alreadyClosed else { return }
        connection.send(
            content: nil,
            contentContext: .finalMessage,
            isComplete: true,
            completion: .contentProcessed { _ in }
        )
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

    public static func pipe(_ a: RawTcpStream, _ b: RawTcpStream, onBytes: (@Sendable (Int64, Int64) -> Void)? = nil) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                await copyLoop(from: a, to: b) { n in onBytes?(n, 0) }
                b.shutdownWrite()
            }
            group.addTask {
                await copyLoop(from: b, to: a) { n in onBytes?(0, n) }
                a.shutdownWrite()
            }
            await group.waitForAll()
        }
        a.close()
        b.close()
    }

    private static func copyLoop(from src: RawTcpStream, to dst: RawTcpStream, onChunk: @Sendable (Int64) -> Void) async {
        while !Task.isCancelled {
            do {
                let data = try await src.readSome(maxBytes: 16384, timeoutSeconds: 180.0)
                if data.isEmpty { break }
                try await dst.write(data, timeoutSeconds: 30.0)
                onChunk(Int64(data.count))
            } catch {
                break
            }
        }
    }

    private func receiveChunk(maxLength: Int, timeoutSeconds: TimeInterval) async throws -> Data {
        let (data, _) = try await receiveChunkWithEOF(maxLength: maxLength, timeoutSeconds: timeoutSeconds)
        return data
    }

    private func receiveChunkWithEOF(maxLength: Int, timeoutSeconds: TimeInterval) async throws -> (Data, Bool) {
        let cancelBox = CancelBox()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<(Data, Bool), Error>) in
                let once = OnceContinuation(cont)
                let timer = DispatchWorkItem { [weak self] in
                    self?.close()
                    once.resume(throwing: JingError.timeout("接收数据超时。"))
                }
                let installed = cancelBox.setHandler { [weak self] in
                    timer.cancel()
                    self?.close()
                    once.resume(throwing: JingError.cancelled)
                }
                guard installed else { return }

                queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timer)
                connection.receive(minimumIncompleteLength: 1, maximumLength: maxLength) { data, _, isComplete, error in
                    timer.cancel()
                    if let error = error {
                        if let data = data, !data.isEmpty {
                            once.resume(returning: (data, true))
                        } else {
                            once.resume(throwing: JingError.gatewayBroken("接收中断：\(error.localizedDescription)"))
                        }
                        return
                    }
                    once.resume(returning: (data ?? Data(), isComplete))
                }
            }
        } onCancel: {
            cancelBox.cancel()
        }
    }

    /// 仅用于通用代理在开启隧道前预解析域名型代理网关，返回首个合法公网 IPv4（供路由排除与 `pf` 放行）。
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
