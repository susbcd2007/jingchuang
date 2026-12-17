import Foundation
import Network
import Security

/// 经由已建立的纯净上游代理 TCP 隧道执行原生 Apple TLS 1.2/1.3 握手与 HTTPS 请求。
/// 通过一次性本机回环桥接 + `SecPolicyCreateSSL(true, sniHost)`，既零第三方 TLS 依赖、零系统 DNS 查询，
/// 又完整执行 Apple 系统信任根证书链与精确域名（SNI/SAN）校验。
public enum LoopbackTlsClient {
    public static func exchangeHTTPS(
        over upstream: RawTcpStream,
        sniHost: String,
        httpRequest: Data,
        timeoutSeconds: TimeInterval = 8.0
    ) async throws -> Data {
        let listenerQueue = DispatchQueue(label: "com.jingchuang.tlsbridge.\(UUID().uuidString.prefix(8))")
        let listenerParams = NWParameters.tcp
        listenerParams.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        let listener = try NWListener(using: listenerParams)

        let bridgeState = BridgeHolder()

        defer {
            listener.cancel()
            bridgeState.cancelAll()
            upstream.close()
        }

        let listenPort: UInt16 = try await withCheckedThrowingContinuation { cont in
            let once = OnceContinuation(cont)
            let timer = DispatchWorkItem {
                listener.cancel()
                once.resume(throwing: JingError.timeout("本机 TLS 桥接监听启动超时。"))
            }
            listenerQueue.asyncAfter(deadline: .now() + 3.0, execute: timer)

            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    timer.cancel()
                    if let port = listener.port?.rawValue, port > 0 {
                        once.resume(returning: port)
                    } else {
                        once.resume(throwing: JingError.gatewayBroken("无法分配本机 TLS 桥接端口。"))
                    }
                case .failed(let err):
                    timer.cancel()
                    once.resume(throwing: JingError.gatewayBroken("本机 TLS 桥接失败：\(err.localizedDescription)"))
                case .cancelled:
                    timer.cancel()
                    once.resume(throwing: JingError.cancelled)
                default:
                    break
                }
            }

            listener.newConnectionHandler = { incoming in
                guard bridgeState.claimFirstAccept(), isLoopbackIPv4(incoming.endpoint) else {
                    incoming.cancel()
                    return
                }
                listener.cancel()
                let localStream = RawTcpStream(connection: incoming, queue: listenerQueue)
                bridgeState.setAccepted(localStream)
                incoming.start(queue: listenerQueue)
                let task = Task {
                    await RawTcpStream.pipe(localStream, upstream)
                }
                bridgeState.setPipeTask(task)
            }

            listener.start(queue: listenerQueue)
        }

        let tlsOptions = NWProtocolTLS.Options()
        let secOptions = tlsOptions.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(secOptions, .TLSv12)
        sniHost.withCString { cStr in
            sec_protocol_options_set_tls_server_name(secOptions, cStr)
        }
        let verifyQueue = DispatchQueue(label: "com.jingchuang.tlsverify.\(UUID().uuidString.prefix(8))")
        sec_protocol_options_set_verify_block(secOptions, { _, secTrustRef, complete in
            let trust = sec_trust_copy_ref(secTrustRef).takeRetainedValue()
            let policy = SecPolicyCreateSSL(true, sniHost as CFString)
            guard SecTrustSetPolicies(trust, policy) == errSecSuccess else {
                complete(false)
                return
            }
            var error: CFError?
            let trusted = SecTrustEvaluateWithError(trust, &error)
            complete(trusted)
        }, verifyQueue)

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        let clientParams = NWParameters(tls: tlsOptions, tcp: tcpOptions)

        let tlsStream = try await RawTcpStream.connect(
            host: "127.0.0.1",
            port: listenPort,
            parameters: clientParams,
            timeoutSeconds: timeoutSeconds
        )
        defer { tlsStream.close() }

        try await tlsStream.write(httpRequest, timeoutSeconds: min(timeoutSeconds, 5.0))
        return try await tlsStream.readAllToEOF(maxBytes: 131072, timeoutSeconds: timeoutSeconds)
    }

    private static func isLoopbackIPv4(_ endpoint: NWEndpoint) -> Bool {
        if case .hostPort(let host, _) = endpoint {
            if case .ipv4(let addr) = host {
                return addr.rawValue == IPv4Address.loopback.rawValue
            }
            let raw = "\(host)".split(separator: "%", maxSplits: 1).first.map(String.init) ?? ""
            return raw == "127.0.0.1"
        }
        return false
    }

    private final class BridgeHolder: @unchecked Sendable {
        private let lock = NSLock()
        private var accepted = false
        private var localStream: RawTcpStream?
        private var pipeTask: Task<Void, Never>?

        func claimFirstAccept() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if accepted { return false }
            accepted = true
            return true
        }

        func setAccepted(_ stream: RawTcpStream) {
            lock.lock()
            localStream = stream
            lock.unlock()
        }

        func setPipeTask(_ task: Task<Void, Never>) {
            lock.lock()
            pipeTask = task
            lock.unlock()
        }

        func cancelAll() {
            lock.lock()
            let stream = localStream
            let task = pipeTask
            localStream = nil
            pipeTask = nil
            lock.unlock()
            task?.cancel()
            stream?.close()
        }
    }
}
