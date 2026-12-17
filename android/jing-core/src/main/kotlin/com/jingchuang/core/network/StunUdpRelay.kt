package com.jingchuang.core.network

import com.jingchuang.core.model.JingError
import com.jingchuang.core.policy.Policy
import com.jingchuang.core.protocol.Socks5UdpPacket
import com.jingchuang.core.protocol.StunCatalog
import com.jingchuang.core.protocol.StunCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * 受控住宅公网 STUN UDP 中转（1:1 复刻桌面版 StunUdp.cs 与 iOS 版）：
 * 管理 RFC 1928 `UDP ASSOCIATE` 控制连接，仅转发 RFC 5389 STUN Binding 请求，
 * 并实时比对返回的公网 UDP 映射地址与本轮 TCP 住宅出口完全一致（不一致立即熔断）。
 */
class StunUdpRelay private constructor(
    private val controlStream: RawTcpStream,
    val relayIPv4: String,
    val relayPort: Int,
    private val udpSocket: DatagramSocket,
    private val onFaultCallback: ((String) -> Unit)?
) {
    private data class PendingProbe(
        val targetIPv4: String,
        val targetPort: Int,
        val deferred: CompletableDeferred<Pair<ByteArray, String>>
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val stopped = AtomicBoolean(false)
    private val faultTriggered = AtomicBoolean(false)
    private val pendingProbes = ConcurrentHashMap<String, PendingProbe>()
    private val _verifiedReplies = AtomicInteger(0)
    private val _forwardedRequests = AtomicInteger(0)

    @Volatile
    private var expectedBaselineIP: String? = null

    private var receiveJob: Job? = null
    private var controlWatchJob: Job? = null

    val verifiedReplies: Int
        get() = _verifiedReplies.get()

    val forwardedRequests: Int
        get() = _forwardedRequests.get()

    /** 绑定本轮核验后的 TCP 出口基线 IP；后续所有 STUN 响应均须严格一致。 */
    fun setExpectedBaselineIP(ip: String) {
        expectedBaselineIP = ip
    }

    /** 主动向白名单 STUN 节点发送一次探针，返回住宅网关对应的公网 UDP IPv4。 */
    suspend fun probePublicIPv4(dns: SecureDnsClient): String {
        var lastError: Throwable = JingError.ExitUnavailable("无法经住宅代理核对公网 UDP 出口。")
        for (endpoint in StunCatalog.probeEndpoints) {
            try {
                val answer = dns.resolvePublicIPv4(endpoint.host)
                val (packet, txKey) = StunCodec.buildBindingRequest()
                val (_, mappedIPv4) = exchangeStun(
                    txKey = txKey,
                    payload = packet,
                    targetIPv4 = answer.ipv4,
                    targetPort = endpoint.port,
                    enforceBaseline = false,
                    timeoutMs = 3_500L
                )
                return mappedIPv4
            } catch (e: Throwable) {
                lastError = e
            }
        }
        throw lastError
    }

    /** 转发来自受控应用的合法 STUN Binding 请求，并在返回前实时核验公网 UDP 出口与 TCP 基线一致。 */
    suspend fun forwardBindingRequest(
        payload: ByteArray,
        targetIPv4: String,
        targetPort: Int
    ): ByteArray {
        val txKey = StunCodec.isValidBindingRequest(payload)
            ?: throw JingError.PolicyViolation("非法的 STUN Binding 请求报文，已丢弃。")
        if (!Policy.isCanonicalPublicIPv4(targetIPv4) || targetPort !in StunCatalog.allowedPorts) {
            throw JingError.PolicyViolation("非白名单 STUN 目标地址或端口，已阻断。")
        }
        val (replyPayload, _) = exchangeStun(
            txKey = txKey,
            payload = payload,
            targetIPv4 = targetIPv4,
            targetPort = targetPort,
            enforceBaseline = true,
            timeoutMs = 4_000L
        )
        return replyPayload
    }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        receiveJob?.cancel()
        controlWatchJob?.cancel()
        scope.cancel()
        controlStream.close()
        runCatching { udpSocket.close() }
        for ((_, waiter) in pendingProbes) {
            waiter.deferred.completeExceptionally(JingError.Cancelled)
        }
        pendingProbes.clear()
    }

    private suspend fun exchangeStun(
        txKey: String,
        payload: ByteArray,
        targetIPv4: String,
        targetPort: Int,
        enforceBaseline: Boolean,
        timeoutMs: Long
    ): Pair<ByteArray, String> {
        if (stopped.get()) throw JingError.StunControlClosed
        val wrapped = Socks5UdpPacket.wrap(targetIPv4, targetPort, payload)
            ?: throw JingError.PolicyViolation("无法封装 SOCKS5 UDP 报文。")

        val deferred = CompletableDeferred<Pair<ByteArray, String>>()
        pendingProbes[txKey] = PendingProbe(targetIPv4, targetPort, deferred)
        _forwardedRequests.incrementAndGet()

        val result = try {
            withContext(Dispatchers.IO) {
                val packet = DatagramPacket(wrapped, wrapped.size)
                udpSocket.send(packet)
            }
            withTimeout(timeoutMs) {
                deferred.await()
            }
        } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
            throw JingError.Timeout("等待 STUN 响应超时。")
        } finally {
            pendingProbes.remove(txKey)
        }

        if (enforceBaseline) {
            val baseline = expectedBaselineIP
            if (baseline != null && result.second != baseline) {
                val reason = "检测到公网 UDP 出口与住宅 TCP 出口不一致，已阻止 UDP 并触发熔断。"
                triggerFault(reason)
                throw JingError.StunMismatch(reason)
            }
        }
        return result
    }

    private fun startLoops() {
        receiveJob = scope.launch {
            val buf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            while (isActive && !stopped.get()) {
                try {
                    udpSocket.receive(pkt)
                    if (pkt.length > 0) {
                        handleUpstreamDatagram(pkt.data, pkt.length)
                    }
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: Exception) {
                    if (!stopped.get()) {
                        triggerFault("住宅 UDP 接收通道中断，已触发熔断。")
                    }
                    break
                }
            }
        }

        controlWatchJob = scope.launch {
            while (isActive && !stopped.get()) {
                try {
                    val chunk = controlStream.readSome(maxBytes = 64, timeoutMs = 60_000)
                    if (chunk.isEmpty()) {
                        triggerFault(JingError.StunControlClosed.message)
                        break
                    }
                } catch (_: JingError.Timeout) {
                    continue
                } catch (_: Exception) {
                    if (!stopped.get()) {
                        triggerFault(JingError.StunControlClosed.message)
                    }
                    break
                }
            }
        }
    }

    private fun handleUpstreamDatagram(data: ByteArray, length: Int) {
        val unwrapped = Socks5UdpPacket.unwrap(data, length) ?: return
        val parsed = StunCodec.parseBindingSuccess(unwrapped.payload) ?: return
        val waiter = pendingProbes[parsed.txKey] ?: return
        // 核对回包来源 IP 与端口匹配原目标，防止 spoof 注入
        if (waiter.targetIPv4 != unwrapped.address || waiter.targetPort != unwrapped.port) {
            return
        }
        pendingProbes.remove(parsed.txKey)
        val baseline = expectedBaselineIP
        if (baseline == null || baseline == parsed.mappedIPv4) {
            _verifiedReplies.incrementAndGet()
        }
        waiter.deferred.complete(unwrapped.payload to parsed.mappedIPv4)
    }

    private fun triggerFault(reason: String) {
        if (!faultTriggered.compareAndSet(false, true)) return
        stop()
        onFaultCallback?.invoke(reason)
    }

    companion object {
        suspend fun start(
            dialer: UpstreamTunnelDialing,
            onFault: ((String) -> Unit)? = null
        ): StunUdpRelay {
            val assoc = dialer.openUdpAssociate(timeoutMs = 9_000)
            val udpSocket = try {
                withContext(Dispatchers.IO) {
                    val sock = dialer.socketFactory.createProtectedUdpSocket()
                    sock.soTimeout = 500
                    val parts = assoc.relayIPv4.split('.')
                    val raw = ByteArray(4) { i -> parts[i].toInt().toByte() }
                    val addr = InetAddress.getByAddress(assoc.relayIPv4, raw)
                    sock.connect(addr, assoc.relayPort)
                    sock
                }
            } catch (e: Exception) {
                assoc.controlStream.close()
                throw JingError.GatewayBroken("建立住宅 UDP 中转通道失败：${e.message}")
            }

            val relay = StunUdpRelay(
                controlStream = assoc.controlStream,
                relayIPv4 = assoc.relayIPv4,
                relayPort = assoc.relayPort,
                udpSocket = udpSocket,
                onFaultCallback = onFault
            )
            relay.startLoops()
            return relay
        }
    }
}
