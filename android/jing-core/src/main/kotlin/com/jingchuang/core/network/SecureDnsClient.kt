package com.jingchuang.core.network

import com.jingchuang.core.policy.Policy
import com.jingchuang.core.protocol.DnsAnswer
import com.jingchuang.core.protocol.DnsWireCodec
import com.jingchuang.core.protocol.HttpResponseParser
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicInteger

/**
 * 加密 DNS 客户端（1:1 复刻桌面版 SecureDns.cs 与 iOS 版）：
 * 所有域名仅通过当前代理隧道直连 Cloudflare `1.1.1.1:443`（TLS SNI `cloudflare-dns.com`）以 RFC 8484 查询 A 记录，
 * 绝不调用系统解析器，拒绝私网与保留段 IP，并使用单调时钟 `System.nanoTime()` 驱动缓存过期。
 */
class SecureDnsClient(
    private val dialer: UpstreamTunnelDialing,
    private val fixture: (suspend (ByteArray) -> ByteArray)? = null
) {
    private data class CacheEntry(val ipv4: String, val expiresAtNanos: Long)

    private val mutex = Mutex()
    private val concurrencySemaphore = Semaphore(MAX_CONCURRENT_SLOTS)
    private val cache = HashMap<String, CacheEntry>()
    private val inFlight = HashMap<String, CompletableDeferred<DnsAnswer>>()
    private val completedQueries = AtomicInteger(0)

    val completedCount: Int
        get() = completedQueries.get()

    suspend fun clearCache() {
        mutex.withLock { cache.clear() }
    }

    /** 解析公网域名的 A 记录并校验返回为公网 IPv4。 */
    suspend fun resolvePublicIPv4(rawHost: String): DnsAnswer {
        val host = Policy.validateHost(rawHost, allowPublicIP = false)
        val now = System.nanoTime()

        val deferredOrHit: Pair<DnsAnswer?, Pair<CompletableDeferred<DnsAnswer>, Boolean>> = mutex.withLock {
            val hit = cache[host]
            if (hit != null && hit.expiresAtNanos > now) {
                val remainingSec = ((hit.expiresAtNanos - now) / 1_000_000_000L).toInt().coerceIn(1, 60)
                return@withLock DnsAnswer(ipv4 = hit.ipv4, ttl = remainingSec) to (CompletableDeferred<DnsAnswer>() to false)
            }
            val existing = inFlight[host]
            if (existing != null) {
                return@withLock null to (existing to false)
            }
            val created = CompletableDeferred<DnsAnswer>()
            inFlight[host] = created
            null to (created to true)
        }

        deferredOrHit.first?.let { return it }
        val (deferred, isLeader) = deferredOrHit.second
        if (!isLeader) {
            return deferred.await()
        }

        return try {
            val answer = performLookup(host)
            deferred.complete(answer)
            answer
        } catch (t: Throwable) {
            deferred.completeExceptionally(t)
            throw t
        } finally {
            withContext(NonCancellable) {
                mutex.withLock { inFlight.remove(host) }
            }
        }
    }

    private suspend fun performLookup(host: String): DnsAnswer = concurrencySemaphore.withPermit {
        val queryPacket = DnsWireCodec.buildAQuery(host)
        val responseBody = if (fixture != null) {
            fixture.invoke(queryPacket)
        } else {
            exchangeDoH(queryPacket)
        }

        val answer = DnsWireCodec.parseAResponse(responseBody, expectedHost = host)
        completedQueries.incrementAndGet()

        if (answer.ttl > 0) {
            val boundedTtl = answer.ttl.coerceIn(1, 60)
            val expiresAt = System.nanoTime() + boundedTtl * 1_000_000_000L
            mutex.withLock {
                if (cache.size >= 512) cache.clear()
                cache[host] = CacheEntry(ipv4 = answer.ipv4, expiresAtNanos = expiresAt)
            }
        }
        answer
    }

    private suspend fun exchangeDoH(queryPacket: ByteArray): ByteArray {
        val rawTunnel = dialer.openRawTunnel(ipv4 = SERVER_IP, port = 443, timeoutMs = 7_500)
        val head = buildString {
            append("POST /dns-query HTTP/1.1\r\n")
            append("Host: $TLS_HOST\r\n")
            append("Content-Type: application/dns-message\r\n")
            append("Accept: application/dns-message\r\n")
            append("Accept-Encoding: identity\r\n")
            append("Connection: close\r\n")
            append("Content-Length: ${queryPacket.size}\r\n\r\n")
        }.toByteArray(Charsets.US_ASCII)

        val req = ByteArrayOutputStream(head.size + queryPacket.size)
        req.write(head)
        req.write(queryPacket)

        val rawResponse = TlsExchange.exchangeHTTPS(
            rawTunnel = rawTunnel,
            sniHost = TLS_HOST,
            httpRequest = req.toByteArray(),
            timeoutMs = 7_500
        )
        return HttpResponseParser.parseBody(rawResponse, requiredContentType = "application/dns-message")
    }

    companion object {
        const val SERVER_IP = "1.1.1.1"
        const val TLS_HOST = "cloudflare-dns.com"
        private const val MAX_CONCURRENT_SLOTS = 5
    }
}
