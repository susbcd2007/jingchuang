package com.jingchuang.core.network

import com.jingchuang.core.model.ExitSnapshot
import com.jingchuang.core.model.JingError
import com.jingchuang.core.policy.BrowserRegion
import com.jingchuang.core.policy.CloudflareTraceResult
import com.jingchuang.core.protocol.HttpResponseParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * 出口一致性基线与 15 秒周期巡检哨兵（1:1 复刻桌面版 ExitRoute.cs 与 iOS 版）：
 * - 启动前核对 IP123 + Cloudflare Trace（+ 住宅 STUN UDP）三方完全一致；
 * - 运行中每 15 秒复检 Cloudflare 与 STUN 公网 UDP，同时检查单调时钟与系统时钟防止待机/时钟回拨绕过；
 * - 超过 30 秒未复检（如 Android Doze 休眠期间）数据面 `isHealthyNow` 立即 Fail-Closed（拒绝全部转发），
 *   唤醒后允许 `refresh()` 基于同一基线 IP 与物理网口重新核验恢复；一旦 IP 漂移、UDP 不一致或探测失败则永久熔断。
 */
class ExitRouteMonitor private constructor(
    val region: BrowserRegion,
    initialColo: String,
    val udpEnabled: Boolean,
    initialUdpVerified: Boolean,
    private val cloudflareProbe: suspend () -> CloudflareTraceResult,
    private val udpProbe: (suspend () -> String)?,
    private val dohCounter: () -> Int,
    private val preRefreshCheck: (() -> Unit)?
) {
    val baselineIP: String = region.ip

    private val lock = Any()
    private var lastCheckedMonoNanos: Long = System.nanoTime()
    private var lastCheckedWallMs: Long = System.currentTimeMillis()
    private var lastColo: String = initialColo
    private var _udpVerified: Boolean = initialUdpVerified
    private var _trippedReason: String? = null
    private var watchdogScope: CoroutineScope? = null
    private var watchdogJob: Job? = null

    /** O(1) 同步健康检查（供数据面每次建连/转发快速核验），同时校验单调时钟与系统时钟防止待机/回拨绕过。 */
    val isHealthyNow: Boolean
        get() = synchronized(lock) { isFreshLocked(EXPIRY_MS) }

    val trippedReason: String?
        get() = synchronized(lock) { _trippedReason }

    val isTripped: Boolean
        get() = trippedReason != null

    val udpVerified: Boolean
        get() = synchronized(lock) { _udpVerified }

    /** 主动触发熔断（例如底层 STUN 控制流断开或物理网络切换）。 */
    fun trip(reason: String) {
        synchronized(lock) {
            if (_trippedReason == null) {
                _trippedReason = reason
            }
        }
    }

    /**
     * 执行一次运行期出口复检：
     * - 若已永久熔断则直接抛出 `KillSwitchTripped`；
     * - 若因 Doze 休眠超过 30 秒导致 `isHealthyNow == false`，复检期间仍保持 Fail-Closed 拒绝转发，
     *   仅在物理接口完好且重新探测结果与同一 `baselineIP`（及 STUN UDP）完全一致时才延长有效期。
     */
    suspend fun refresh() {
        synchronized(lock) {
            val existingReason = _trippedReason
            if (existingReason != null) {
                throw JingError.KillSwitchTripped(existingReason)
            }
        }

        val probeStartedMonoNanos = System.nanoTime()

        val networkCheck = preRefreshCheck
        if (networkCheck != null) {
            try {
                networkCheck()
            } catch (e: CancellationException) {
                throw e
            } catch (e: JingError) {
                trip(e.message)
                throw e
            } catch (e: Throwable) {
                val reason = e.message ?: "物理网络接口校验未通过，已触发黑洞熔断。"
                trip(reason)
                throw JingError.ExitUnavailable(reason)
            }
        }

        val cf = try {
            cloudflareProbe()
        } catch (e: CancellationException) {
            throw e
        } catch (e: JingError) {
            trip(e.message)
            throw e
        } catch (_: Throwable) {
            val reason = "运行期无法经代理核对 Cloudflare 出口，已切断转发。"
            trip(reason)
            throw JingError.ExitUnavailable(reason)
        }

        if (cf.ip != baselineIP) {
            val reason = "检测到出口 IP 与本次启动基线不同（发生漂移），已触发黑洞熔断。"
            trip(reason)
            throw JingError.ExitMismatch(reason)
        }

        var udpOk = false
        val probe = udpProbe
        if (probe != null) {
            val udpIP = try {
                probe()
            } catch (e: CancellationException) {
                throw e
            } catch (e: JingError) {
                trip(e.message)
                throw e
            } catch (_: Throwable) {
                val reason = "运行期无法经住宅代理核对公网 UDP 出口，已切断转发。"
                trip(reason)
                throw JingError.ExitUnavailable(reason)
            }
            if (udpIP != baselineIP) {
                val reason = "检测到公网 UDP 出口与住宅 TCP 出口不一致，已触发黑洞熔断。"
                trip(reason)
                throw JingError.StunMismatch(reason)
            }
            udpOk = true
        }

        synchronized(lock) {
            val existingReason = _trippedReason
            if (existingReason != null) {
                throw JingError.KillSwitchTripped(existingReason)
            }
            val probeElapsedMs = (System.nanoTime() - probeStartedMonoNanos) / 1_000_000L
            if (probeElapsedMs < 0L || probeElapsedMs >= EXPIRY_MS) {
                val reason = "单次复检耗时过长导致核验结果过期，已触发黑洞熔断。"
                _trippedReason = reason
                throw JingError.ExitExpired(reason)
            }
            lastColo = cf.colo
            if (udpOk) _udpVerified = true
            lastCheckedMonoNanos = System.nanoTime()
            lastCheckedWallMs = System.currentTimeMillis()
        }
    }

    /** 启动 15 秒周期巡检任务，任何异常立即调用 `onTrip`（正常取消则静默退出）。 */
    fun startWatchdog(
        intervalMs: Long = RECHECK_INTERVAL_MS,
        onHeartbeat: ((ExitSnapshot) -> Unit)? = null,
        onTrip: (String) -> Unit
    ) {
        stopWatchdog()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val job = scope.launch {
            val safeInterval = intervalMs.coerceAtLeast(1_000L)
            while (isActive) {
                delay(safeInterval)
                if (!isActive) break
                try {
                    refresh()
                    onHeartbeat?.invoke(currentSnapshot())
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    val reason = trippedReason ?: e.message ?: "出口巡检异常，已触发黑洞熔断。"
                    trip(reason)
                    onTrip(reason)
                    break
                }
            }
        }
        synchronized(lock) {
            watchdogScope = scope
            watchdogJob = job
        }
    }

    fun stopWatchdog() {
        val scopeToCancel: CoroutineScope?
        val jobToCancel: Job?
        synchronized(lock) {
            scopeToCancel = watchdogScope
            jobToCancel = watchdogJob
            watchdogJob = null
            watchdogScope = null
        }
        jobToCancel?.cancel()
        scopeToCancel?.cancel()
    }

    fun currentSnapshot(): ExitSnapshot {
        val queries = dohCounter()
        val colo: String
        val verifiedAt: Long
        val udpOk: Boolean
        synchronized(lock) {
            colo = lastColo
            verifiedAt = lastCheckedWallMs
            udpOk = _udpVerified
        }
        return ExitSnapshot(
            maskedIP = ExitSnapshot.maskIPv4(baselineIP),
            countryCode = region.countryCode,
            regionName = region.regionName,
            city = region.city,
            language = region.language,
            timeZone = region.timeZone,
            zoneCorrected = region.zoneCorrected,
            cloudflareColo = colo,
            dohQueries = queries,
            udpEnabled = udpEnabled,
            udpVerified = udpOk,
            verifiedAtEpochMs = verifiedAt
        )
    }

    /** 供单元测试模拟休眠/过期场景。 */
    fun expireForTesting() {
        synchronized(lock) {
            lastCheckedWallMs = System.currentTimeMillis() - (EXPIRY_MS + 5_000L)
        }
    }

    private fun isFreshLocked(maxMs: Long): Boolean {
        if (_trippedReason != null) return false
        val wallElapsed = System.currentTimeMillis() - lastCheckedWallMs
        if (wallElapsed < 0L || wallElapsed >= maxMs) return false
        val monoElapsedMs = (System.nanoTime() - lastCheckedMonoNanos) / 1_000_000L
        return monoElapsedMs in 0L until maxMs
    }

    companion object {
        const val RECHECK_INTERVAL_MS: Long = 15_000L
        const val EXPIRY_MS: Long = 30_000L

        /** 真实网络环境启动核验：经当前代理与加密 DoH 访问 IP123、Cloudflare 及（可选）STUN UDP。 */
        suspend fun openLive(
            dialer: UpstreamTunnelDialing,
            dns: SecureDnsClient,
            stunRelay: StunUdpRelay?,
            preRefreshCheck: (() -> Unit)? = null
        ): ExitRouteMonitor {
            val ip123Probe: suspend () -> BrowserRegion = {
                val text = fetchTextOverProxy(
                    host = "ip123.in",
                    path = "/ip.json",
                    dialer = dialer,
                    dns = dns
                )
                BrowserRegion.parse(text)
            }
            val cfProbe: suspend () -> CloudflareTraceResult = {
                val text = fetchTextOverProxy(
                    host = "www.cloudflare.com",
                    path = "/cdn-cgi/trace",
                    dialer = dialer,
                    dns = dns
                )
                BrowserRegion.parseCloudflareTrace(text)
            }
            val udpProbe: (suspend () -> String)? = stunRelay?.let { relay ->
                { relay.probePublicIPv4(dns) }
            }
            val monitor = open(
                ip123Probe = ip123Probe,
                cloudflareProbe = cfProbe,
                udpProbe = udpProbe,
                dohCounter = { dns.completedCount },
                preRefreshCheck = preRefreshCheck
            )
            stunRelay?.setExpectedBaselineIP(monitor.baselineIP)
            return monitor
        }

        /** 通用基线建立入口（支持单元测试注入模拟探针）。 */
        suspend fun open(
            ip123Probe: suspend () -> BrowserRegion,
            cloudflareProbe: suspend () -> CloudflareTraceResult,
            udpProbe: (suspend () -> String)? = null,
            dohCounter: () -> Int = { 2 },
            preRefreshCheck: (() -> Unit)? = null
        ): ExitRouteMonitor {
            val region = try {
                ip123Probe()
            } catch (e: CancellationException) {
                throw e
            } catch (e: JingError) {
                throw e
            } catch (_: Throwable) {
                throw JingError.ExitUnavailable("无法经所选代理取得 IP123 公网 IPv4、时区或语言，已阻止启动。")
            }

            val cf = try {
                cloudflareProbe()
            } catch (e: CancellationException) {
                throw e
            } catch (e: JingError) {
                throw e
            } catch (_: Throwable) {
                throw JingError.ExitUnavailable("无法经所选代理核对 Cloudflare 出口，已阻止启动。")
            }

            if (cf.ip != region.ip) {
                throw JingError.ExitMismatch("IP123 与 Cloudflare 观测到的出口 IP 不同，已阻止启动。请检查代理是否分流或轮换出口。")
            }

            var udpVerified = false
            if (udpProbe != null) {
                val udpIP = try {
                    udpProbe()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: JingError) {
                    throw e
                } catch (_: Throwable) {
                    throw JingError.ExitUnavailable("无法经住宅代理核对公网 UDP 出口，已阻止启动。")
                }
                if (udpIP != region.ip) {
                    throw JingError.StunMismatch("住宅公网 UDP 与 TCP 出口不同，已阻止开启受控 UDP。请改用“严格拦截全部 UDP”。")
                }
                udpVerified = true
            }

            return ExitRouteMonitor(
                region = region,
                initialColo = cf.colo,
                udpEnabled = udpProbe != null,
                initialUdpVerified = udpVerified,
                cloudflareProbe = cloudflareProbe,
                udpProbe = udpProbe,
                dohCounter = dohCounter,
                preRefreshCheck = preRefreshCheck
            )
        }

        /** 经选定代理与加密 DoH 访问纯文本/JSON 诊断端点（不使用系统代理、系统 DNS 或重定向）。 */
        suspend fun fetchTextOverProxy(
            host: String,
            path: String,
            dialer: UpstreamTunnelDialing,
            dns: SecureDnsClient
        ): String {
            val answer = dns.resolvePublicIPv4(host)
            val raw = dialer.openRawTunnel(ipv4 = answer.ipv4, port = 443, timeoutMs = 8_000)
            val reqText = buildString {
                append("GET $path HTTP/1.1\r\n")
                append("Host: $host\r\n")
                append("User-Agent: Mozilla/5.0 (Linux; Android 15) JingChuang/1.0\r\n")
                append("Accept: application/json, text/plain\r\n")
                append("Accept-Encoding: identity\r\n")
                append("Cache-Control: no-cache\r\n")
                append("Connection: close\r\n\r\n")
            }
            val rawResp = TlsExchange.exchangeHTTPS(
                rawTunnel = raw,
                sniHost = host,
                httpRequest = reqText.toByteArray(Charsets.US_ASCII),
                timeoutMs = 8_500
            )
            val body = HttpResponseParser.parseBody(rawResp, requiredContentType = null)
            return String(body, Charsets.UTF_8)
        }
    }
}
