package com.jingchuang.android.tunnel

import hev.htproxy.TProxyService

/**
 * 底层 TUN 数据面统计结果。
 */
data class TunPacketStats(
    val txPackets: Long = 0L,
    val txBytes: Long = 0L,
    val rxPackets: Long = 0L,
    val rxBytes: Long = 0L
)

/**
 * `hev-socks5-tunnel` 2.21.0 原生 JNI 安全桥接层。
 * - `TProxyStartService` 内部启动独立 pthread 运行 lwIP/hev-task-system；
 * - `TProxyStopService` 会调用 `hev_socks5_tunnel_quit` 并 `pthread_join`，须在 IO 线程调用且先于关闭 TUN fd。
 */
object HevTunnelBridge {
    private val lifecycleLock = Any()

    @Volatile
    private var active = false

    fun isNativeAvailable(): Boolean = runCatching {
        TProxyService.TProxyIsRunning()
        true
    }.getOrDefault(false)

    fun start(configPath: String, tunFd: Int): Boolean = synchronized(lifecycleLock) {
        val ok = TProxyService.TProxyStartService(configPath, tunFd)
        if (ok) active = true
        ok
    }

    /** 幂等且串行化停止原生隧道，避免重复调用 TProxyStopService 导致二次 pthread_join 竞争。 */
    fun stop(): Boolean = synchronized(lifecycleLock) {
        if (!active && !isRunning()) return@synchronized true
        val stopped = runCatching {
            TProxyService.TProxyStopService()
        }.getOrDefault(false)
        active = false
        stopped
    }

    fun isRunning(): Boolean = runCatching {
        TProxyService.TProxyIsRunning()
    }.getOrDefault(false)

    fun getStats(): TunPacketStats = runCatching {
        val raw = TProxyService.TProxyGetStats()
        if (raw != null && raw.size >= 4) {
            TunPacketStats(
                txPackets = raw[0].coerceAtLeast(0L),
                txBytes = raw[1].coerceAtLeast(0L),
                rxPackets = raw[2].coerceAtLeast(0L),
                rxBytes = raw[3].coerceAtLeast(0L)
            )
        } else {
            TunPacketStats()
        }
    }.getOrDefault(TunPacketStats())
}
