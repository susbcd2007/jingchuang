package com.jingchuang.core.model

import kotlinx.serialization.Serializable

/**
 * 系统级 VPN 隧道的精确状态机。
 */
@Serializable
enum class TunnelPhase {
    IDLE,
    CONNECTING,
    CONNECTED,
    /** 严格黑洞熔断状态：VPN 仍保持占位以拦截流量，绝不回退蜂窝/Wi-Fi，所有转发已切断。 */
    TRIPPED,
    STOPPING,
    FAILED;

    val displayTitle: String
        get() = when (this) {
            IDLE -> "未连接"
            CONNECTING -> "正在核验出口并建立隧道"
            CONNECTED -> "防护运行中"
            TRIPPED -> "已触发黑洞熔断"
            STOPPING -> "正在安全关闭"
            FAILED -> "启动未通过"
        }
}

/**
 * 出口地区与一致性核验快照（仅保存脱敏或摘要信息，不记录访问网址与凭据）。
 */
@Serializable
data class ExitSnapshot(
    val maskedIP: String,
    val countryCode: String,
    val regionName: String,
    val city: String,
    val language: String,
    val timeZone: String,
    val zoneCorrected: Boolean,
    val cloudflareColo: String,
    val dohQueries: Int,
    val udpEnabled: Boolean,
    val udpVerified: Boolean,
    val verifiedAtEpochMs: Long = System.currentTimeMillis()
) {
    val regionSummary: String
        get() {
            val place = if (city.isEmpty()) countryCode else "$countryCode · $city"
            val suffix = if (zoneCorrected) "（按州校正）" else ""
            return "$place · $language · $timeZone$suffix"
        }

    companion object {
        fun maskIPv4(ip: String): String {
            val parts = ip.split(".")
            if (parts.size != 4) return "已核验出口"
            return "${parts[0]}.${parts[1]}.*.${parts[3]}"
        }
    }
}

/**
 * 实时隧道流量统计。
 */
@Serializable
data class TrafficStats(
    val upBytes: Long = 0L,
    val downBytes: Long = 0L,
    val upPackets: Long = 0L,
    val downPackets: Long = 0L,
    val activeConnections: Int = 0,
    val blockedUdpCount: Int = 0,
    val dohQueryCount: Int = 0,
    val stunVerifiedReplies: Int = 0
)

/**
 * VPN 隧道完整运行态快照。
 */
@Serializable
data class TunnelRuntimeState(
    val phase: TunnelPhase = TunnelPhase.IDLE,
    val profileId: String? = null,
    val profileName: String = "",
    val proxyKind: ProxyKind? = null,
    val udpMode: UdpPolicyMode = UdpPolicyMode.BLOCK_ALL,
    val appSplitMode: AppSplitMode = AppSplitMode.GLOBAL,
    val isolatedAppCount: Int = 0,
    val physicalNetworkLabel: String = "",
    val snapshot: ExitSnapshot? = null,
    val stats: TrafficStats = TrafficStats(),
    val statusMessage: String = "空闲中，未建立隧道。",
    val faultReason: String? = null,
    val updatedAtEpochMs: Long = System.currentTimeMillis()
) {
    val isActive: Boolean
        get() = phase == TunnelPhase.CONNECTED || phase == TunnelPhase.TRIPPED

    val isBusy: Boolean
        get() = phase == TunnelPhase.CONNECTING || phase == TunnelPhase.STOPPING
}
