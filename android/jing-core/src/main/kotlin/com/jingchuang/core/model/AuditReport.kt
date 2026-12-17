package com.jingchuang.core.model

import java.util.UUID

/**
 * 单项核验结果。
 */
data class AuditCheckItem(
    val id: String = UUID.randomUUID().toString(),
    val title: String,
    val passed: Boolean,
    val detail: String
)

/**
 * 本机自检报告（离线可跑，验证策略、DoH 编解码、STUN 协议、硬件 Keystore 与系统能力）。
 */
data class SelfCheckReport(
    val executedAtEpochMs: Long = System.currentTimeMillis(),
    val items: List<AuditCheckItem>
) {
    val allPassed: Boolean
        get() = items.isNotEmpty() && items.all { it.passed }

    val passedCount: Int
        get() = items.count { it.passed }
}

/**
 * 出口实机核验报告（对应桌面版 ExitAudit.cs：IP123 + Cloudflare + DoH + STUN UDP + WebRTC ICE）。
 */
data class ExitAuditReport(
    val executedAtEpochMs: Long = System.currentTimeMillis(),
    val profileName: String,
    val snapshot: ExitSnapshot?,
    val items: List<AuditCheckItem>,
    val summaryTitle: String,
    val summaryDetail: String,
    val hasWarning: Boolean
)
