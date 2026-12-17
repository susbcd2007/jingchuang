package com.jingchuang.core.model

import com.jingchuang.core.policy.Policy
import kotlinx.serialization.Serializable
import java.util.UUID

/**
 * 上游代理协议类型。
 */
@Serializable
enum class ProxyKind {
    /** 住宅 SOCKS5 专线（默认主推）：强制公网 IPv4、强制 RFC 1929 认证（拒绝降级）、可选受控 STUN UDP。 */
    RESIDENTIAL_SOCKS5,
    /** 通用 SOCKS5 代理：支持公网 IPv4 或公网域名、可选认证与受控 STUN UDP。 */
    SOCKS5,
    /** 通用 HTTP CONNECT 代理：支持公网 IPv4 或公网域名、可选 Basic 认证、强制拦截全部 UDP。 */
    HTTP_CONNECT;

    val displayName: String
        get() = when (this) {
            RESIDENTIAL_SOCKS5 -> "住宅 SOCKS5 专线"
            SOCKS5 -> "通用 SOCKS5"
            HTTP_CONNECT -> "通用 HTTP 代理"
        }

    val shortBadge: String
        get() = when (this) {
            RESIDENTIAL_SOCKS5 -> "住宅专线"
            SOCKS5 -> "SOCKS5"
            HTTP_CONNECT -> "HTTP"
        }

    val supportsControlledStunUdp: Boolean
        get() = this == RESIDENTIAL_SOCKS5 || this == SOCKS5

    val requiresStrictPublicIPv4Host: Boolean
        get() = this == RESIDENTIAL_SOCKS5

    val requiresAuth: Boolean
        get() = this == RESIDENTIAL_SOCKS5
}

/**
 * UDP 转发策略（与桌面版 StunUdp.cs / iOS 版保持一致）。
 */
@Serializable
enum class UdpPolicyMode {
    /** 严格拦截全部非 DNS UDP（含 QUIC 443 与 WebRTC UDP）。 */
    BLOCK_ALL,
    /** 仅放行 12 个白名单 STUN 服务器（3478/19302）经 RFC 1928 UDP ASSOCIATE 转发，并实时核验公网 UDP IP == TCP 出口。 */
    RESIDENTIAL_STUN;

    val displayName: String
        get() = when (this) {
            BLOCK_ALL -> "严格拦截全部 UDP"
            RESIDENTIAL_STUN -> "受控公网 STUN UDP"
        }

    val detailText: String
        get() = when (this) {
            BLOCK_ALL -> "阻断 QUIC 与全部外部 UDP（含 WebRTC），防漏最严。"
            RESIDENTIAL_STUN -> "仅经住宅 UDP ASSOCIATE 转发 12 个主流 STUN，并实时核对与 TCP 出口一致；未知 UDP 与 QUIC 仍全部拦截。"
        }
}

/**
 * Android VpnService 按应用隔离模式。
 */
@Serializable
enum class AppSplitMode {
    /** 全机保护（仅排除净窗自身防路由环路）。 */
    GLOBAL,
    /** 仅隔离选定应用（白名单模式，未选中应用走本机网络，适合只隔离 Chrome / Claude / ChatGPT）。 */
    ALLOWLIST_APPS,
    /** 全局保护但排除选定应用（黑名单模式，适合微信/银行等本地应用直连）。 */
    DISALLOWLIST_APPS;

    val displayName: String
        get() = when (this) {
            GLOBAL -> "全机保护"
            ALLOWLIST_APPS -> "仅隔离指定应用"
            DISALLOWLIST_APPS -> "全局排除指定应用"
        }

    val summaryText: String
        get() = when (this) {
            GLOBAL -> "手机全部应用统一进入净窗防泄露隧道（推荐配合系统「始终开启 VPN」使用）。"
            ALLOWLIST_APPS -> "仅勾选的应用（如 Chrome、Claude、ChatGPT）走住宅专线，其余国内应用完全不受影响。"
            DISALLOWLIST_APPS -> "除勾选排除的应用外，手机全部应用均经净窗防泄露隧道出站。"
        }
}

/**
 * 代理档案元数据（可持久化为 JSON，绝不包含明文密码）。
 */
@Serializable
data class ProxyProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val kind: ProxyKind,
    val host: String,
    val port: Int,
    val username: String = "",
    val hasPassword: Boolean = false,
    val udpMode: UdpPolicyMode = UdpPolicyMode.RESIDENTIAL_STUN,
    val createdAtEpochMs: Long = System.currentTimeMillis(),
    val updatedAtEpochMs: Long = System.currentTimeMillis()
) {
    /** 实际生效的 UDP 策略（HTTP CONNECT 代理始终回落到严格阻断）。 */
    val effectiveUdpMode: UdpPolicyMode
        get() = if (kind.supportsControlledStunUdp) udpMode else UdpPolicyMode.BLOCK_ALL

    /** 脱敏后的地址摘要，用于界面展示与日志，不暴露完整凭据。 */
    val endpointSummary: String
        get() = "$host:$port"

    /** 验证档案元数据的合法性（不含密码本身，密码另由 ProxyCredentials.validate 校验）。 */
    fun validateMetadata() {
        val trimmedName = name.trim()
        if (trimmedName.isEmpty() || trimmedName.length > 48) {
            throw JingError.InvalidProfile("路线名称需为 1 到 48 个非空白字符。")
        }
        val trimmedHost = host.trim()
        if (kind.requiresStrictPublicIPv4Host) {
            if (!Policy.isCanonicalPublicIPv4(trimmedHost)) {
                throw JingError.InvalidProfile("住宅 SOCKS5 网关须填写标准公网 IPv4，避免在连接网关前触发系统 DNS 解析。")
            }
        } else {
            Policy.validateHost(trimmedHost, allowPublicIP = true)
        }
        if (port !in 1..65535) {
            throw JingError.InvalidProfile("端口须为 1 到 65535 之间的整数。")
        }
        if (kind.requiresAuth) {
            if (!ProxyCredentials.isValidCredentialField(username)) {
                throw JingError.InvalidProfile("住宅专线必须填写 1 到 255 字节的用户名（不含控制字符）。")
            }
        } else if (username.isNotEmpty()) {
            if (!ProxyCredentials.isValidCredentialField(username)) {
                throw JingError.InvalidProfile("用户名长度须为 1 到 255 个 UTF-8 字节，且不能包含控制字符。")
            }
        }
    }
}

/**
 * 敏感代理凭据（仅驻留内存与 Android Keystore 加密存储，不写入普通 JSON 或日志）。
 */
data class ProxyCredentials(
    val username: String,
    val password: String
) {
    val isEmpty: Boolean
        get() = username.isEmpty() && password.isEmpty()

    fun validate(kind: ProxyKind) {
        if (kind.requiresAuth) {
            if (!isValidCredentialField(username) || !isValidCredentialField(password)) {
                throw JingError.InvalidProfile("住宅专线用户名和密码各须为 1 到 255 个 UTF-8 字节，不能空白或包含控制字符。")
            }
            return
        }
        if (username.isEmpty() && password.isEmpty()) {
            return
        }
        if (!isValidCredentialField(username) || !isValidCredentialField(password)) {
            throw JingError.InvalidProfile("启用认证时，用户名和密码均须为 1 到 255 个 UTF-8 字节且不含控制字符。")
        }
    }

    override fun toString(): String = "ProxyCredentials(redacted)"

    companion object {
        fun isValidCredentialField(value: String): Boolean {
            if (value.trim().isEmpty()) return false
            for (ch in value) {
                if (Character.isISOControl(ch)) return false
            }
            val byteCount = value.toByteArray(Charsets.UTF_8).size
            return byteCount in 1..255
        }
    }
}

/**
 * 完整可执行代理配置（已解析出固定公网 IPv4）。
 */
data class ResolvedProxyTarget(
    val profile: ProxyProfile,
    val resolvedIPv4: String,
    val credentials: ProxyCredentials?
) {
    init {
        profile.validateMetadata()
        if (!Policy.isCanonicalPublicIPv4(resolvedIPv4)) {
            throw JingError.InvalidProfile("上游代理地址未能解析为有效的公网 IPv4，已阻止连接。")
        }
        if (credentials != null) {
            credentials.validate(profile.kind)
        } else if (profile.kind.requiresAuth) {
            throw JingError.CredentialsMissing
        }
    }
}

/**
 * 应用级安全、分应用隔离与浏览器偏好设置。
 */
@Serializable
data class AppSettings(
    val browserSyncLocaleAndTimezone: Boolean = true,
    val browserBlockWebRTC: Boolean = true,
    val defaultAuditUrl: String = "https://ip123.in/zh/claude-ai/",
    val appSplitMode: AppSplitMode = AppSplitMode.GLOBAL,
    val allowlistPackages: List<String> = emptyList(),
    val disallowlistPackages: List<String> = emptyList()
)
