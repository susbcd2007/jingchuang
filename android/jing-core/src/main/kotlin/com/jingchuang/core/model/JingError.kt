package com.jingchuang.core.model

/**
 * 净窗核心统一错误类型，保持与桌面版、iOS 版一致的明确中文语义，不泄露账号密码或完整出口信息。
 */
sealed class JingError(override val message: String) : Exception(message) {
    class PolicyViolation(msg: String) : JingError(msg)
    class InvalidProfile(msg: String) : JingError(msg)
    object CredentialsMissing : JingError("请先为当前代理路线配置认证凭据，未配置时禁止转发。")
    object CredentialsUnreadable : JingError("代理加密凭据无法读取，请重新填写并保存配置。")
    object GatewayMethodRejected : JingError("住宅网关未接受 SOCKS5 用户名密码认证（RFC 1929），已拒绝明文降级。")
    object GatewayAuthFailed : JingError("代理认证失败，请检查用户名、密码及服务商状态。")
    class GatewayBroken(msg: String) : JingError(msg)
    class DestinationRefused(msg: String) : JingError(msg)
    class ResolutionDenied(msg: String) : JingError(msg)
    class ExitMismatch(msg: String) : JingError(msg)
    class ExitUnavailable(msg: String) : JingError(msg)
    class ExitExpired(msg: String) : JingError(msg)
    object StunUnsupported : JingError("住宅 SOCKS5 网关不支持 UDP ASSOCIATE，无法开启受控公网 UDP，请改为拦截全部 UDP。")
    class StunMismatch(msg: String) : JingError(msg)
    object StunControlClosed : JingError("住宅 SOCKS5 UDP 控制连接已断开，已触发熔断保护。")
    class KillSwitchTripped(msg: String) : JingError(msg)
    class StorageFailed(msg: String) : JingError(msg)
    class Timeout(msg: String) : JingError(msg)
    object Cancelled : JingError("操作已取消。")
}
