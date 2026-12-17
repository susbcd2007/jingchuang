import Foundation

/// 净窗核心统一错误类型，保持与桌面版一致的明确中文语义，不泄露账号密码或完整出口信息。
public enum JingError: Error, LocalizedError, Equatable, Sendable {
    case policyViolation(String)
    case invalidProfile(String)
    case credentialsMissing
    case credentialsUnreadable
    case gatewayMethodRejected
    case gatewayAuthFailed
    case gatewayBroken(String)
    case destinationRefused(String)
    case resolutionDenied(String)
    case exitMismatch(String)
    case exitUnavailable(String)
    case exitExpired(String)
    case stunUnsupported
    case stunMismatch(String)
    case stunControlClosed
    case killSwitchTripped(String)
    case storageFailed(String)
    case timeout(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .policyViolation(let msg): return msg
        case .invalidProfile(let msg): return msg
        case .credentialsMissing: return "请先为当前代理路线配置认证凭据，未配置时禁止转发。"
        case .credentialsUnreadable: return "代理加密凭据无法读取，请重新填写并保存配置。"
        case .gatewayMethodRejected: return "住宅网关未接受 SOCKS5 用户名密码认证（RFC 1929），已拒绝明文降级。"
        case .gatewayAuthFailed: return "代理认证失败，请检查用户名、密码及服务商状态。"
        case .gatewayBroken(let msg): return msg
        case .destinationRefused(let msg): return msg
        case .resolutionDenied(let msg): return msg
        case .exitMismatch(let msg): return msg
        case .exitUnavailable(let msg): return msg
        case .exitExpired(let msg): return msg
        case .stunUnsupported: return "住宅 SOCKS5 网关不支持 UDP ASSOCIATE，无法开启受控公网 UDP，请改为拦截全部 UDP。"
        case .stunMismatch(let msg): return msg
        case .stunControlClosed: return "住宅 SOCKS5 UDP 控制连接已断开，已触发熔断保护。"
        case .killSwitchTripped(let msg): return msg
        case .storageFailed(let msg): return msg
        case .timeout(let msg): return msg
        case .cancelled: return "操作已取消。"
        }
    }
}
