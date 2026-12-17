import Foundation
import Darwin
import JingCore

/// 特权助手根级安全运行目录与受信任组件路径管理（全部位于 root 独占 `0700` 的 `/var/run/jingchuang`）。
enum HelperSecureStorage {
    static let rootRunDirectory = "/var/run/jingchuang"
    static let recoveryBackupPath = "/var/run/jingchuang/net-backup.json"

    /// 确保 `/var/run/jingchuang` 存在、非符号链接、属主为 root (uid 0) 且权限为 0700。
    @discardableResult
    static func ensureSecureRootDirectory() throws -> String {
        let path = rootRunDirectory
        var st = stat()
        if lstat(path, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFDIR else {
                throw JingError.helperUnavailable("安全运行目录 \(path) 非目录（疑似符号链接篡改），已拒绝启动。")
            }
            guard st.st_uid == 0 else {
                throw JingError.helperUnavailable("安全运行目录 \(path) 属主不是 root（uid=\(st.st_uid)），已拒绝启动。")
            }
            if (st.st_mode & 0o777) != 0o700 {
                guard chmod(path, 0o700) == 0 else {
                    throw JingError.helperUnavailable("无法将 \(path) 权限收紧为 0700。")
                }
            }
            return path
        }

        guard mkdir(path, 0o700) == 0 else {
            throw JingError.helperUnavailable("无法创建特权安全目录 \(path)（errno=\(errno)）。")
        }
        guard lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == 0 else {
            throw JingError.helperUnavailable("创建后校验特权安全目录 \(path) 失败。")
        }
        _ = chmod(path, 0o700)
        return path
    }

    /// 校验指定路径为常规文件（非符号链接）且属主为 root (uid 0)。
    static func verifyRegularRootOwnedFile(atPath path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        guard (st.st_mode & S_IFMT) == S_IFREG else { return false }
        return st.st_uid == 0
    }

    /// 以 `O_NOFOLLOW` + `0600` 原子写入 root 独占文件，并在写入前后通过 `lstat` 核对属主与非符号链接。
    static func writeSecureRootFile(data: Data, toPath path: String) throws {
        _ = try ensureSecureRootDirectory()
        var st = stat()
        if lstat(path, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == 0 else {
                throw JingError.helperUnavailable("拒绝写入非 root 常规文件或符号链接：\(path)")
            }
        }
        let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw JingError.helperUnavailable("无法打开安全运行文件：\(path)（errno=\(errno)）")
        }
        defer { Darwin.close(fd) }
        _ = fchmod(fd, 0o600)

        let writeOK = data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return data.isEmpty }
            var written = 0
            while written < data.count {
                let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                if n == 0 { return false }
                written += n
            }
            return true
        }
        guard writeOK else {
            throw JingError.helperUnavailable("写入安全运行文件失败：\(path)")
        }
        guard verifyRegularRootOwnedFile(atPath: path) else {
            throw JingError.helperUnavailable("写入后校验安全运行文件属主失败：\(path)")
        }
    }

    /// 始终将 `hev-socks5-tunnel` 钉死为与当前 `jing-tunnel-helper` 同目录的兄弟可执行文件，
    /// 彻底忽略配置 JSON 中可能被非特权端篡改的外部二进制路径。
    static func resolvePinnedHevBinaryPath() throws -> String {
        let selfURL: URL
        if let bundleExec = Bundle.main.executableURL {
            selfURL = bundleExec.resolvingSymlinksInPath()
        } else {
            selfURL = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        }
        let siblingPath = selfURL.deletingLastPathComponent().appendingPathComponent("hev-socks5-tunnel").path
        var st = stat()
        guard lstat(siblingPath, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              FileManager.default.isExecutableFile(atPath: siblingPath) else {
            throw JingError.helperUnavailable("未在 jing-tunnel-helper 同目录找到可执行的 hev-socks5-tunnel：\(siblingPath)")
        }
        return siblingPath
    }
}

/// 由非特权主应用写入并交由 `jing-tunnel-helper` 加载的隧道会话配置。
/// 注意：本配置绝不包含任何上游代理账号或密码（凭据全程留在主应用进程与用户钥匙串中）。
struct HelperLaunchConfig: Codable {
    let parentPID: Int32
    let ownerUID: UInt32
    let ownerGID: UInt32
    let localSocksPort: UInt16
    let gatewayIPv4: String
    let gatewayPort: UInt16
    let stunRelayIPv4: String?
    let stunRelayPort: UInt16?
    let physicalInterface: String
    let routerIPv4: String
    let primaryServiceID: String?
    let virtualDnsIP: String
    let controlSocketPath: String
    let readyFilePath: String
    let hevBinaryPath: String?
    let controlToken: String

    func validate() throws {
        guard parentPID > 1 else {
            throw JingError.helperUnavailable("主应用进程 ID 非法。")
        }
        guard localSocksPort >= 1024 else {
            throw JingError.helperUnavailable("本地中转端口非法。")
        }
        guard Policy.isCanonicalPublicIPv4(gatewayIPv4), gatewayPort >= 1 else {
            throw JingError.policyViolation("上游网关 IPv4 或端口非法。")
        }
        if let stunIP = stunRelayIPv4 {
            guard Policy.isCanonicalPublicIPv4(stunIP),
                  let stunPort = stunRelayPort, stunPort >= 1 else {
                throw JingError.policyViolation("STUN UDP 中继地址或端口非法。")
            }
        }
        guard Policy.isValidBSDInterfaceName(physicalInterface),
              physicalInterface != "lo0",
              !physicalInterface.hasPrefix("utun") else {
            throw JingError.policyViolation("物理网卡接口名非法：\(physicalInterface)")
        }
        guard Policy.isValidUnicastIPv4(routerIPv4) else {
            throw JingError.policyViolation("默认网关路由器 IPv4 非法：\(routerIPv4)")
        }
        guard Policy.parseCanonicalIPv4(virtualDnsIP) != nil else {
            throw JingError.policyViolation("虚拟 DNS 地址非法：\(virtualDnsIP)")
        }
        if let sid = primaryServiceID, !sid.isEmpty {
            let validSid = sid.allSatisfy { ch in
                (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || ch == "-" || ch == "_" || ch == "."
            }
            guard validSid else {
                throw JingError.policyViolation("系统网络服务 ID 包含非法字符。")
            }
        }
        guard controlToken.count >= 32,
              controlToken.allSatisfy({ ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f") || ($0 >= "A" && $0 <= "F") }) else {
            throw JingError.policyViolation("控制通道令牌格式非法。")
        }
        guard controlSocketPath.hasPrefix("/tmp/jingchuang-") || controlSocketPath.hasPrefix("/var/tmp/jingchuang-"),
              !controlSocketPath.contains("..") else {
            throw JingError.policyViolation("控制套接字路径不在安全临时目录中。")
        }
        guard readyFilePath.hasPrefix("/tmp/jingchuang-") || readyFilePath.hasPrefix("/var/tmp/jingchuang-"),
              !readyFilePath.contains("..") else {
            throw JingError.policyViolation("就绪状态文件路径不在安全临时目录中。")
        }
        // 忽略配置传入的 hevBinaryPath，强制校验与 jing-tunnel-helper 同目录的兄弟可执行文件
        _ = try HelperSecureStorage.resolvePinnedHevBinaryPath()
    }
}

/// 助手启动就绪或失败回执（写入 `readyFilePath` 并由 `--daemonize` 回显给主应用）。
struct HelperReadyPayload: Codable {
    let ok: Bool
    let utunInterface: String?
    let daemonPID: Int32?
    let pfToken: String?
    let errorMessage: String?
}

/// 助手控制面请求（通过 Unix Domain Socket 交互，须携带随机令牌与 PID 校验）。
struct HelperControlRequest: Codable {
    let token: String
    let action: String // "status" | "blackhole" | "stop"
}

/// 助手控制面响应。
struct HelperControlResponse: Codable {
    let ok: Bool
    let running: Bool
    let blackholed: Bool
    let hevAlive: Bool
    let utunInterface: String
    let message: String
}

/// 持久化网络恢复备份（用于异常断电后或用户点击「修复系统网络」时一键清理残留路由与 pf 规则）。
struct NetworkRecoveryBackup: Codable {
    let createdAt: Date
    let utunInterface: String
    let physicalInterface: String
    let gatewayIPv4: String
    let stunRelayIPv4: String?
    let routerIPv4: String
    let virtualDnsIP: String
    let primaryServiceID: String?
    let pfToken: String?
    let originalGlobalDnsServers: [String]?
    let originalServiceDnsServers: [String]?
    let originalSetupServiceDnsServers: [String]?
    let hevPID: Int32?
    let daemonPID: Int32?

    static let defaultPath = HelperSecureStorage.recoveryBackupPath
}
