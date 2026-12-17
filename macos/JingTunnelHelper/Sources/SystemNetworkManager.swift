import Foundation
import Darwin
import SystemConfiguration
import JingCore

/// 管理 macOS 底层系统网络状态：`utun` 探测与配置、防环主机路由、split-default 路由、
/// 内存态 `SCDynamicStore` DNS 重定向与还原（兼容手动 `Setup:` DNS）、以及 `pfctl -E/-X` 锚点 `com.apple/000.jingchuang`。
/// 全程使用数组参数调用系统二进制（零 shell 拼接），并支持失败逆序回滚与 `--recover` 应急清理。
final class SystemNetworkManager {
    private static let legacyPfAnchorName = "com.apple/jingchuang"
    private static let dnsFlushCooldownSeconds: TimeInterval = 10.0

    private var addedHostRoutes: [String] = []
    private var addedSplitRoutes = false
    private var addedVirtualDnsRoute = false
    private var appliedDnsOverride = false
    private var pfLoaded = false
    private var pfToken: String?
    private var activeUtun: String = ""
    private var activeConfig: HelperLaunchConfig?
    private var originalGlobalDnsDict: [String: Any]?
    private var originalServiceDnsDict: [String: Any]?
    private var originalSetupServiceDnsDict: [String: Any]?
    private var overriddenSetupServiceDns = false
    private var lastDnsFlushTime: Date = .distantPast
    private var pfRuleTempPath: String?

    var currentPfToken: String? { pfToken }

    /// 扫描当前存在的全部 `utun*` 接口名。
    static func listUtunInterfaces() -> Set<String> {
        var names = Set<String>()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return names }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let node = cursor {
            if let cName = node.pointee.ifa_name {
                let name = String(cString: cName)
                if name.hasPrefix("utun") {
                    names.insert(name)
                }
            }
            cursor = node.pointee.ifa_next
        }
        return names
    }

    /// 选择一个当前未被占用的 `utun` 名称（从 `utun12` 起避开系统内置 `utun0..11`）。
    static func pickFreeUtunName() -> String {
        let existing = listUtunInterfaces()
        for unit in 12..<64 {
            let candidate = "utun\(unit)"
            if !existing.contains(candidate) {
                return candidate
            }
        }
        return "utun64"
    }

    /// 等待 `hev-socks5-tunnel` 创建的 `utun` 出现并识别其真实接口名。
    static func waitForUtun(preferred: String, beforeSet: Set<String>, timeoutSeconds: TimeInterval = 4.5) -> String? {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            let now = listUtunInterfaces()
            if now.contains(preferred) {
                return preferred
            }
            let diff = now.subtracting(beforeSet)
            if let newlyCreated = diff.sorted().first {
                return newlyCreated
            }
            usleep(100_000)
        }
        return nil
    }

    /// 完整施加全机防泄露路由、虚拟 DNS 与 `pf` 锚点规则；任一步失败即自动逆序回滚。
    func applyTunnelNetworking(
        config: HelperLaunchConfig,
        utunName: String,
        hevPID: Int32
    ) throws {
        self.activeConfig = config
        self.activeUtun = utunName

        do {
            // 1. 幂等确保 utun 点对点地址、MTU 与 UP 状态
            try runSystemTool("/sbin/ifconfig", [
                utunName, "inet",
                FirewallRuleBuilder.tunnelIPv4,
                FirewallRuleBuilder.tunnelPeerIPv4,
                "netmask", "255.255.255.0",
                "mtu", String(FirewallRuleBuilder.tunnelMTU),
                "up"
            ])

            // 2. 添加上游网关（及可选 STUN 中继）经原物理路由器的直连主机路由，彻底防止 TUN 自环
            try addHostRoute(targetIPv4: config.gatewayIPv4, gatewayIPv4: config.routerIPv4)
            if let stunIP = config.stunRelayIPv4, stunIP != config.gatewayIPv4 {
                try addHostRoute(targetIPv4: stunIP, gatewayIPv4: config.routerIPv4)
            }

            // 3. 将虚拟 DNS 地址 10.8.0.53 与全网 IPv4 (0.0.0.0/1 + 128.0.0.0/1) 指向 utun
            _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-host", config.virtualDnsIP])
            try runSystemTool("/sbin/route", ["-n", "add", "-host", config.virtualDnsIP, "-interface", utunName])
            addedVirtualDnsRoute = true

            _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-net", "0.0.0.0/1"])
            _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-net", "128.0.0.0/1"])
            try runSystemTool("/sbin/route", ["-n", "add", "-net", "0.0.0.0/1", "-interface", utunName])
            try runSystemTool("/sbin/route", ["-n", "add", "-net", "128.0.0.0/1", "-interface", utunName])
            addedSplitRoutes = true

            // 4. 在内存动态配置库（SCDynamicStore）重定向系统 DNS 至 10.8.0.53（不污染磁盘 preferences.plist）
            applyDynamicStoreDns(virtualDnsIP: config.virtualDnsIP, primaryServiceID: config.primaryServiceID)
            appliedDnsOverride = true
            flushSystemDnsCache()

            // 5. 加载并启用 com.apple/000.jingchuang pf 防泄露锚点
            try loadPfRules(config: config, utunName: utunName, blackholeMode: false)

            // 6. 写入应急恢复快照，便于异常掉电或手动修复时一键清理
            saveRecoveryBackup(config: config, utunName: utunName, hevPID: hevPID)
        } catch {
            teardown()
            throw error
        }
    }

    /// 触发严格黑洞熔断：热重载 `com.apple/000.jingchuang` 锚点并立即清空非回环既有 pf 状态表，
    /// 彻底阻止既有 `keep state` 长连接绕过黑洞封堵规则。
    func enterBlackholeMode() throws {
        guard let config = activeConfig, !activeUtun.isEmpty else { return }
        try loadPfRules(config: config, utunName: activeUtun, blackholeMode: true)
        _ = runSystemToolAllowFail("/sbin/pfctl", ["-k", "10.8.0.0/24"])
        _ = runSystemToolAllowFail("/sbin/pfctl", ["-k", "0.0.0.0/0", "-k", "10.8.0.0/24"])
        _ = runSystemToolAllowFail("/sbin/pfctl", ["-k", config.gatewayIPv4])
        _ = runSystemToolAllowFail("/sbin/pfctl", ["-k", "0.0.0.0/0", "-k", config.gatewayIPv4])
        if let stunIP = config.stunRelayIPv4, !stunIP.isEmpty {
            _ = runSystemToolAllowFail("/sbin/pfctl", ["-k", stunIP])
            _ = runSystemToolAllowFail("/sbin/pfctl", ["-k", "0.0.0.0/0", "-k", stunIP])
        }
    }

    /// 安全撤销全部路由、DNS 覆盖与 `pf` 锚点，恢复系统原始网络状态。
    func teardown() {
        if pfLoaded {
            _ = runSystemToolAllowFail("/sbin/pfctl", ["-a", FirewallRuleBuilder.pfAnchorName, "-F", "all"])
            if let token = pfToken, !token.isEmpty {
                _ = runSystemToolAllowFail("/sbin/pfctl", ["-X", token])
            }
            pfToken = nil
            pfLoaded = false
        }
        if let tmpPf = pfRuleTempPath {
            try? FileManager.default.removeItem(atPath: tmpPf)
            pfRuleTempPath = nil
        }

        if appliedDnsOverride {
            restoreDynamicStoreDns(primaryServiceID: activeConfig?.primaryServiceID)
            flushSystemDnsCache()
            appliedDnsOverride = false
        }

        if addedSplitRoutes {
            _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-net", "0.0.0.0/1"])
            _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-net", "128.0.0.0/1"])
            addedSplitRoutes = false
        }

        if addedVirtualDnsRoute, let dnsIP = activeConfig?.virtualDnsIP {
            _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-host", dnsIP])
            addedVirtualDnsRoute = false
        }

        for ip in addedHostRoutes.reversed() {
            _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-host", ip])
        }
        addedHostRoutes.removeAll()

        try? FileManager.default.removeItem(atPath: NetworkRecoveryBackup.defaultPath)
    }

    /// 独立应急恢复入口（`jing-tunnel-helper --recover`）：即使守护进程已异常退出，也可彻底还原系统网络。
    static func emergencyRecover() -> String {
        var actions: [String] = []

        if HelperSecureStorage.verifyRegularRootOwnedFile(atPath: NetworkRecoveryBackup.defaultPath),
           let data = try? Data(contentsOf: URL(fileURLWithPath: NetworkRecoveryBackup.defaultPath)),
           let backup = try? makeDecoder().decode(NetworkRecoveryBackup.self, from: data) {
            if let hevPid = backup.hevPID,
               hevPid > 1,
               hevPid != getpid(),
               verifyProcessExecutableName(pid: hevPid, expectedBasename: "hev-socks5-tunnel") {
                _ = Darwin.kill(hevPid, SIGTERM)
                actions.append("已向残留隧道内核 PID \(hevPid) 发送停止信号")
            }
            if let daemonPid = backup.daemonPID,
               daemonPid > 1,
               daemonPid != getpid(),
               verifyProcessExecutableName(pid: daemonPid, expectedBasename: "jing-tunnel-helper") {
                _ = Darwin.kill(daemonPid, SIGTERM)
                actions.append("已向残留助手 PID \(daemonPid) 发送停止信号")
            }
            _ = runSystemToolAllowFailStatic("/sbin/pfctl", ["-a", FirewallRuleBuilder.pfAnchorName, "-F", "all"])
            _ = runSystemToolAllowFailStatic("/sbin/pfctl", ["-a", legacyPfAnchorName, "-F", "all"])
            _ = runSystemToolAllowFailStatic("/sbin/pfctl", ["-k", "10.8.0.0/24"])
            if let token = backup.pfToken, isValidPfToken(token) {
                _ = runSystemToolAllowFailStatic("/sbin/pfctl", ["-X", token])
                actions.append("已释放 pf 令牌 \(token)")
            }
            _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-net", "0.0.0.0/1"])
            _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-net", "128.0.0.0/1"])
            if Policy.parseCanonicalIPv4(backup.virtualDnsIP) != nil {
                _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-host", backup.virtualDnsIP])
            }
            if Policy.isCanonicalPublicIPv4(backup.gatewayIPv4) {
                _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-host", backup.gatewayIPv4])
            }
            if let stunIP = backup.stunRelayIPv4, Policy.isCanonicalPublicIPv4(stunIP) {
                _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-host", stunIP])
            }
            restoreDnsFromBackup(backup)
            actions.append("已清理分流路由并还原系统 DNS")
            try? FileManager.default.removeItem(atPath: NetworkRecoveryBackup.defaultPath)
        } else {
            // 无快照（或快照未通过 root 属主核验）时执行兜底幂等清理
            _ = runSystemToolAllowFailStatic("/sbin/pfctl", ["-a", FirewallRuleBuilder.pfAnchorName, "-F", "all"])
            _ = runSystemToolAllowFailStatic("/sbin/pfctl", ["-a", legacyPfAnchorName, "-F", "all"])
            _ = runSystemToolAllowFailStatic("/sbin/pfctl", ["-k", "10.8.0.0/24"])
            _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-net", "0.0.0.0/1"])
            _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-net", "128.0.0.0/1"])
            _ = runSystemToolAllowFailStatic("/sbin/route", ["-n", "delete", "-host", FirewallRuleBuilder.virtualDnsIP])
            actions.append("已执行无快照兜底清理（清空 pf 锚点与默认分流路由）")
        }

        _ = runSystemToolAllowFailStatic("/usr/bin/dscacheutil", ["-flushcache"])
        _ = runSystemToolAllowFailStatic("/usr/bin/killall", ["-HUP", "mDNSResponder"])
        return actions.joined(separator: "；")
    }

    // MARK: - 内部系统配置实现

    private func addHostRoute(targetIPv4: String, gatewayIPv4: String) throws {
        _ = runSystemToolAllowFail("/sbin/route", ["-n", "delete", "-host", targetIPv4])
        try runSystemTool("/sbin/route", ["-n", "add", "-host", targetIPv4, gatewayIPv4])
        addedHostRoutes.append(targetIPv4)
    }

    private func loadPfRules(config: HelperLaunchConfig, utunName: String, blackholeMode: Bool) throws {
        // 先核查主 pf 规则表是否包含 `anchor "com.apple/*"`；若未加载，先载入系统 `/etc/pf.conf`，确保我们的锚点真正被求值
        let currentRules = runSystemToolCapture("/sbin/pfctl", ["-sr"])
        let rulesCombined = currentRules.stdout + "\n" + currentRules.stderr
        if !rulesCombined.contains("anchor \"com.apple/*\"") {
            try runSystemTool("/sbin/pfctl", ["-f", "/etc/pf.conf"])
        }

        let rules = try FirewallRuleBuilder.buildPfAnchorRules(spec: .init(
            physicalInterface: config.physicalInterface,
            utunInterface: utunName,
            gatewayIPv4: config.gatewayIPv4,
            gatewayPort: config.gatewayPort,
            stunRelayIPv4: config.stunRelayIPv4,
            stunRelayPort: config.stunRelayPort,
            blackholeMode: blackholeMode
        ))

        let runDir = try HelperSecureStorage.ensureSecureRootDirectory()
        let tmpPath = "\(runDir)/pf-\(getpid()).conf"
        guard let ruleData = rules.data(using: .ascii) else {
            throw JingError.helperUnavailable("生成的 pf 规则包含非 ASCII 字符。")
        }
        try HelperSecureStorage.writeSecureRootFile(data: ruleData, toPath: tmpPath)
        self.pfRuleTempPath = tmpPath

        try runSystemTool("/sbin/pfctl", ["-a", FirewallRuleBuilder.pfAnchorName, "-f", tmpPath])

        if !pfLoaded {
            let enableResult = runSystemToolCapture("/sbin/pfctl", ["-E"])
            guard enableResult.status == 0 else {
                _ = runSystemToolAllowFail("/sbin/pfctl", ["-a", FirewallRuleBuilder.pfAnchorName, "-F", "all"])
                let msg = enableResult.stderr.isEmpty ? enableResult.stdout : enableResult.stderr
                throw JingError.helperUnavailable("启用系统 pf 防火墙失败（退出码 \(enableResult.status)）：\(msg.prefix(200))")
            }
            let combined = enableResult.stdout + "\n" + enableResult.stderr
            if let token = parsePfToken(from: combined) {
                pfToken = token
            }
            pfLoaded = true
        }
    }

    private func parsePfToken(from output: String) -> String? {
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("token") {
                if let colon = trimmed.firstIndex(of: ":") {
                    let val = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
                    if !val.isEmpty, val.allSatisfy({ $0 >= "0" && $0 <= "9" }) {
                        return val
                    }
                }
            }
        }
        return nil
    }

    private func applyDynamicStoreDns(virtualDnsIP: String, primaryServiceID: String?) {
        guard let store = SCDynamicStoreCreate(nil, "com.jingchuang.macos.helper" as CFString, nil, nil) else {
            return
        }
        let globalKey = "State:/Network/Global/DNS" as CFString
        originalGlobalDnsDict = SCDynamicStoreCopyValue(store, globalKey) as? [String: Any]

        let newDnsDict: [String: Any] = [
            "ServerAddresses": [virtualDnsIP],
            "SupplementalMatchDomains": [""]
        ]

        if let sid = primaryServiceID, !sid.isEmpty {
            let setupKey = "Setup:/Network/Service/\(sid)/DNS" as CFString
            if let setupDict = SCDynamicStoreCopyValue(store, setupKey) as? [String: Any],
               let setupServers = setupDict["ServerAddresses"] as? [String],
               !setupServers.isEmpty {
                // 当用户配置了手动 DNS（位于 Setup:），同步备份并临时内存态覆盖，避免 configd 立即回写
                originalSetupServiceDnsDict = setupDict
                overriddenSetupServiceDns = true
                _ = SCDynamicStoreSetValue(store, setupKey, newDnsDict as CFDictionary)
            }

            let svcKey = "State:/Network/Service/\(sid)/DNS" as CFString
            originalServiceDnsDict = SCDynamicStoreCopyValue(store, svcKey) as? [String: Any]
            _ = SCDynamicStoreSetValue(store, svcKey, newDnsDict as CFDictionary)
        }
        _ = SCDynamicStoreSetValue(store, globalKey, newDnsDict as CFDictionary)
    }

    /// 运行期守护：若 DHCP 续租或系统配置更新导致 `State:` / `Setup:` DNS 偏离虚拟 DNS `10.8.0.53`，
    /// 立即重新钉回并按冷却窗口限频刷新 `mDNSResponder`（杜绝每秒 HUP 风暴）。
    func ensureDynamicDnsPinned() {
        guard appliedDnsOverride, let config = activeConfig else { return }
        guard let store = SCDynamicStoreCreate(nil, "com.jingchuang.macos.helper.dnsguard" as CFString, nil, nil) else {
            return
        }
        let targetServers = [config.virtualDnsIP]
        let globalKey = "State:/Network/Global/DNS" as CFString
        let currentGlobal = (SCDynamicStoreCopyValue(store, globalKey) as? [String: Any])?["ServerAddresses"] as? [String]

        var setupDrifted = false
        var serviceDrifted = false
        if let sid = config.primaryServiceID, !sid.isEmpty {
            let setupKey = "Setup:/Network/Service/\(sid)/DNS" as CFString
            if let setupDict = SCDynamicStoreCopyValue(store, setupKey) as? [String: Any],
               let setupServers = setupDict["ServerAddresses"] as? [String],
               !setupServers.isEmpty,
               setupServers != targetServers {
                if !overriddenSetupServiceDns {
                    originalSetupServiceDnsDict = setupDict
                    overriddenSetupServiceDns = true
                }
                setupDrifted = true
            }
            let svcKey = "State:/Network/Service/\(sid)/DNS" as CFString
            let currentSvc = (SCDynamicStoreCopyValue(store, svcKey) as? [String: Any])?["ServerAddresses"] as? [String]
            if currentSvc != targetServers {
                serviceDrifted = true
            }
        }

        if currentGlobal != targetServers || setupDrifted || serviceDrifted {
            let newDnsDict: [String: Any] = [
                "ServerAddresses": targetServers,
                "SupplementalMatchDomains": [""]
            ]
            if let sid = config.primaryServiceID, !sid.isEmpty {
                if overriddenSetupServiceDns {
                    let setupKey = "Setup:/Network/Service/\(sid)/DNS" as CFString
                    _ = SCDynamicStoreSetValue(store, setupKey, newDnsDict as CFDictionary)
                }
                let svcKey = "State:/Network/Service/\(sid)/DNS" as CFString
                _ = SCDynamicStoreSetValue(store, svcKey, newDnsDict as CFDictionary)
            }
            _ = SCDynamicStoreSetValue(store, globalKey, newDnsDict as CFDictionary)

            if Date().timeIntervalSince(lastDnsFlushTime) >= Self.dnsFlushCooldownSeconds {
                flushSystemDnsCache()
            }
        }
    }

    private func restoreDynamicStoreDns(primaryServiceID: String?) {
        guard let store = SCDynamicStoreCreate(nil, "com.jingchuang.macos.helper.restore" as CFString, nil, nil) else {
            return
        }
        if let sid = primaryServiceID, !sid.isEmpty {
            if overriddenSetupServiceDns {
                let setupKey = "Setup:/Network/Service/\(sid)/DNS" as CFString
                if let origSetup = originalSetupServiceDnsDict {
                    _ = SCDynamicStoreSetValue(store, setupKey, origSetup as CFDictionary)
                } else {
                    _ = SCDynamicStoreRemoveValue(store, setupKey)
                }
            }
            let svcKey = "State:/Network/Service/\(sid)/DNS" as CFString
            if let orig = originalServiceDnsDict {
                _ = SCDynamicStoreSetValue(store, svcKey, orig as CFDictionary)
            } else {
                _ = SCDynamicStoreRemoveValue(store, svcKey)
            }
        }
        let globalKey = "State:/Network/Global/DNS" as CFString
        if let orig = originalGlobalDnsDict {
            _ = SCDynamicStoreSetValue(store, globalKey, orig as CFDictionary)
        } else {
            _ = SCDynamicStoreRemoveValue(store, globalKey)
        }
        originalGlobalDnsDict = nil
        originalServiceDnsDict = nil
        originalSetupServiceDnsDict = nil
        overriddenSetupServiceDns = false
    }

    private static func restoreDnsFromBackup(_ backup: NetworkRecoveryBackup) {
        guard let store = SCDynamicStoreCreate(nil, "com.jingchuang.macos.helper.recover" as CFString, nil, nil) else {
            return
        }
        if let sid = backup.primaryServiceID, isSafeServiceID(sid) {
            let setupKey = "Setup:/Network/Service/\(sid)/DNS" as CFString
            let validSetupServers = (backup.originalSetupServiceDnsServers ?? []).filter(isValidDnsServerAddress)
            if !validSetupServers.isEmpty {
                _ = SCDynamicStoreSetValue(store, setupKey, ["ServerAddresses": validSetupServers] as CFDictionary)
            } else if let curSetup = (SCDynamicStoreCopyValue(store, setupKey) as? [String: Any])?["ServerAddresses"] as? [String],
                      curSetup == [backup.virtualDnsIP] {
                _ = SCDynamicStoreRemoveValue(store, setupKey)
            }

            let svcKey = "State:/Network/Service/\(sid)/DNS" as CFString
            let validSvcServers = (backup.originalServiceDnsServers ?? []).filter(isValidDnsServerAddress)
            if !validSvcServers.isEmpty {
                _ = SCDynamicStoreSetValue(store, svcKey, ["ServerAddresses": validSvcServers] as CFDictionary)
            } else {
                _ = SCDynamicStoreRemoveValue(store, svcKey)
            }
        }
        let globalKey = "State:/Network/Global/DNS" as CFString
        let validGlobalServers = (backup.originalGlobalDnsServers ?? []).filter(isValidDnsServerAddress)
        if !validGlobalServers.isEmpty {
            _ = SCDynamicStoreSetValue(store, globalKey, ["ServerAddresses": validGlobalServers] as CFDictionary)
        } else {
            _ = SCDynamicStoreRemoveValue(store, globalKey)
        }
    }

    private func flushSystemDnsCache() {
        lastDnsFlushTime = Date()
        _ = runSystemToolAllowFail("/usr/bin/dscacheutil", ["-flushcache"])
        _ = runSystemToolAllowFail("/usr/bin/killall", ["-HUP", "mDNSResponder"])
    }

    private func saveRecoveryBackup(config: HelperLaunchConfig, utunName: String, hevPID: Int32) {
        let backup = NetworkRecoveryBackup(
            createdAt: Date(),
            utunInterface: utunName,
            physicalInterface: config.physicalInterface,
            gatewayIPv4: config.gatewayIPv4,
            stunRelayIPv4: config.stunRelayIPv4,
            routerIPv4: config.routerIPv4,
            virtualDnsIP: config.virtualDnsIP,
            primaryServiceID: config.primaryServiceID,
            pfToken: pfToken,
            originalGlobalDnsServers: originalGlobalDnsDict?["ServerAddresses"] as? [String],
            originalServiceDnsServers: originalServiceDnsDict?["ServerAddresses"] as? [String],
            originalSetupServiceDnsServers: originalSetupServiceDnsDict?["ServerAddresses"] as? [String],
            hevPID: hevPID,
            daemonPID: getpid()
        )
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        if let data = try? enc.encode(backup) {
            try? HelperSecureStorage.writeSecureRootFile(data: data, toPath: NetworkRecoveryBackup.defaultPath)
        }
    }

    private static func verifyProcessExecutableName(pid: Int32, expectedBasename: String) -> Bool {
        let res = runSystemToolCaptureStatic("/bin/ps", ["-p", String(pid), "-o", "comm="])
        guard res.status == 0, !res.stdout.isEmpty else { return false }
        guard let firstLine = res.stdout.components(separatedBy: .newlines).first?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !firstLine.isEmpty else {
            return false
        }
        let base = (firstLine as NSString).lastPathComponent
        return base == expectedBasename
    }

    private static func isValidPfToken(_ token: String) -> Bool {
        !token.isEmpty && token.count <= 32 && token.allSatisfy { $0 >= "0" && $0 <= "9" }
    }

    private static func isSafeServiceID(_ sid: String) -> Bool {
        !sid.isEmpty && sid.count <= 128 && sid.allSatisfy { ch in
            (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || ch == "-" || ch == "_" || ch == "."
        }
    }

    private static func isValidDnsServerAddress(_ addr: String) -> Bool {
        if Policy.parseCanonicalIPv4(addr) != nil { return true }
        // 兼容系统原有 IPv6 DNS 服务器回写（严格限制十六进制与冒号）
        return addr.contains(":") && addr.count >= 2 && addr.count <= 45 && addr.allSatisfy { ch in
            (ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f") || (ch >= "A" && ch <= "F") || ch == ":"
        }
    }

    private static func makeDecoder() -> JSONDecoder {
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return dec
    }

    private func runSystemTool(_ path: String, _ args: [String]) throws {
        let res = runSystemToolCapture(path, args)
        if res.status != 0 {
            let msg = res.stderr.isEmpty ? res.stdout : res.stderr
            throw JingError.helperUnavailable("系统命令 \(path) 执行失败（退出码 \(res.status)）：\(msg.prefix(200))")
        }
    }

    @discardableResult
    private func runSystemToolAllowFail(_ path: String, _ args: [String]) -> Int32 {
        Self.runSystemToolAllowFailStatic(path, args)
    }

    @discardableResult
    private static func runSystemToolAllowFailStatic(_ path: String, _ args: [String]) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        } catch {
            return -1
        }
    }

    private func runSystemToolCapture(_ path: String, _ args: [String]) -> (status: Int32, stdout: String, stderr: String) {
        Self.runSystemToolCaptureStatic(path, args)
    }

    private static func runSystemToolCaptureStatic(_ path: String, _ args: [String]) -> (status: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            return (
                proc.terminationStatus,
                String(data: outData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "",
                String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            )
        } catch {
            return (-1, "", error.localizedDescription)
        }
    }
}
