import Foundation
import Network
import Darwin
#if os(macOS)
import SystemConfiguration
#endif

/// 单个物理网络接口的纯数据描述（支持离线单元测试）。
public struct PhysicalInterfaceInfo: Equatable, Hashable, Identifiable, Sendable {
    public var id: String { bsdName }
    public let bsdName: String
    public let displayName: String
    public let hardwareKind: HardwareKind
    public let ipv4: String
    public let routerIPv4: String?
    public let serviceID: String?
    public let isPrimaryDefault: Bool

    public enum HardwareKind: String, Codable, Equatable, Hashable, Sendable {
        case wifi
        case ethernet
        case other

        public var label: String {
            switch self {
            case .wifi: return "Wi-Fi"
            case .ethernet: return "有线以太网"
            case .other: return "物理网口"
            }
        }
    }

    public init(
        bsdName: String,
        displayName: String,
        hardwareKind: HardwareKind,
        ipv4: String,
        routerIPv4: String? = nil,
        serviceID: String? = nil,
        isPrimaryDefault: Bool = false
    ) {
        self.bsdName = bsdName
        self.displayName = displayName
        self.hardwareKind = hardwareKind
        self.ipv4 = ipv4
        self.routerIPv4 = routerIPv4
        self.serviceID = serviceID
        self.isPrimaryDefault = isPrimaryDefault
    }

    public var summaryText: String {
        "\(displayName) (\(bsdName) · \(ipv4))"
    }
}

/// 物理网络快照（包含所有在线物理网口、默认主物理网口与锁定的 NWInterface）。
public struct PhysicalNetworkSnapshot: Equatable, Sendable {
    public let activeInterfaces: [PhysicalInterfaceInfo]
    public let primaryInterface: PhysicalInterfaceInfo?
    public let observedAt: Date

    public init(
        activeInterfaces: [PhysicalInterfaceInfo],
        primaryInterface: PhysicalInterfaceInfo?,
        observedAt: Date = Date()
    ) {
        self.activeInterfaces = activeInterfaces
        self.primaryInterface = primaryInterface
        self.observedAt = observedAt
    }

    public var hasMultiplePhysicalInterfaces: Bool {
        activeInterfaces.count > 1
    }
}

/// 物理网卡筛选与策略裁决纯函数层（独立抽离以支持无真机全量单元测试）。
public enum PhysicalNetworkFilter {
    private static let excludedPrefixes: [String] = [
        "lo", "utun", "awdl", "llw", "bridge", "anpi", "ap",
        "gif", "stf", "vmenet", "feth", "ipsec", "ppp",
        "pdp_ip", "vmnet", "vboxnet", "docker", "tailscale",
        "wg", "tun", "tap", "xhc", "stf"
    ]

    /// 判断 BSD 接口名是否属于物理网卡候选（排除回环、VPN `utun`、AirDrop `awdl`、网桥与虚拟机网卡）。
    public static func isCandidatePhysicalInterfaceName(_ name: String) -> Bool {
        guard Policy.isValidBSDInterfaceName(name) else { return false }
        let lower = name.lowercased()
        for prefix in excludedPrefixes where lower.hasPrefix(prefix) {
            return false
        }
        return true
    }

    /// 校验该 IPv4 是否适合作为本机物理网卡出站地址（排除回环、链路本地、Fake-IP 与本程序自有 `10.8.0.x` 隧道段）。
    public static func isUsablePhysicalIPv4(_ ip: String) -> Bool {
        guard let octets = Policy.parseCanonicalIPv4(ip) else { return false }
        if octets.0 == 0 || octets.0 == 127 || octets.0 >= 224 { return false }
        if octets.0 == 169 && octets.1 == 254 { return false }
        if octets.0 == 198 && (octets.1 == 18 || octets.1 == 19) { return false }
        if octets.0 == 10 && octets.1 == 8 && octets.2 == 0 { return false }
        return true
    }

    /// 按策略从在线物理网口列表中选出待锁定网口：
    /// - 严格单物理网卡模式下，若有 >= 2 个活跃物理网口（如 Wi-Fi 与有线网线同时在线）则直接拒绝；
    /// - 默认模式下，锁定承载默认路由的主物理网口（并在后续运行中监控其掉线/切网/IP 变动）。
    public static func selectLockedInterface(
        from interfaces: [PhysicalInterfaceInfo],
        strictSingleNIC: Bool
    ) throws -> PhysicalInterfaceInfo {
        guard !interfaces.isEmpty else {
            throw JingError.physicalNetworkUnavailable("未检测到可用的在线物理网卡（Wi-Fi 或有线以太网），已阻止启动。")
        }
        if strictSingleNIC && interfaces.count > 1 {
            let names = interfaces.map { "\($0.displayName)(\($0.bsdName))" }.joined(separator: "、")
            throw JingError.multiplePhysicalInterfaces(
                "已开启「严格单物理网卡模式」，检测到多个活跃物理网口（\(names)）。请临时关闭其中一个后再试，或在设置中关闭严格单网卡限制。"
            )
        }
        if let primary = interfaces.first(where: \.isPrimaryDefault) {
            return primary
        }
        return interfaces[0]
    }

    /// 校验运行期物理网卡是否仍与启动前锁定快照完全一致（用于防止切网、拔网线或 DHCP 切换导致串网）。
    public static func detectNetworkDrift(
        locked: PhysicalInterfaceInfo,
        currentInterfaces: [PhysicalInterfaceInfo],
        strictSingleNIC: Bool
    ) -> String? {
        guard let matching = currentInterfaces.first(where: { $0.bsdName == locked.bsdName }) else {
            return "锁定的物理网卡 \(locked.displayName)（\(locked.bsdName)）已断开或下线，已触发熔断保护。"
        }
        if matching.ipv4 != locked.ipv4 {
            return "锁定网卡 \(locked.bsdName) 的本机 IPv4 发生变更（\(locked.ipv4) → \(matching.ipv4)），已触发熔断保护。"
        }
        if strictSingleNIC && currentInterfaces.count > 1 {
            return "严格单物理网卡模式下检测到新增在线物理网口，已触发熔断保护。"
        }
        if let oldRouter = locked.routerIPv4, !oldRouter.isEmpty,
           let newRouter = matching.routerIPv4, !newRouter.isEmpty,
           oldRouter != newRouter {
            return "物理网关路由器发生变更（\(oldRouter) → \(newRouter)），已触发熔断保护。"
        }
        return nil
    }
}

/// macOS 原生物理网络发现、接口绑定解析（`NWInterface` / `IP_BOUND_IF`）与运行期变更看守器。
public final class PhysicalNetworkMonitor: @unchecked Sendable {
    public init() {}

    /// 采集当前 macOS 全部活跃物理 IPv4 网卡及默认路由信息。
    public func captureSnapshot() -> PhysicalNetworkSnapshot {
        let ipv4ByIf = enumerateActiveIPv4ByInterface()

        #if os(macOS)
        let hardwareMap = enumerateHardwareInterfaces()
        let globalIPv4 = readGlobalIPv4State()
        let serviceByIf = enumerateServiceIPv4ByInterface()
        #else
        let hardwareMap: [String: (displayName: String, kind: PhysicalInterfaceInfo.HardwareKind)] = [:]
        let globalIPv4: (primaryInterface: String?, router: String?, serviceID: String?) = (nil, nil, nil)
        let serviceByIf: [String: (serviceID: String, router: String?)] = [:]
        #endif

        var interfaces: [PhysicalInterfaceInfo] = []
        for (bsdName, ipv4) in ipv4ByIf.sorted(by: { $0.key < $1.key }) {
            guard PhysicalNetworkFilter.isCandidatePhysicalInterfaceName(bsdName),
                  PhysicalNetworkFilter.isUsablePhysicalIPv4(ipv4) else {
                continue
            }
            // 若能通过 SystemConfiguration 获取硬件清单，则仅保留 Wi-Fi / 有线以太网硬件网口；否则回落允许 en*。
            let hw = hardwareMap[bsdName]
            if !hardwareMap.isEmpty && hw == nil {
                continue
            }
            let displayName = hw?.displayName ?? bsdName
            let kind = hw?.kind ?? (bsdName.hasPrefix("en") ? .ethernet : .other)
            let isPrimary = (globalIPv4.primaryInterface == bsdName)
            let svcInfo = serviceByIf[bsdName]
            let router = isPrimary ? (globalIPv4.router ?? svcInfo?.router) : svcInfo?.router
            let serviceID = isPrimary ? (globalIPv4.serviceID ?? svcInfo?.serviceID) : svcInfo?.serviceID

            interfaces.append(PhysicalInterfaceInfo(
                bsdName: bsdName,
                displayName: displayName,
                hardwareKind: kind,
                ipv4: ipv4,
                routerIPv4: router,
                serviceID: serviceID,
                isPrimaryDefault: isPrimary
            ))
        }

        // 将默认主物理网口排在首位，便于 UI 展示与默认选择
        interfaces.sort { lhs, rhs in
            if lhs.isPrimaryDefault != rhs.isPrimaryDefault {
                return lhs.isPrimaryDefault
            }
            return lhs.bsdName < rhs.bsdName
        }

        let primary = interfaces.first(where: \.isPrimaryDefault) ?? interfaces.first
        return PhysicalNetworkSnapshot(
            activeInterfaces: interfaces,
            primaryInterface: primary,
            observedAt: Date()
        )
    }

    /// 锁定物理网口并解析供 `NWParameters.requiredInterface` 使用的 `NWInterface` 对象。
    public func resolveLockedInterface(
        strictSingleNIC: Bool
    ) async throws -> (info: PhysicalInterfaceInfo, nwInterface: NWInterface?) {
        let snapshot = captureSnapshot()
        let selected = try PhysicalNetworkFilter.selectLockedInterface(
            from: snapshot.activeInterfaces,
            strictSingleNIC: strictSingleNIC
        )
        let nwIf = await lookupNWInterface(named: selected.bsdName)
        return (selected, nwIf)
    }

    /// 通过 `NWPathMonitor` 查找与 BSD 名称对应的 `NWInterface`（供 `NWParameters.requiredInterface` 绑定 `IP_BOUND_IF`）。
    public func lookupNWInterface(named bsdName: String) async -> NWInterface? {
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "com.jingchuang.nwif.\(UUID().uuidString.prefix(8))")

        return await withCheckedContinuation { (cont: CheckedContinuation<NWInterface?, Never>) in
            let once = OnceNeverContinuation(cont)
            let timer = DispatchWorkItem {
                if once.resume(returning: nil) {
                    monitor.pathUpdateHandler = nil
                    monitor.cancel()
                }
            }
            queue.asyncAfter(deadline: .now() + 1.5, execute: timer)

            monitor.pathUpdateHandler = { path in
                timer.cancel()
                let matched = path.availableInterfaces.first(where: { $0.name == bsdName })
                if once.resume(returning: matched) {
                    monitor.pathUpdateHandler = nil
                    monitor.cancel()
                }
            }
            monitor.start(queue: queue)
        }
    }

    private final class OnceNeverContinuation<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<T, Never>?

        init(_ continuation: CheckedContinuation<T, Never>) {
            self.continuation = continuation
        }

        @discardableResult
        func resume(returning value: T) -> Bool {
            lock.lock()
            let cont = continuation
            continuation = nil
            lock.unlock()
            guard let cont = cont else { return false }
            cont.resume(returning: value)
            return true
        }
    }

    // MARK: - 系统底层接口枚举

    private func enumerateActiveIPv4ByInterface() -> [String: String] {
        var result: [String: String] = [:]
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return result }
        defer { freeifaddrs(first) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let node = cursor {
            let flags = Int32(node.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isRunning = (flags & IFF_RUNNING) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp, isRunning, !isLoopback,
               let namePtr = node.pointee.ifa_name,
               let addrPtr = node.pointee.ifa_addr,
               addrPtr.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: namePtr)
                var sin = sockaddr_in()
                memcpy(&sin, addrPtr, MemoryLayout<sockaddr_in>.size)
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    if result[name] == nil && PhysicalNetworkFilter.isUsablePhysicalIPv4(ip) {
                        result[name] = ip
                    }
                }
            }
            cursor = node.pointee.ifa_next
        }
        return result
    }

    #if os(macOS)
    private func enumerateHardwareInterfaces() -> [String: (displayName: String, kind: PhysicalInterfaceInfo.HardwareKind)] {
        var map: [String: (displayName: String, kind: PhysicalInterfaceInfo.HardwareKind)] = [:]
        guard let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else {
            return map
        }
        for iface in all {
            guard let bsd = SCNetworkInterfaceGetBSDName(iface) as String?,
                  let rawType = SCNetworkInterfaceGetInterfaceType(iface) as String? else {
                continue
            }
            let kind: PhysicalInterfaceInfo.HardwareKind
            if rawType == (kSCNetworkInterfaceTypeIEEE80211 as String) {
                kind = .wifi
            } else if rawType == (kSCNetworkInterfaceTypeEthernet as String) {
                kind = .ethernet
            } else {
                continue
            }
            let label = (SCNetworkInterfaceGetLocalizedDisplayName(iface) as String?) ?? kind.label
            map[bsd] = (label, kind)
        }
        return map
    }

    private func readGlobalIPv4State() -> (primaryInterface: String?, router: String?, serviceID: String?) {
        guard let store = SCDynamicStoreCreate(nil, "com.jingchuang.macos.netmon" as CFString, nil, nil),
              let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any] else {
            return (nil, nil, nil)
        }
        let iface = dict["PrimaryInterface"] as? String
        let router = dict["Router"] as? String
        let serviceID = dict["PrimaryService"] as? String
        return (iface, router, serviceID)
    }

    private func enumerateServiceIPv4ByInterface() -> [String: (serviceID: String, router: String?)] {
        var map: [String: (serviceID: String, router: String?)] = [:]
        guard let store = SCDynamicStoreCreate(nil, "com.jingchuang.macos.netmon.svc" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/.*/IPv4" as CFString) as? [String] else {
            return map
        }
        for key in keys {
            guard let dict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let iface = dict["InterfaceName"] as? String else {
                continue
            }
            let parts = key.split(separator: "/")
            guard parts.count >= 4 else { continue }
            let serviceID = String(parts[3])
            let router = dict["Router"] as? String
            if map[iface] == nil || (router != nil && map[iface]?.router == nil) {
                map[iface] = (serviceID, router)
            }
        }
        return map
    }
    #endif
}
