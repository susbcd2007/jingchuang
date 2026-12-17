import Foundation

/// 生成纯 ASCII macOS `pf` 防火墙锚点规则与 `hev-socks5-tunnel` YAML 配置。
/// 全部参数在拼装前均经过严格白名单校验（公网 IPv4、端口、BSD 接口名），杜绝规则注入或非 ASCII 解析异常。
public enum FirewallRuleBuilder {
    public static let pfAnchorName = "com.apple/000.jingchuang"
    public static let tunnelIPv4 = "10.8.0.2"
    public static let tunnelPeerIPv4 = "10.8.0.1"
    public static let tunnelIPv6 = "fd00:7::2"
    public static let virtualDnsIP = "10.8.0.53"
    public static let tunnelMTU = 1500

    public struct PfRuleSpec: Equatable, Sendable {
        public let physicalInterface: String
        public let utunInterface: String
        public let gatewayIPv4: String
        public let gatewayPort: UInt16
        public let stunRelayIPv4: String?
        public let stunRelayPort: UInt16?
        public let blackholeMode: Bool

        public init(
            physicalInterface: String,
            utunInterface: String,
            gatewayIPv4: String,
            gatewayPort: UInt16,
            stunRelayIPv4: String? = nil,
            stunRelayPort: UInt16? = nil,
            blackholeMode: Bool = false
        ) {
            self.physicalInterface = physicalInterface
            self.utunInterface = utunInterface
            self.gatewayIPv4 = gatewayIPv4
            self.gatewayPort = gatewayPort
            self.stunRelayIPv4 = stunRelayIPv4
            self.stunRelayPort = stunRelayPort
            self.blackholeMode = blackholeMode
        }
    }

    /// 构造挂载到 `com.apple/000.jingchuang` 的纯 ASCII `pf` 防泄露规则：
    /// - 放行本机回环 `lo0` 与 `utun` IPv4 流量（包括 `10.8.0.53` 虚拟 DNS）；
    /// - 正常态在物理网口仅放行 DHCP、上游代理网关 TCP 及（可选）STUN UDP 中继；
    /// - 黑洞熔断态撤销上游放行，彻底切断一切出站外联，绝不回退本机真实网络；
    /// - 全程强制拦截全部 IPv6、非隧道 DNS 53 与其余所有直连外网 IPv4。
    public static func buildPfAnchorRules(spec: PfRuleSpec) throws -> String {
        guard Policy.isValidBSDInterfaceName(spec.physicalInterface),
              spec.physicalInterface != "lo0",
              !spec.physicalInterface.hasPrefix("utun") else {
            throw JingError.policyViolation("物理网卡接口名非法：\(spec.physicalInterface)")
        }
        guard Policy.isValidBSDInterfaceName(spec.utunInterface),
              spec.utunInterface.hasPrefix("utun") else {
            throw JingError.policyViolation("隧道网卡接口名非法：\(spec.utunInterface)")
        }
        guard Policy.isCanonicalPublicIPv4(spec.gatewayIPv4), spec.gatewayPort >= 1 else {
            throw JingError.policyViolation("上游代理网关 IPv4 或端口非法。")
        }
        if let stunIP = spec.stunRelayIPv4 {
            guard Policy.isCanonicalPublicIPv4(stunIP),
                  let stunPort = spec.stunRelayPort, stunPort >= 1 else {
                throw JingError.policyViolation("STUN UDP 中继 IPv4 或端口非法。")
            }
        }

        var lines: [String] = [
            "# JingChuang macOS pf anchor (auto-generated, ASCII only)",
            "pass quick on lo0 all"
        ]

        if spec.blackholeMode {
            lines.append("block drop quick on \(spec.utunInterface) all")
            lines.append("block drop out quick inet6 all")
            lines.append("block drop in quick inet6 all")
            lines.append("block drop out quick inet all")
            return lines.joined(separator: "\n") + "\n"
        }

        lines.append("pass quick on \(spec.utunInterface) inet all")
        lines.append("block drop quick on \(spec.utunInterface) inet6 all")
        lines.append("pass out quick on \(spec.physicalInterface) inet proto udp from any port 68 to any port 67 keep state")
        lines.append("pass in quick on \(spec.physicalInterface) inet proto udp from any port 67 to any port 68 keep state")
        lines.append("pass out quick on \(spec.physicalInterface) inet proto tcp to \(spec.gatewayIPv4) port \(spec.gatewayPort) flags any keep state")

        if let stunIP = spec.stunRelayIPv4, let stunPort = spec.stunRelayPort {
            lines.append("pass out quick on \(spec.physicalInterface) inet proto udp to \(stunIP) port \(stunPort) keep state")
        }

        lines.append("block drop out quick inet6 all")
        lines.append("block drop in quick inet6 all")
        lines.append("block drop out quick inet proto { tcp udp } to any port 53")
        lines.append("block drop out quick inet all")

        return lines.joined(separator: "\n") + "\n"
    }

    /// 构造 100% 纯 ASCII 的 `hev-socks5-tunnel` macOS 配置文件，指向本机回环 `LocalRelayServer`。
    public static func buildHevMacYAML(utunName: String, localSocksPort: UInt16) throws -> String {
        guard Policy.isValidBSDInterfaceName(utunName), utunName.hasPrefix("utun") else {
            throw JingError.policyViolation("隧道网卡名称无效：\(utunName)")
        }
        guard localSocksPort >= 1 else {
            throw JingError.policyViolation("本机中转端口非法。")
        }
        return """
        tunnel:
          name: \(utunName)
          mtu: \(tunnelMTU)
          ipv4: \(tunnelIPv4)
          ipv6: '\(tunnelIPv6)'

        socks5:
          port: \(localSocksPort)
          address: 127.0.0.1
          udp: 'udp'

        misc:
          task-stack-size: 32768
          tcp-buffer-size: 8192
          max-session-count: 1024
          connect-timeout: 10000
          tcp-read-write-timeout: 180000
          udp-read-write-timeout: 60000
          log-file: stderr
          log-level: warn
        """
    }
}
