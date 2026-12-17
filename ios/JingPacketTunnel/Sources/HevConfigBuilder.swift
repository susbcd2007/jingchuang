import Foundation

/// 生成纯 ASCII 低内存 `hev-socks5-tunnel` YAML 配置。
/// 注意：`Tun2SocksKit` 5.20.0 内部将 `content.count` 作为字节数传入 C 层，
/// 因此本配置必须保持 100% 纯 ASCII，禁止写入中文或非 ASCII 注释。
enum HevConfigBuilder {
    static let tunnelIPv4 = "10.8.0.2"
    static let tunnelIPv6 = "fd00:7::2"
    static let virtualDnsIP = "10.8.0.53"
    static let tunnelMTU = 1500

    static func buildYAML(localSocksPort: UInt16) -> String {
        """
        tunnel:
          mtu: \(tunnelMTU)
          ipv4: \(tunnelIPv4)
          ipv6: '\(tunnelIPv6)'

        socks5:
          port: \(localSocksPort)
          address: 127.0.0.1
          udp: 'udp'

        misc:
          task-stack-size: 24576
          tcp-buffer-size: 4096
          max-session-count: 256
          connect-timeout: 10000
          tcp-read-write-timeout: 180000
          udp-read-write-timeout: 20000
          log-file: stderr
          log-level: warn
        """
    }
}
