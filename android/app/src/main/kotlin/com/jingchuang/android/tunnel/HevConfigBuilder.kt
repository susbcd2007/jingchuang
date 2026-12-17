package com.jingchuang.android.tunnel

/**
 * 生成纯 ASCII 低内存 `hev-socks5-tunnel` 2.21.0 YAML 配置。
 * 严格保持 100% 纯 ASCII，关闭本地文件日志防止敏感元数据残留。
 */
object HevConfigBuilder {
    const val TUNNEL_IPV4 = "10.8.0.2"
    const val TUNNEL_IPV6 = "fd00:7::2"
    const val VIRTUAL_DNS_IP = "10.8.0.53"
    const val TUNNEL_MTU = 1500

    private val asciiSafeCredRegex = Regex("^[A-Za-z0-9_-]{1,128}$")

    fun buildYaml(
        localSocksPort: Int,
        socksUsername: String? = null,
        socksPassword: String? = null
    ): String {
        val hasAuth = !socksUsername.isNullOrEmpty() || !socksPassword.isNullOrEmpty()
        if (hasAuth) {
            require(
                !socksUsername.isNullOrEmpty() &&
                    !socksPassword.isNullOrEmpty() &&
                    asciiSafeCredRegex.matches(socksUsername) &&
                    asciiSafeCredRegex.matches(socksPassword)
            ) {
                "Local SOCKS5 credentials must be non-empty pure ASCII [A-Za-z0-9_-]."
            }
        }
        val base = """
        tunnel:
          mtu: $TUNNEL_MTU
          ipv4: $TUNNEL_IPV4
          ipv6: '$TUNNEL_IPV6'
          icmp: 'off'

        socks5:
          port: $localSocksPort
          address: 127.0.0.1
          udp: 'udp'
        """.trimIndent()
        val authBlock = if (hasAuth) {
            "\n  username: '$socksUsername'\n  password: '$socksPassword'"
        } else {
            ""
        }
        val misc = """
        misc:
          task-stack-size: 86016
          tcp-buffer-size: 65536
          connect-timeout: 10000
          tcp-read-write-timeout: 180000
          udp-read-write-timeout: 60000
          log-file: null
          log-level: warn
        """.trimIndent()
        return "$base$authBlock\n\n$misc\n"
    }
}
