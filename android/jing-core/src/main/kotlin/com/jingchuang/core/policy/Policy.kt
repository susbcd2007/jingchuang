package com.jingchuang.core.policy

import com.jingchuang.core.model.JingError
import java.net.URI

/**
 * 四段 IPv4 无符号字节表示。
 */
data class IPv4Octets(val b0: Int, val b1: Int, val b2: Int, val b3: Int) {
    fun format(): String = "$b0.$b1.$b2.$b3"
    fun toByteArray(): ByteArray = byteArrayOf(b0.toByte(), b1.toByte(), b2.toByte(), b3.toByte())
}

/**
 * 已通过策略校验的连接目标。
 */
data class ConnectTarget(
    val host: String,
    val port: Int,
    val isIPv4: Boolean
)

/**
 * 严格网络访问策略（1:1 复刻桌面版 Network.cs Policy 与 iOS 版），阻断私网、回环、CGNAT、Fake-IP 与本地域名。
 */
object Policy {
    private val blockedSuffixes = listOf(
        ".local", ".localhost", ".localdomain", ".home", ".lan",
        ".internal", ".corp", ".home.arpa", ".onion", ".invalid",
        ".test", ".example", ".arpa"
    )

    private val allowedHttpMethods = setOf("GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS")

    /** 解析严格规范的十进制点分 IPv4（拒绝前导零、空格或非四段形式）。 */
    fun parseCanonicalIPv4(raw: String): IPv4Octets? {
        if (raw.isEmpty() || raw.length > 15) return null
        val parts = raw.split('.')
        if (parts.size != 4) return null
        val octets = IntArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            for (ch in part) {
                if (ch !in '0'..'9') return null
            }
            val value = part.toIntOrNull() ?: return null
            if (value !in 0..255) return null
            octets[i] = value
        }
        return IPv4Octets(octets[0], octets[1], octets[2], octets[3])
    }

    fun formatIPv4(octets: IPv4Octets): String = octets.format()

    /** 校验四段 IPv4 是否属于公网单播地址（剔除私网、回环、CGNAT、Fake-IP 198.18.0.0/15 及保留段）。 */
    fun isPublicIPv4(b: IPv4Octets): Boolean {
        if (b.b0 == 0) return false                                       // 0.0.0.0/8 当前网络
        if (b.b0 == 10) return false                                      // 10.0.0.0/8 私网
        if (b.b0 == 100 && b.b1 in 64..127) return false                  // 100.64.0.0/10 CGNAT
        if (b.b0 == 127) return false                                     // 127.0.0.0/8 回环
        if (b.b0 == 169 && b.b1 == 254) return false                      // 169.254.0.0/16 链路本地
        if (b.b0 == 172 && b.b1 in 16..31) return false                   // 172.16.0.0/12 私网
        if (b.b0 == 192 && b.b1 == 0 && (b.b2 == 0 || b.b2 == 2)) return false // 保留与 TEST-NET-1
        if (b.b0 == 192 && b.b1 == 88 && b.b2 == 99) return false         // 6to4 中继
        if (b.b0 == 192 && b.b1 == 168) return false                      // 192.168.0.0/16 私网
        if (b.b0 == 198 && (b.b1 == 18 || b.b1 == 19)) return false       // 198.18.0.0/15 Fake-IP
        if (b.b0 == 198 && b.b1 == 51 && b.b2 == 100) return false        // TEST-NET-2
        if (b.b0 == 203 && b.b1 == 0 && b.b2 == 113) return false         // TEST-NET-3
        if (b.b0 >= 224) return false                                     // 组播与保留/广播段
        return true
    }

    fun isCanonicalPublicIPv4(raw: String): Boolean {
        val octets = parseCanonicalIPv4(raw) ?: return false
        return isPublicIPv4(octets)
    }

    /** 校验公网域名（或允许公网 IPv4），拒绝单段主机名、IPv6、私网与保留后缀。 */
    fun validateHost(raw: String, allowPublicIP: Boolean = false): String {
        if (raw.isEmpty() || raw.length > 253) {
            throw JingError.PolicyViolation("请使用完整的公网域名。")
        }
        var normalized = raw.lowercase()
        if (normalized.endsWith('.') && normalized.length > 1) {
            normalized = normalized.dropLast(1)
        }
        if (allowPublicIP && isCanonicalPublicIPv4(normalized)) {
            return normalized
        }
        if (parseCanonicalIPv4(normalized) != null || normalized.contains(':')) {
            throw JingError.PolicyViolation(
                if (allowPublicIP) "仅接受公网域名或标准公网 IPv4，拒绝私网、回环、IPv6 及保留地址。"
                else "仅接受公网域名，不接受 IP、单段主机名或本地地址。"
            )
        }
        val labels = normalized.split('.')
        if (labels.size < 2) {
            throw JingError.PolicyViolation("仅接受完整的公网域名，不接受单段主机名。")
        }
        for ((idx, label) in labels.withIndex()) {
            if (label.isEmpty() || label.length > 63) {
                throw JingError.PolicyViolation("域名格式无效。")
            }
            val first = label.first()
            val last = label.last()
            if (idx == labels.lastIndex) {
                if (label.length < 2 || !isAsciiLetter(first) || !isAsciiAlphaNum(last)) {
                    throw JingError.PolicyViolation("顶级域名格式无效。")
                }
            } else {
                if (!isAsciiAlphaNum(first) || !isAsciiAlphaNum(last)) {
                    throw JingError.PolicyViolation("域名标签首尾不能为连字符或非法字符。")
                }
            }
            for (ch in label) {
                if (!isAsciiAlphaNum(ch) && ch != '-') {
                    throw JingError.PolicyViolation("域名包含非法字符。")
                }
            }
        }
        for (suffix in blockedSuffixes) {
            if (normalized.endsWith(suffix)) {
                throw JingError.PolicyViolation("不允许本地或保留域名（$suffix）。")
            }
        }
        return normalized
    }

    /** 校验隔离浏览器输入网址：仅允许 HTTPS 443 端口的公网域名，禁止 IP、账号密码或控制字符。 */
    fun validateBrowserURL(input: String): String {
        var s = input.trim()
        if (s.isEmpty() || s.length > 2048) {
            throw JingError.PolicyViolation("请填写有效的 HTTPS 网址。")
        }
        for (ch in s) {
            if (ch.isWhitespace() || Character.isISOControl(ch) || ch == '\\' || ch == '"' || ch == '<' || ch == '>') {
                throw JingError.PolicyViolation("网址中不能包含空格、引号、反斜杠或控制字符。")
            }
        }
        if (!s.contains("://")) {
            s = "https://$s"
        }
        val uri = try {
            URI(s)
        } catch (_: Exception) {
            throw JingError.PolicyViolation("网址格式无效，请检查后重试。")
        }
        val scheme = uri.scheme?.lowercase()
        if (scheme != "https" || uri.rawUserInfo != null) {
            throw JingError.PolicyViolation("仅支持 HTTPS 的 443 端口，请勿输入账号、密码或非 HTTPS 协议。")
        }
        val rawAuthority = uri.rawAuthority
            ?: throw JingError.PolicyViolation("网址缺少主机名。")
        if (rawAuthority.contains('@')) {
            throw JingError.PolicyViolation("网址中禁止携带认证信息。")
        }
        if (uri.port != -1 && uri.port != 443) {
            throw JingError.PolicyViolation("隔离浏览器仅允许访问标准 HTTPS 443 端口。")
        }
        val rawHost = uri.host
            ?: throw JingError.PolicyViolation("网址主机名无效。")
        val validatedHost = validateHost(rawHost, allowPublicIP = false)
        val rawPath = uri.rawPath ?: ""
        val rawQuery = uri.rawQuery?.let { "?$it" } ?: ""
        val rawFragment = uri.rawFragment?.let { "#$it" } ?: ""
        return "https://$validatedHost$rawPath$rawQuery$rawFragment"
    }

    /** 解析本机中转收到的 `CONNECT host:port HTTP/1.1` 报文。 */
    fun parseConnectRequest(
        header: String,
        allowAllPorts: Boolean,
        allowPublicIP: Boolean
    ): ConnectTarget {
        if (header.isEmpty() || header.toByteArray(Charsets.UTF_8).size > 8192 || !header.endsWith("\r\n\r\n")) {
            throw JingError.PolicyViolation("代理 CONNECT 请求头格式异常。")
        }
        val lineEnd = header.indexOf("\r\n")
        if (lineEnd <= 0) {
            throw JingError.PolicyViolation("缺少请求行。")
        }
        val firstLine = header.substring(0, lineEnd)
        val parts = firstLine.split(' ')
        if (parts.size != 3 || parts[0] != "CONNECT" || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0")) {
            throw JingError.PolicyViolation("仅接受标准 HTTP/1.0 或 HTTP/1.1 CONNECT。")
        }
        val authority = parts[1]
        val colon = authority.lastIndexOf(':')
        if (colon <= 0 || colon >= authority.lastIndex) {
            throw JingError.PolicyViolation("CONNECT 目标缺少端口。")
        }
        val rawHost = authority.substring(0, colon)
        val rawPort = authority.substring(colon + 1)
        val port = rawPort.toIntOrNull()
        if (port == null || port !in 1..65535) {
            throw JingError.PolicyViolation("CONNECT 目标端口非法。")
        }
        if (!allowAllPorts && port != 443) {
            throw JingError.PolicyViolation("隔离浏览器严格模式仅允许 443 端口。")
        }
        val host = validateHost(rawHost, allowPublicIP = allowPublicIP)
        return ConnectTarget(host = host, port = port, isIPv4 = isCanonicalPublicIPv4(host))
    }

    /** 解析明文 HTTP 代理请求并剥离 `Proxy-*` 敏感请求头。 */
    fun parseHttpProxyRequest(header: String): Pair<ConnectTarget, String> {
        if (header.isEmpty() || header.toByteArray(Charsets.UTF_8).size > 8192 || !header.endsWith("\r\n\r\n")) {
            throw JingError.PolicyViolation("HTTP 代理请求头异常。")
        }
        val lines = header.split("\r\n")
        val requestLine = lines.firstOrNull()
            ?: throw JingError.PolicyViolation("缺少 HTTP 请求行。")
        val parts = requestLine.split(' ')
        if (parts.size != 3 || parts[0] !in allowedHttpMethods || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0")) {
            throw JingError.PolicyViolation("无效的 HTTP 代理请求。")
        }
        val uri = try {
            URI(parts[1])
        } catch (_: Exception) {
            throw JingError.PolicyViolation("无效的 HTTP 代理目标 URI。")
        }
        if (uri.scheme?.lowercase() != "http" || uri.rawUserInfo != null || uri.host.isNullOrEmpty()) {
            throw JingError.PolicyViolation("无效的 HTTP 代理请求。")
        }
        val port = if (uri.port == -1) 80 else uri.port
        if (port !in 1..65535) {
            throw JingError.PolicyViolation("HTTP 端口非法。")
        }
        val host = validateHost(uri.host, allowPublicIP = true)
        val rawPath = uri.rawPath.let { if (it.isNullOrEmpty()) "/" else it }
        val pathWithQuery = if (uri.rawQuery != null) "$rawPath?${uri.rawQuery}" else rawPath
        val rebuilt = StringBuilder()
        rebuilt.append("${parts[0]} $pathWithQuery ${parts[2]}\r\n")
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            val lower = line.lowercase()
            if (lower.startsWith("proxy-connection:") || lower.startsWith("proxy-authorization:")) {
                continue
            }
            rebuilt.append(line).append("\r\n")
        }
        rebuilt.append("\r\n")
        return ConnectTarget(host = host, port = port, isIPv4 = isCanonicalPublicIPv4(host)) to rebuilt.toString()
    }

    private fun isAsciiLetter(ch: Char): Boolean = (ch in 'a'..'z') || (ch in 'A'..'Z')
    private fun isAsciiAlphaNum(ch: Char): Boolean = isAsciiLetter(ch) || (ch in '0'..'9')
}
