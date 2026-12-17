package com.jingchuang.core.network

import com.jingchuang.core.model.JingError
import com.jingchuang.core.policy.Policy
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket

/**
 * 底层套接字工厂抽象：
 * - 在 Android VpnService 隧道模式下，由实现类对每个出站 TCP/UDP 套接字调用 `VpnService.protect()` 并绑定锁定的物理 `Network`；
 * - 在免 VPN 隔离浏览器与 JVM 单元测试中，直接使用默认套接字实现。
 */
interface ProtectedSocketFactory {
    fun createProtectedTcpSocket(): Socket
    fun createProtectedUdpSocket(): DatagramSocket
    fun resolveProxyGatewayIPv4(host: String): String
}

/**
 * 默认套接字工厂实现（适用于免 VPN 隔离浏览器、在线出口核验与 JVM 单元测试）。
 */
open class DefaultSocketFactory : ProtectedSocketFactory {
    override fun createProtectedTcpSocket(): Socket = Socket()

    override fun createProtectedUdpSocket(): DatagramSocket = DatagramSocket()

    override fun resolveProxyGatewayIPv4(host: String): String {
        val trimmed = host.trim()
        if (Policy.isCanonicalPublicIPv4(trimmed)) {
            return trimmed
        }
        val validHost = Policy.validateHost(trimmed, allowPublicIP = false)
        val addresses = try {
            resolveHostAddresses(validHost)
        } catch (e: Exception) {
            throw JingError.GatewayBroken("无法解析代理网关域名（$validHost）：${e.message}")
        }
        for (addr in addresses) {
            if (addr is Inet4Address) {
                val ip = addr.hostAddress ?: continue
                if (Policy.isCanonicalPublicIPv4(ip)) {
                    return ip
                }
            }
        }
        throw JingError.InvalidProfile("代理网关域名未解析出有效的公网 IPv4 地址，已拒绝连接。")
    }

    protected open fun resolveHostAddresses(host: String): Array<InetAddress> =
        InetAddress.getAllByName(host)
}
