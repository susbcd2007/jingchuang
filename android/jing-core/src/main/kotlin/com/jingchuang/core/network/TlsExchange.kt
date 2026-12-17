package com.jingchuang.core.network

import com.jingchuang.core.model.JingError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.SocketTimeoutException
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * 在已通过代理打通的裸 TCP 隧道上叠加严格 TLS 握手与 HTTPS 单次请求交换。
 * 绝不触发任何系统 DNS 查询，同时严格校验 SNI 与服务器证书主机名匹配。
 */
object TlsExchange {
    private const val MAX_RESPONSE_BYTES = 96 * 1024

    suspend fun exchangeHTTPS(
        rawTunnel: RawTcpStream,
        sniHost: String,
        httpRequest: ByteArray,
        timeoutMs: Int = 8_500
    ): ByteArray = withContext(Dispatchers.IO) {
        val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        var sslSocket: SSLSocket? = null
        try {
            sslSocket = sslFactory.createSocket(rawTunnel.socket, sniHost, 443, true) as SSLSocket
            sslSocket.soTimeout = timeoutMs
            val params = sslSocket.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            params.serverNames = listOf(SNIHostName(sniHost))
            sslSocket.sslParameters = params

            sslSocket.startHandshake()

            val verifier = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!verifier.verify(sniHost, sslSocket.session)) {
                throw JingError.GatewayBroken("TLS 证书主机名校验失败（期望 $sniHost）。")
            }

            val out = sslSocket.outputStream
            out.write(httpRequest)
            out.flush()

            val input = sslSocket.inputStream
            val buffer = ByteArray(8192)
            val result = ByteArrayOutputStream(4096)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                if (result.size() + n > MAX_RESPONSE_BYTES) {
                    throw JingError.GatewayBroken("HTTPS 响应体超过安全上限（96KB）。")
                }
                result.write(buffer, 0, n)
            }
            result.toByteArray()
        } catch (e: JingError) {
            throw e
        } catch (_: SocketTimeoutException) {
            throw JingError.Timeout("TLS/HTTPS 通信超时（$sniHost）。")
        } catch (e: Exception) {
            throw JingError.GatewayBroken("TLS/HTTPS 通信失败（$sniHost）：${e.message}")
        } finally {
            runCatching { sslSocket?.close() }
            rawTunnel.close()
        }
    }
}
