package com.jingchuang.core.network

import com.jingchuang.core.model.JingError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * 封装带超时控制、精确读取与双向转发统计的 TCP 流。
 */
class RawTcpStream(val socket: Socket) : Closeable {
    private val closed = AtomicBoolean(false)

    init {
        runCatching { socket.tcpNoDelay = true }
    }

    val isClosed: Boolean
        get() = closed.get() || socket.isClosed

    suspend fun write(data: ByteArray, timeoutMs: Int = 5_000) = withContext(Dispatchers.IO) {
        if (isClosed) throw JingError.Cancelled
        try {
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            out.write(data)
            out.flush()
        } catch (e: SocketTimeoutException) {
            throw JingError.Timeout("TCP 写入超时。")
        } catch (e: Exception) {
            if (isClosed) throw JingError.Cancelled
            throw JingError.GatewayBroken("TCP 写入失败：${e.message}")
        }
    }

    suspend fun readExact(count: Int, timeoutMs: Int = 6_000): ByteArray = withContext(Dispatchers.IO) {
        if (count == 0) return@withContext ByteArray(0)
        if (isClosed) throw JingError.Cancelled
        val buf = ByteArray(count)
        var offset = 0
        try {
            socket.soTimeout = timeoutMs
            val input = socket.getInputStream()
            while (offset < count) {
                val n = input.read(buf, offset, count - offset)
                if (n < 0) throw EOFException("连接已提前关闭。")
                offset += n
            }
            buf
        } catch (e: SocketTimeoutException) {
            throw JingError.Timeout("TCP 读取超时。")
        } catch (e: EOFException) {
            throw JingError.GatewayBroken("远端提前关闭连接。")
        } catch (e: Exception) {
            if (isClosed) throw JingError.Cancelled
            throw JingError.GatewayBroken("TCP 读取失败：${e.message}")
        }
    }

    suspend fun readSome(maxBytes: Int = 4096, timeoutMs: Int = 30_000): ByteArray = withContext(Dispatchers.IO) {
        if (isClosed) return@withContext ByteArray(0)
        val buf = ByteArray(maxBytes)
        try {
            socket.soTimeout = timeoutMs
            val n = socket.getInputStream().read(buf)
            if (n <= 0) ByteArray(0) else buf.copyOf(n)
        } catch (_: SocketTimeoutException) {
            throw JingError.Timeout("TCP 读取超时。")
        } catch (e: Exception) {
            if (isClosed) ByteArray(0)
            else throw JingError.GatewayBroken("TCP 读取异常：${e.message}")
        }
    }

    /**
     * 逐字节读取直至出现指定分隔符（确保绝不预读越界，后续可无缝进入原始字节流双向转发）。
     */
    suspend fun readUntil(delimiter: ByteArray, maxBytes: Int, timeoutMs: Int = 8_000): ByteArray =
        withContext(Dispatchers.IO) {
            if (isClosed) throw JingError.Cancelled
            val out = ByteArrayOutputStream(256)
            var matched = 0
            try {
                socket.soTimeout = timeoutMs
                val input = socket.getInputStream()
                while (out.size() < maxBytes) {
                    val b = input.read()
                    if (b < 0) throw EOFException("等待协议结束标记时连接已关闭。")
                    out.write(b)
                    if (b.toByte() == delimiter[matched]) {
                        matched++
                        if (matched == delimiter.size) {
                            return@withContext out.toByteArray()
                        }
                    } else {
                        matched = if (b.toByte() == delimiter[0]) 1 else 0
                    }
                }
                throw JingError.PolicyViolation("协议头长度超过安全上限（$maxBytes 字节）。")
            } catch (e: JingError) {
                throw e
            } catch (_: SocketTimeoutException) {
                throw JingError.Timeout("等待协议头超时。")
            } catch (e: Exception) {
                if (isClosed) throw JingError.Cancelled
                throw JingError.GatewayBroken("读取协议头失败：${e.message}")
            }
        }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            runCatching { socket.close() }
        }
    }

    companion object {
        /** 经指定套接字工厂建立纯 IPv4 数值地址连接（不触发系统 DNS）。 */
        suspend fun connectIPv4(
            ipv4: String,
            port: Int,
            socketFactory: ProtectedSocketFactory,
            timeoutMs: Int = 7_000
        ): RawTcpStream = withContext(Dispatchers.IO) {
            val socket = socketFactory.createProtectedTcpSocket()
            try {
                socket.tcpNoDelay = true
                // InetAddress.getByAddress 避免任何隐式 DNS 解析
                val parts = ipv4.split('.')
                val addr = if (parts.size == 4) {
                    val raw = ByteArray(4) { i -> parts[i].toInt().toByte() }
                    InetAddress.getByAddress(ipv4, raw)
                } else {
                    InetAddress.getByName(ipv4)
                }
                socket.connect(InetSocketAddress(addr, port), timeoutMs)
                RawTcpStream(socket)
            } catch (_: SocketTimeoutException) {
                runCatching { socket.close() }
                throw JingError.Timeout("连接代理网关超时（$ipv4:$port）。")
            } catch (e: Exception) {
                runCatching { socket.close() }
                throw JingError.GatewayBroken("无法连接代理网关（$ipv4:$port）：${e.message}")
            }
        }

        private const val PIPE_DEFAULT_IDLE_TIMEOUT_MS = 180_000L
        private const val PIPE_POLL_TIMEOUT_MS = 10_000

        /** 双向全双工数据转发：共享双向空闲超时追踪（避免 SSE/WebSocket 单向静默被误杀），仅在干净 EOF 时调用 shutdownOutput。 */
        suspend fun pipe(
            client: RawTcpStream,
            upstream: RawTcpStream,
            idleTimeoutMs: Long = PIPE_DEFAULT_IDLE_TIMEOUT_MS,
            pollTimeoutMs: Int = PIPE_POLL_TIMEOUT_MS,
            onTraffic: (upBytes: Long, downBytes: Long) -> Unit
        ) = coroutineScope {
            val safeIdleMs = idleTimeoutMs.coerceAtLeast(1_000L)
            val safeIdleNanos = safeIdleMs * 1_000_000L
            val safePollMs = pollTimeoutMs.coerceIn(100, safeIdleMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
            runCatching {
                client.socket.soTimeout = safePollMs
                upstream.socket.soTimeout = safePollMs
            }
            val lastActivityNanos = AtomicLong(System.nanoTime())
            val timedOut = AtomicBoolean(false)

            val upJob = async(Dispatchers.IO) {
                pump(client.socket, upstream.socket, lastActivityNanos, safeIdleNanos, timedOut) { n ->
                    onTraffic(n, 0L)
                }
            }
            val downJob = async(Dispatchers.IO) {
                pump(upstream.socket, client.socket, lastActivityNanos, safeIdleNanos, timedOut) { n ->
                    onTraffic(0L, n)
                }
            }
            try {
                awaitAll(upJob, downJob)
            } finally {
                client.close()
                upstream.close()
            }
        }

        private fun pump(
            src: Socket,
            dst: Socket,
            lastActivityNanos: AtomicLong,
            idleTimeoutNanos: Long,
            timedOut: AtomicBoolean,
            onBytes: (Long) -> Unit
        ) {
            val buffer = ByteArray(16 * 1024)
            var cleanEof = false
            try {
                val input = src.getInputStream()
                val output = dst.getOutputStream()
                while (!src.isClosed && !dst.isClosed && !timedOut.get()) {
                    val n = try {
                        input.read(buffer)
                    } catch (_: SocketTimeoutException) {
                        if (System.nanoTime() - lastActivityNanos.get() >= idleTimeoutNanos) {
                            timedOut.set(true)
                            break
                        }
                        continue
                    }
                    if (n < 0) {
                        cleanEof = true
                        break
                    }
                    if (n == 0) continue
                    lastActivityNanos.set(System.nanoTime())
                    output.write(buffer, 0, n)
                    output.flush()
                    onBytes(n.toLong())
                }
            } catch (_: Exception) {
                // 对端异常断开或黑洞熔断强制关闭
            } finally {
                if (cleanEof) {
                    runCatching { if (!dst.isClosed && !dst.isOutputShutdown) dst.shutdownOutput() }
                } else {
                    // 空闲超时或异常断开时主动关闭双向套接字，避免对向读循环空等
                    runCatching { src.close() }
                    runCatching { dst.close() }
                }
            }
        }
    }
}
