package com.jingchuang.core.protocol

import com.jingchuang.core.model.JingError
import java.io.ByteArrayOutputStream

/**
 * 严格 HTTP/1.1 200 响应解析器（1:1 复刻桌面版 Zone.cs ExitZone.ReadBody 与 iOS 版），防响应走私与超大内存分配。
 */
object HttpResponseParser {
    const val MAX_BODY_BYTES = 65536

    fun parseBody(rawResponse: ByteArray, requiredContentType: String? = null): ByteArray {
        val sepIdx = indexOfCrlfCrlf(rawResponse)
        if (sepIdx < 0) {
            throw JingError.GatewayBroken("HTTP 响应缺少头部结束标记。")
        }
        val headerBytes = rawResponse.copyOfRange(0, sepIdx)
        val bodyBytes = rawResponse.copyOfRange(sepIdx + 4, rawResponse.size)

        // 严格要求响应头全为 7-bit ASCII
        for (b in headerBytes) {
            if ((b.toInt() and 0x80) != 0) {
                throw JingError.GatewayBroken("HTTP 响应头包含非 ASCII 字符。")
            }
        }
        val headerString = String(headerBytes, Charsets.US_ASCII)
        val lines = headerString.split("\r\n")
        val statusLine = lines.firstOrNull()
        if (statusLine == null || lines.size > 90) {
            throw JingError.GatewayBroken("HTTP 响应头行数异常。")
        }
        if (!statusLine.startsWith("HTTP/1.1 200") && !statusLine.startsWith("HTTP/1.0 200")) {
            throw JingError.GatewayBroken("HTTP 响应状态非 200（${statusLine.take(40)}）。")
        }
        if (statusLine.length > 12 && statusLine[12] != ' ') {
            throw JingError.GatewayBroken("HTTP 状态行格式异常。")
        }

        var mediaType: String? = null
        var isChunked = false
        var contentLength: Int? = null

        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val key = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            when (key) {
                "content-type" -> {
                    if (mediaType != null) {
                        throw JingError.GatewayBroken("HTTP 响应存在重复的 Content-Type。")
                    }
                    mediaType = value.substringBefore(';').trim().lowercase()
                }
                "transfer-encoding" -> {
                    if (isChunked || value.lowercase() != "chunked") {
                        throw JingError.GatewayBroken("不支持或重复的 Transfer-Encoding。")
                    }
                    isChunked = true
                }
                "content-length" -> {
                    val parsed = value.toIntOrNull()
                    if (contentLength != null || parsed == null || parsed < 0) {
                        throw JingError.GatewayBroken("Content-Length 非法或重复。")
                    }
                    contentLength = parsed
                }
                "content-encoding" -> {
                    if (value.lowercase() != "identity") {
                        throw JingError.GatewayBroken("拒绝非 identity 压缩编码响应。")
                    }
                }
            }
        }

        if (isChunked && contentLength != null) {
            throw JingError.GatewayBroken("HTTP 响应同时出现 Transfer-Encoding 与 Content-Length。")
        }
        if (requiredContentType != null && mediaType != requiredContentType.lowercase()) {
            throw JingError.ResolutionDenied("响应 Content-Type 不匹配（期望 ${requiredContentType.lowercase()}）。")
        }

        if (isChunked) {
            return decodeChunked(bodyBytes)
        }
        if (contentLength != null) {
            if (contentLength > MAX_BODY_BYTES || bodyBytes.size < contentLength) {
                throw JingError.GatewayBroken("HTTP 响应正文长度不完整或超限。")
            }
            return bodyBytes.copyOfRange(0, contentLength)
        }
        if (bodyBytes.size > MAX_BODY_BYTES) {
            throw JingError.GatewayBroken("HTTP 响应正文超过 64KB 限制。")
        }
        return bodyBytes
    }

    private fun decodeChunked(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var cursor = 0
        repeat(256) {
            val lineEnd = indexOfCrlf(data, cursor)
            if (lineEnd < 0) {
                throw JingError.GatewayBroken("分块响应缺少长度行结束符。")
            }
            val sizeLine = String(data, cursor, lineEnd - cursor, Charsets.US_ASCII)
            val hexPart = sizeLine.substringBefore(';').trim()
            val chunkLen = if (hexPart.isEmpty()) null else hexPart.toIntOrNull(16)
            if (chunkLen == null || chunkLen < 0) {
                throw JingError.GatewayBroken("分块长度非法。")
            }
            cursor = lineEnd + 2
            if (chunkLen == 0) {
                return out.toByteArray()
            }
            if (out.size() + chunkLen > MAX_BODY_BYTES || cursor + chunkLen + 2 > data.size) {
                throw JingError.GatewayBroken("分块正文越界或超出大小上限。")
            }
            out.write(data, cursor, chunkLen)
            cursor += chunkLen
            if (data[cursor] != 0x0D.toByte() || data[cursor + 1] != 0x0A.toByte()) {
                throw JingError.GatewayBroken("分块末尾缺少 CRLF。")
            }
            cursor += 2
        }
        throw JingError.GatewayBroken("分块数量超限。")
    }

    private fun indexOfCrlfCrlf(data: ByteArray): Int {
        for (i in 0..data.size - 4) {
            if (data[i] == 0x0D.toByte() && data[i + 1] == 0x0A.toByte() &&
                data[i + 2] == 0x0D.toByte() && data[i + 3] == 0x0A.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun indexOfCrlf(data: ByteArray, from: Int): Int {
        for (i in from..data.size - 2) {
            if (data[i] == 0x0D.toByte() && data[i + 1] == 0x0A.toByte()) {
                return i
            }
        }
        return -1
    }
}
