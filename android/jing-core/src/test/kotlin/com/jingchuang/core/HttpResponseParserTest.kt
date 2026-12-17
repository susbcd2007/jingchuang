package com.jingchuang.core

import com.jingchuang.core.model.JingError
import com.jingchuang.core.protocol.HttpResponseParser
import org.junit.Assert.assertEquals
import org.junit.Test

class HttpResponseParserTest {
    @Test
    fun parsesContentLengthAndChunkedResponses() {
        val rawCl = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 11\r\n\r\n{\"ok\":true}extra"
        val body1 = HttpResponseParser.parseBody(rawCl.toByteArray(Charsets.US_ASCII), "application/json")
        assertEquals("{\"ok\":true}", String(body1, Charsets.UTF_8))

        val rawChunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        val body2 = HttpResponseParser.parseBody(rawChunked.toByteArray(Charsets.US_ASCII))
        assertEquals("hello world", String(body2, Charsets.UTF_8))
    }

    @Test
    fun rejectsSmugglingAndGzip() {
        val dual = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
        assertThrowsGateway { HttpResponseParser.parseBody(dual.toByteArray()) }

        val gzip = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nab"
        assertThrowsGateway { HttpResponseParser.parseBody(gzip.toByteArray()) }

        val status500 = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
        assertThrowsGateway { HttpResponseParser.parseBody(status500.toByteArray()) }
    }

    private fun assertThrowsGateway(block: () -> Unit) {
        try {
            block()
            throw AssertionError("Expected JingError.GatewayBroken")
        } catch (_: JingError.GatewayBroken) {
            // expected
        }
    }
}
