package com.jingchuang.core

import com.jingchuang.core.protocol.Socks5UdpPacket
import com.jingchuang.core.protocol.StunCatalog
import com.jingchuang.core.protocol.StunCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class StunCodecTest {
    @Test
    fun catalogHas12WhitelistedServers() {
        assertEquals(12, StunCatalog.defaultEndpoints.size)
        assertEquals(setOf(3478, 19302), StunCatalog.allowedPorts)
    }

    @Test
    fun stunRequestAndXorMappedResponseParsing() {
        val (req, txKey) = StunCodec.buildBindingRequest()
        assertEquals(txKey, StunCodec.isValidBindingRequest(req))

        // 构造带 XOR-MAPPED-ADDRESS (38.147.20.11:51234) 的 Binding Success
        val port = 51234
        val xPort = port xor 0x2112
        val resp = ByteArray(32)
        resp[0] = 0x01; resp[1] = 0x01 // Binding Success
        resp[2] = 0x00; resp[3] = 0x0C // body length = 12
        System.arraycopy(req, 4, resp, 4, 16) // cookie + txId
        resp[20] = 0x00; resp[21] = 0x20 // XOR-MAPPED-ADDRESS
        resp[22] = 0x00; resp[23] = 0x08 // attr len = 8
        resp[24] = 0x00; resp[25] = 0x01 // IPv4
        resp[26] = ((xPort ushr 8) and 0xFF).toByte()
        resp[27] = (xPort and 0xFF).toByte()
        resp[28] = (38 xor 0x21).toByte()
        resp[29] = (147 xor 0x12).toByte()
        resp[30] = (20 xor 0xA4).toByte()
        resp[31] = (11 xor 0x42).toByte()

        val parsed = StunCodec.parseBindingSuccess(resp)
        assertNotNull(parsed)
        assertEquals(txKey, parsed!!.txKey)
        assertEquals("38.147.20.11", parsed.mappedIPv4)
        assertEquals(51234, parsed.mappedPort)

        // 私网 XOR-MAPPED-ADDRESS (192.168.1.5) 应被拒绝
        resp[28] = (192 xor 0x21).toByte()
        resp[29] = (168 xor 0x12).toByte()
        resp[30] = (1 xor 0xA4).toByte()
        resp[31] = (5 xor 0x42).toByte()
        assertNull(StunCodec.parseBindingSuccess(resp))
    }

    @Test
    fun socks5UdpWrapAndUnwrap() {
        val payload = byteArrayOf(1, 2, 3, 4)
        val wrapped = Socks5UdpPacket.wrap("1.1.1.1", 19302, payload)!!
        val unwrapped = Socks5UdpPacket.unwrap(wrapped)!!
        assertEquals("1.1.1.1", unwrapped.address)
        assertEquals(19302, unwrapped.port)
        assertArrayEquals(payload, unwrapped.payload)

        // FRAG != 0 必须拒收
        wrapped[2] = 0x01
        assertNull(Socks5UdpPacket.unwrap(wrapped))
    }
}
