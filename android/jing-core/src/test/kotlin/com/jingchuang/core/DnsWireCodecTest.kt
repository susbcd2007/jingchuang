package com.jingchuang.core

import com.jingchuang.core.model.JingError
import com.jingchuang.core.protocol.DnsWireCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsWireCodecTest {
    @Test
    fun buildAndParsePublicAResponse() {
        val query = DnsWireCodec.buildAQuery("claude.ai")
        val incoming = DnsWireCodec.parseIncomingQuery(query)
        assertEquals("claude.ai", incoming.qname)
        assertEquals(DnsWireCodec.QTYPE_A, incoming.qtype)
        assertEquals(DnsWireCodec.QCLASS_IN, incoming.qclass)

        val reply = DnsWireCodec.buildAReply(incoming, "104.18.32.7", ttl = 45)
        val parsed = DnsWireCodec.parseAResponse(reply, "claude.ai")
        assertEquals("104.18.32.7", parsed.ipv4)
        assertEquals(45, parsed.ttl)
    }

    @Test
    fun rejectsPoisonedPrivateAndFakeIpAnswers() {
        val query = DnsWireCodec.buildAQuery("claude.ai")
        val incoming = DnsWireCodec.parseIncomingQuery(query)
        val poisoned = DnsWireCodec.buildAReply(incoming, "198.18.0.5", ttl = 30)
        try {
            DnsWireCodec.parseAResponse(poisoned, "claude.ai")
            throw AssertionError("Expected ResolutionDenied for Fake-IP")
        } catch (_: JingError.ResolutionDenied) {
            // expected
        }
    }

    @Test
    fun followsCnameChainAndCapsTtl() {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x00, 0x00, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00))
        // Question: www.example.com
        writeDomain(out, "www.example.com")
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01))
        // Answer 1: CNAME -> edge.example.com (TTL 120)
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78))
        val targetBytes = encodeDomain("edge.example.com")
        out.write(byteArrayOf(0x00, targetBytes.size.toByte()))
        out.write(targetBytes)
        // Answer 2: edge.example.com -> A 93.184.216.34 (TTL 300)
        writeDomain(out, "edge.example.com")
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 93, 184.toByte(), 216.toByte(), 34))

        val ans = DnsWireCodec.parseAResponse(out.toByteArray(), "www.example.com")
        assertEquals("93.184.216.34", ans.ipv4)
        assertEquals(60, ans.ttl) // capped at 60s
    }

    @Test
    fun buildsEmptyReplyWithExpectedRcode() {
        val query = DnsWireCodec.buildAQuery("example.com")
        val incoming = DnsWireCodec.parseIncomingQuery(query)
        val nxdomain = DnsWireCodec.buildEmptyReply(incoming, rcode = 3)
        assertEquals(0x81, nxdomain[2].toInt() and 0xFF)
        assertEquals(0x83, nxdomain[3].toInt() and 0xFF)
        assertTrue(nxdomain.size >= 17)
    }

    private fun encodeDomain(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        writeDomain(out, host)
        return out.toByteArray()
    }

    private fun writeDomain(out: ByteArrayOutputStream, host: String) {
        for (label in host.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
    }
}
