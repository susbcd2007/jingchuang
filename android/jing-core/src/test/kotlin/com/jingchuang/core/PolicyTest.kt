package com.jingchuang.core

import com.jingchuang.core.model.JingError
import com.jingchuang.core.policy.Policy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicyTest {
    @Test
    fun canonicalPublicIPv4Validation() {
        assertTrue(Policy.isCanonicalPublicIPv4("1.1.1.1"))
        assertTrue(Policy.isCanonicalPublicIPv4("38.147.20.11"))
        assertTrue(Policy.isCanonicalPublicIPv4("104.18.32.7"))

        // 拒绝私网、回环、CGNAT、Fake-IP、组播与前导零
        val blocked = listOf(
            "0.0.0.1", "10.0.0.1", "100.64.0.1", "100.127.255.254",
            "127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.254",
            "192.168.1.1", "198.18.0.1", "198.19.255.254", "224.0.0.1",
            "255.255.255.255", "01.1.1.1", "1.01.1.1", "1.1.1.256",
            "1.1.1", "1.1.1.1.1", "1.1.1.1 "
        )
        for (ip in blocked) {
            assertFalse("Expected $ip to be rejected", Policy.isCanonicalPublicIPv4(ip))
        }
        assertNull(Policy.parseCanonicalIPv4("01.2.3.4"))
        assertNotNull(Policy.parseCanonicalIPv4("192.168.1.1"))
    }

    @Test
    fun hostAndBrowserUrlValidation() {
        assertEquals("claude.ai", Policy.validateHost("CLAUDE.AI."))
        assertEquals("1.1.1.1", Policy.validateHost("1.1.1.1", allowPublicIP = true))

        val badHosts = listOf("localhost", "router.local", "foo.lan", "192.168.1.1", "::1", "-bad.com", "a..b.com")
        for (h in badHosts) {
            assertThrowsPolicy { Policy.validateHost(h, allowPublicIP = false) }
        }

        assertEquals("https://claude.ai/chat", Policy.validateBrowserURL("claude.ai/chat"))
        assertEquals("https://ip123.in/zh/claude-ai/", Policy.validateBrowserURL("https://ip123.in/zh/claude-ai/"))
        assertThrowsPolicy { Policy.validateBrowserURL("http://claude.ai") }
        assertThrowsPolicy { Policy.validateBrowserURL("https://claude.ai:8443") }
        assertThrowsPolicy { Policy.validateBrowserURL("https://user:pass@claude.ai") }
        assertThrowsPolicy { Policy.validateBrowserURL("https://1.1.1.1") }
    }

    @Test
    fun connectAndHttpProxyParsing() {
        val t = Policy.parseConnectRequest(
            header = "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n",
            allowAllPorts = false,
            allowPublicIP = false
        )
        assertEquals("claude.ai", t.host)
        assertEquals(443, t.port)
        assertFalse(t.isIPv4)

        assertThrowsPolicy {
            Policy.parseConnectRequest(
                header = "CONNECT claude.ai:80 HTTP/1.1\r\n\r\n",
                allowAllPorts = false,
                allowPublicIP = false
            )
        }
        assertThrowsPolicy {
            Policy.parseConnectRequest(
                header = "CONNECT 1.1.1.1:443 HTTP/1.1\r\n\r\n",
                allowAllPorts = false,
                allowPublicIP = false
            )
        }

        val (httpTarget, rewritten) = Policy.parseHttpProxyRequest(
            "GET http://example.com/a?x=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic abc\r\nProxy-Connection: keep-alive\r\nUser-Agent: test\r\n\r\n"
        )
        assertEquals("example.com", httpTarget.host)
        assertEquals(80, httpTarget.port)
        assertTrue(rewritten.startsWith("GET /a?x=1 HTTP/1.1\r\n"))
        assertFalse(rewritten.lowercase().contains("proxy-authorization"))
        assertFalse(rewritten.lowercase().contains("proxy-connection"))
    }

    private fun assertThrowsPolicy(block: () -> Unit) {
        try {
            block()
            throw AssertionError("Expected JingError.PolicyViolation")
        } catch (_: JingError.PolicyViolation) {
            // expected
        }
    }
}
