package com.jingchuang.core

import com.jingchuang.core.model.JingError
import com.jingchuang.core.policy.BrowserRegion
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class BrowserRegionTest {
    @Test
    fun parsesIp123AndCorrectsVirginiaTimezone() {
        val raw = """{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/Phoenix"}"""
        val r = BrowserRegion.parse(raw)
        assertEquals("38.147.20.11", r.ip)
        assertEquals("America/New_York", r.timeZone)
        assertTrue(r.zoneCorrected)
        assertEquals("en-US", r.language)
        assertEquals("en-US,en;q=0.9", r.acceptLanguageHeader)
        assertTrue(r.summary.contains("按州校正"))
    }

    @Test
    fun supportsNestedDataAndRegionalLanguages() {
        val quebec = """{"data":{"ip":"142.112.10.5","country_code":"CA","region":"Quebec","city":"Montréal","timezone":{"id":"America/Toronto"}}}"""
        val r = BrowserRegion.parse(quebec)
        assertEquals("fr-CA", r.language)
        assertEquals("America/Toronto", r.timeZone)
        assertFalse(r.zoneCorrected)

        assertEquals("it", BrowserRegion.primaryLanguage("CH", "Ticino", "Lugano"))
        assertEquals("fr", BrowserRegion.primaryLanguage("CH", "Vaud", "Lausanne"))
        assertEquals("de", BrowserRegion.primaryLanguage("CH", "Zurich", "Zurich"))
        assertEquals("fr", BrowserRegion.primaryLanguage("BE", "Brussels", "Bruxelles"))
    }

    @Test
    fun parsesCloudflareTraceStrictly() {
        val trace = "fl=12f\nh=www.cloudflare.com\nip=38.147.20.11\ncolo=IAD\n"
        val res = BrowserRegion.parseCloudflareTrace(trace)
        assertEquals("38.147.20.11", res.ip)
        assertEquals("IAD", res.colo)

        val tampered = "h=evil.example\nip=38.147.20.11\ncolo=IAD\n"
        try {
            BrowserRegion.parseCloudflareTrace(tampered)
            throw AssertionError("Should reject tampered host")
        } catch (_: JingError.ExitUnavailable) {
            // expected
        }
    }

    @Test
    fun guardScriptContainsZoneLangAndWebRtcBlock() {
        val r = BrowserRegion.parse("""{"ip":"38.147.20.11","country_code":"JP","region":"Tokyo","city":"Tokyo","time_zone":"Asia/Tokyo"}""")
        val script = BrowserRegion.buildBrowserGuardScript(
            region = r,
            syncLocaleAndTimezone = true,
            blockWebRTC = true,
            nowInstant = Instant.parse("2026-01-15T00:00:00Z")
        )
        assertTrue(script.contains("\"Asia/Tokyo\""))
        assertTrue(script.contains("\"ja-JP\""))
        assertTrue(script.contains("fixedOffset = -540"))
        assertTrue(script.contains("timeZone: targetTz"))
        assertFalse(script.contains("r.timeZone || targetTz"))
        assertTrue(script.contains("Date.prototype.toString"))
        assertTrue(script.contains("Date.prototype.toTimeString"))
        assertTrue(script.contains("RTCPeerConnection"))
    }
}
