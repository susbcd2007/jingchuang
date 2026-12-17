package com.jingchuang.core

import com.jingchuang.core.model.JingError
import com.jingchuang.core.network.ExitRouteMonitor
import com.jingchuang.core.policy.BrowserRegion
import com.jingchuang.core.policy.CloudflareTraceResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ExitRouteMonitorTest {
    private fun sampleRegion(ip: String = "38.147.20.11"): BrowserRegion =
        BrowserRegion.parse("""{"ip":"$ip","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/Phoenix"}""")

    @Test
    fun failsToOpenWhenExitIPsMismatch() = runTest {
        try {
            ExitRouteMonitor.open(
                ip123Probe = { sampleRegion("38.147.20.11") },
                cloudflareProbe = { CloudflareTraceResult("38.147.20.99", "IAD") }
            )
            throw AssertionError("Expected ExitMismatch")
        } catch (_: JingError.ExitMismatch) {
            // expected
        }

        try {
            ExitRouteMonitor.open(
                ip123Probe = { sampleRegion("38.147.20.11") },
                cloudflareProbe = { CloudflareTraceResult("38.147.20.11", "IAD") },
                udpProbe = { "45.10.20.30" }
            )
            throw AssertionError("Expected StunMismatch")
        } catch (_: JingError.StunMismatch) {
            // expected
        }
    }

    @Test
    fun tripsOnDriftAndRecoversAfterDozeOnlyIfBaselineIntact() = runTest {
        var currentCfIp = "38.147.20.11"
        val monitor = ExitRouteMonitor.open(
            ip123Probe = { sampleRegion("38.147.20.11") },
            cloudflareProbe = { CloudflareTraceResult(currentCfIp, "IAD") },
            udpProbe = { "38.147.20.11" }
        )
        assertTrue(monitor.isHealthyNow)
        assertTrue(monitor.udpVerified)
        monitor.refresh()
        assertTrue(monitor.isHealthyNow)
        assertEquals("38.147.*.11", monitor.currentSnapshot().maskedIP)

        // 模拟出口漂移 -> 永久熔断
        currentCfIp = "38.147.20.77"
        try {
            monitor.refresh()
            throw AssertionError("Expected drift ExitMismatch")
        } catch (_: JingError.ExitMismatch) {
            // expected
        }
        assertFalse(monitor.isHealthyNow)
        assertTrue(monitor.isTripped)
        try {
            monitor.refresh()
            throw AssertionError("Expected KillSwitchTripped after permanent trip")
        } catch (_: JingError.KillSwitchTripped) {
            // expected
        }

        // 模拟 Android Doze 休眠超过 30 秒：期间 Fail-Closed (isHealthyNow == false)，但唤醒后同一基线 IP + 物理网口核验通过可恢复
        var interfaceIntact = true
        var dozeCfIp = "38.147.20.11"
        val monitor2 = ExitRouteMonitor.open(
            ip123Probe = { sampleRegion("38.147.20.11") },
            cloudflareProbe = { CloudflareTraceResult(dozeCfIp, "IAD") },
            preRefreshCheck = {
                if (!interfaceIntact) throw JingError.ExitUnavailable("物理接口已变更")
            }
        )
        monitor2.expireForTesting()
        assertFalse(monitor2.isHealthyNow)
        assertFalse(monitor2.isTripped)
        monitor2.refresh()
        assertTrue(monitor2.isHealthyNow)
        assertFalse(monitor2.isTripped)

        // Doze 唤醒后若物理网口已变更则永久熔断
        monitor2.expireForTesting()
        interfaceIntact = false
        try {
            monitor2.refresh()
            throw AssertionError("Expected ExitUnavailable when physical interface changed")
        } catch (_: JingError.ExitUnavailable) {
            // expected
        }
        assertTrue(monitor2.isTripped)
        assertFalse(monitor2.isHealthyNow)

        // Doze 唤醒后若出口 IP 漂移则永久熔断
        val monitor3 = ExitRouteMonitor.open(
            ip123Probe = { sampleRegion("38.147.20.11") },
            cloudflareProbe = { CloudflareTraceResult(dozeCfIp, "IAD") }
        )
        monitor3.expireForTesting()
        dozeCfIp = "38.147.20.88"
        try {
            monitor3.refresh()
            throw AssertionError("Expected ExitMismatch after Doze drift")
        } catch (_: JingError.ExitMismatch) {
            // expected
        }
        assertTrue(monitor3.isTripped)
        assertFalse(monitor3.isHealthyNow)
    }

    @Test
    fun cancellationDuringRefreshDoesNotTripMonitor() = runTest {
        val started = CompletableDeferred<Unit>()
        val blocker = CompletableDeferred<CloudflareTraceResult>()
        val monitor = ExitRouteMonitor.open(
            ip123Probe = { sampleRegion("38.147.20.11") },
            cloudflareProbe = {
                if (!started.isCompleted) {
                    CloudflareTraceResult("38.147.20.11", "IAD")
                } else {
                    blocker.await()
                }
            }
        )
        started.complete(Unit)
        var caughtCancel = false
        val job = launch {
            try {
                monitor.refresh()
            } catch (e: CancellationException) {
                caughtCancel = true
                throw e
            }
        }
        testScheduler.runCurrent()
        job.cancel()
        job.join()
        assertTrue(caughtCancel)
        assertFalse(monitor.isTripped)
        assertTrue(monitor.isHealthyNow)
    }
}
