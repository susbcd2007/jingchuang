import XCTest
@testable import JingCore

final class ExitRouteMonitorTests: XCTestCase {
    private let sampleRegionJSON = #"{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/Phoenix"}"#

    func testOpenSucceedsWhenThreeWayMatches() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { ("38.147.20.11", "EWR") },
            udpProbe: { "38.147.20.11" }
        )
        XCTAssertTrue(monitor.isHealthyNow)
        XCTAssertTrue(monitor.udpVerified)
        XCTAssertFalse(monitor.isTripped)
        let snap = await monitor.currentSnapshot()
        XCTAssertEqual(snap.cloudflareColo, "EWR")
        XCTAssertEqual(snap.timeZone, "America/New_York")
    }

    func testOpenRejectsExitMismatch() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        do {
            _ = try await ExitRouteMonitor.open(
                ip123Probe: { region },
                cloudflareProbe: { ("38.147.20.99", "EWR") }
            )
            XCTFail("IP123 与 Cloudflare 不一致时必须阻止启动")
        } catch let err as JingError {
            if case .exitMismatch = err { } else { XCTFail("期望 exitMismatch，实际 \(err)") }
        }
    }

    func testOpenRejectsStunUdpMismatch() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        do {
            _ = try await ExitRouteMonitor.open(
                ip123Probe: { region },
                cloudflareProbe: { ("38.147.20.11", "EWR") },
                udpProbe: { "45.33.12.9" }
            )
            XCTFail("STUN 公网 UDP 与 TCP 出口不一致时必须阻止启动")
        } catch let err as JingError {
            if case .stunMismatch = err { } else { XCTFail("期望 stunMismatch，实际 \(err)") }
        }
    }

    func testDriftDuringRefreshTripsKillSwitch() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let box = SendableBox("38.147.20.11")
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { (box.get(), "EWR") }
        )
        try await monitor.refresh()
        XCTAssertTrue(monitor.isHealthyNow)

        // 模拟运行中出口漂移
        box.set("45.33.12.9")
        do {
            try await monitor.refresh()
            XCTFail("运行中漂移必须触发熔断错误")
        } catch {
            XCTAssertTrue(monitor.isTripped)
            XCTAssertFalse(monitor.isHealthyNow)
        }
    }

    func testExpiredBaselineIsFailClosedUntilRefreshConfirmsSameExit() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { ("38.147.20.11", "EWR") }
        )
        monitor.expireForTesting()
        // 锁屏休眠超过 30 秒后必须先处于 fail-closed 拦截态（绝不放行流量），但尚未永久熔断
        XCTAssertFalse(monitor.isHealthyNow)
        XCTAssertFalse(monitor.isTripped)

        // 唤醒后实时复检确认出口仍为同一基线 IP，应安全恢复放行
        try await monitor.refresh()
        XCTAssertTrue(monitor.isHealthyNow)
        XCTAssertFalse(monitor.isTripped)
    }

    func testExpiredBaselineTripsPermanentlyWhenExitDriftsOnWakeup() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let box = SendableBox("38.147.20.11")
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { (box.get(), "EWR") }
        )
        monitor.expireForTesting()
        XCTAssertFalse(monitor.isHealthyNow)

        // 模拟休眠期间出口发生漂移
        box.set("45.33.12.9")
        do {
            try await monitor.refresh()
            XCTFail("唤醒复检发现出口漂移时必须永久触发熔断")
        } catch let err as JingError {
            if case .exitMismatch = err { } else { XCTFail("期望 exitMismatch，实际 \(err)") }
            XCTAssertTrue(monitor.isTripped)
            XCTAssertFalse(monitor.isHealthyNow)
        }

        // 一旦触发永久熔断，即便后续 IP 恢复也绝不允许自动解熔断
        box.set("38.147.20.11")
        do {
            try await monitor.refresh()
            XCTFail("已永久熔断的监控器不允许通过 refresh 解锁")
        } catch let err as JingError {
            if case .killSwitchTripped = err { } else { XCTFail("期望 killSwitchTripped，实际 \(err)") }
        }
    }

    func testExpiredBaselineTripsPermanentlyWhenProbeFailsOnWakeup() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let shouldFail = SendableBox(false)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: {
                if shouldFail.get() {
                    throw JingError.timeout("网络中断")
                }
                return ("38.147.20.11", "EWR")
            }
        )
        monitor.expireForTesting()
        XCTAssertFalse(monitor.isHealthyNow)

        shouldFail.set(true)
        do {
            try await monitor.refresh()
            XCTFail("唤醒复检探测失败时必须永久触发熔断")
        } catch let err as JingError {
            if case .exitUnavailable = err { } else { XCTFail("期望 exitUnavailable，实际 \(err)") }
            XCTAssertTrue(monitor.isTripped)
            XCTAssertFalse(monitor.isHealthyNow)
        }
    }
}

private final class SendableBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ value: T) { self.value = value }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
}
