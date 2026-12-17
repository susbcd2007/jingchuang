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

        box.set("45.33.12.9")
        do {
            try await monitor.refresh()
            XCTFail("运行中漂移必须触发熔断错误")
        } catch {
            XCTAssertTrue(monitor.isTripped)
            XCTAssertFalse(monitor.isHealthyNow)
        }
    }

    func testPhysicalDriftTripsKillSwitchDuringRefresh() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let driftMsg = SendableBox<String?>(nil)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { ("38.147.20.11", "EWR") },
            physicalCheck: { driftMsg.get() }
        )
        try await monitor.refresh()
        XCTAssertFalse(monitor.isTripped)

        driftMsg.set("锁定网卡 en0 发生切网")
        do {
            try await monitor.refresh()
            XCTFail("物理网卡切换必须立即触发熔断")
        } catch let err as JingError {
            if case .physicalNetworkChanged = err { } else { XCTFail("期望 physicalNetworkChanged，实际 \(err)") }
            XCTAssertTrue(monitor.isTripped)
        }
    }

    func testExpiredBaselineIsFailClosedButRenewsWhenUnchanged() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { ("38.147.20.11", "EWR") }
        )
        monitor.expireForTesting()
        XCTAssertFalse(monitor.isHealthyNow)
        try await monitor.refresh()
        XCTAssertTrue(monitor.isHealthyNow)
        XCTAssertFalse(monitor.isTripped)
    }

    func testExpiredBaselineTripsIfIPDriftsOnWakeRefresh() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let box = SendableBox("38.147.20.11")
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { (box.get(), "EWR") }
        )
        monitor.expireForTesting()
        XCTAssertFalse(monitor.isHealthyNow)

        box.set("45.33.12.9")
        do {
            try await monitor.refresh()
            XCTFail("唤醒复核检测到出口漂移时必须触发熔断")
        } catch let err as JingError {
            if case .exitMismatch = err { } else { XCTFail("期望 exitMismatch，实际 \(err)") }
            XCTAssertTrue(monitor.isTripped)
            XCTAssertFalse(monitor.isHealthyNow)
        }
    }

    func testTrippedMonitorNeverResurrectsOnRefresh() async throws {
        let region = try BrowserRegion.parse(jsonText: sampleRegionJSON)
        let monitor = try await ExitRouteMonitor.open(
            ip123Probe: { region },
            cloudflareProbe: { ("38.147.20.11", "EWR") }
        )
        monitor.trip(reason: "测试熔断")
        XCTAssertFalse(monitor.isHealthyNow)
        do {
            try await monitor.refresh()
            XCTFail("已熔断状态绝不可通过 refresh 恢复")
        } catch let err as JingError {
            if case .killSwitchTripped = err { } else { XCTFail("期望 killSwitchTripped，实际 \(err)") }
            XCTAssertTrue(monitor.isTripped)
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
