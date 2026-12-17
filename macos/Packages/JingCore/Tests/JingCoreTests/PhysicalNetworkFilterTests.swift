import XCTest
@testable import JingCore

final class PhysicalNetworkFilterTests: XCTestCase {
    func testFiltersOutVirtualAndTunnelInterfaces() {
        XCTAssertTrue(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("en0"))
        XCTAssertTrue(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("en7"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("lo0"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("utun0"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("utun12"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("awdl0"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("llw0"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("bridge0"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("anpi0"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("vmenet0"))
        XCTAssertFalse(PhysicalNetworkFilter.isCandidatePhysicalInterfaceName("en0;bad"))
    }

    func testFiltersOutUnusablePhysicalIPs() {
        XCTAssertTrue(PhysicalNetworkFilter.isUsablePhysicalIPv4("192.168.1.24"))
        XCTAssertTrue(PhysicalNetworkFilter.isUsablePhysicalIPv4("10.0.1.5"))
        XCTAssertFalse(PhysicalNetworkFilter.isUsablePhysicalIPv4("127.0.0.1"))
        XCTAssertFalse(PhysicalNetworkFilter.isUsablePhysicalIPv4("169.254.12.3"))
        XCTAssertFalse(PhysicalNetworkFilter.isUsablePhysicalIPv4("198.18.0.1"))
        XCTAssertFalse(PhysicalNetworkFilter.isUsablePhysicalIPv4("10.8.0.2"))
        XCTAssertFalse(PhysicalNetworkFilter.isUsablePhysicalIPv4("224.0.0.1"))
    }

    func testSelectLockedInterfaceHonorsStrictAndSmartModes() throws {
        let wifi = PhysicalInterfaceInfo(
            bsdName: "en0",
            displayName: "Wi-Fi",
            hardwareKind: .wifi,
            ipv4: "192.168.1.20",
            routerIPv4: "192.168.1.1",
            isPrimaryDefault: true
        )
        let dockEth = PhysicalInterfaceInfo(
            bsdName: "en6",
            displayName: "USB Ethernet",
            hardwareKind: .ethernet,
            ipv4: "192.168.2.50",
            routerIPv4: "192.168.2.1",
            isPrimaryDefault: false
        )

        // 默认智能模式：多物理网卡时自动锁定默认主路由网口
        let smartSelected = try PhysicalNetworkFilter.selectLockedInterface(
            from: [dockEth, wifi],
            strictSingleNIC: false
        )
        XCTAssertEqual(smartSelected.bsdName, "en0")

        // 严格单物理网卡模式：多物理网卡时拒绝启动
        XCTAssertThrowsError(try PhysicalNetworkFilter.selectLockedInterface(
            from: [wifi, dockEth],
            strictSingleNIC: true
        ))

        // 无在线物理网卡时一律拒绝
        XCTAssertThrowsError(try PhysicalNetworkFilter.selectLockedInterface(
            from: [],
            strictSingleNIC: false
        ))
    }

    func testDetectNetworkDriftCatchesIpChangeAndDisconnect() {
        let locked = PhysicalInterfaceInfo(
            bsdName: "en0",
            displayName: "Wi-Fi",
            hardwareKind: .wifi,
            ipv4: "192.168.1.20",
            routerIPv4: "192.168.1.1",
            isPrimaryDefault: true
        )

        XCTAssertNil(PhysicalNetworkFilter.detectNetworkDrift(
            locked: locked,
            currentInterfaces: [locked],
            strictSingleNIC: false
        ))

        let ipChanged = PhysicalInterfaceInfo(
            bsdName: "en0",
            displayName: "Wi-Fi",
            hardwareKind: .wifi,
            ipv4: "192.168.1.99",
            routerIPv4: "192.168.1.1",
            isPrimaryDefault: true
        )
        XCTAssertNotNil(PhysicalNetworkFilter.detectNetworkDrift(
            locked: locked,
            currentInterfaces: [ipChanged],
            strictSingleNIC: false
        ))

        XCTAssertNotNil(PhysicalNetworkFilter.detectNetworkDrift(
            locked: locked,
            currentInterfaces: [],
            strictSingleNIC: false
        ))
    }
}
