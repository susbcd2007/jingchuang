import XCTest
@testable import JingCore

final class StunCodecTests: XCTestCase {
    func testCatalogCountAndPorts() {
        XCTAssertEqual(StunCatalog.default.count, 12)
        for ep in StunCatalog.default {
            XCTAssertTrue(StunCatalog.allowedPorts.contains(ep.port))
        }
    }

    func testBuildAndValidateBindingRequest() {
        let (packet, txKey) = StunCodec.buildBindingRequest()
        XCTAssertEqual(packet.count, 20)
        XCTAssertEqual(StunCodec.isValidBindingRequest(packet), txKey)

        // 篡改 Magic Cookie 应拒绝
        var tampered = packet
        tampered[4] = 0x00
        XCTAssertNil(StunCodec.isValidBindingRequest(tampered))
    }

    func testParseXorMappedSuccessResponse() {
        let (_, txKey) = StunCodec.buildBindingRequest()
        let txBytes: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C]
        _ = txKey

        // 构造公网 IP 38.147.20.11 端口 54321 的 XOR-MAPPED-ADDRESS 响应
        let rawPort: UInt16 = 54321
        let xorPort = rawPort ^ 0x2112
        var resp = Data([
            0x01, 0x01,             // Binding Success Response
            0x00, 0x0C,             // Length = 12
            0x21, 0x12, 0xA4, 0x42  // Magic Cookie
        ])
        resp.append(contentsOf: txBytes)
        let portHi = UInt8((xorPort >> 8) & 0xFF)
        let portLo = UInt8(xorPort & 0xFF)
        let ip0: UInt8 = 38 ^ 0x21
        let ip1: UInt8 = 147 ^ 0x12
        let ip2: UInt8 = 20 ^ 0xA4
        let ip3: UInt8 = 11 ^ 0x42
        let attrBytes: [UInt8] = [
            0x00, 0x20,             // XOR-MAPPED-ADDRESS
            0x00, 0x08,             // Attr Length = 8
            0x00, 0x01,             // Family = IPv4
            portHi,
            portLo,
            ip0,
            ip1,
            ip2,
            ip3
        ]
        resp.append(contentsOf: attrBytes)

        let parsed = StunCodec.parseBindingSuccess(resp)
        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.mappedIPv4, "38.147.20.11")
        XCTAssertEqual(parsed?.mappedPort, 54321)
        XCTAssertEqual(parsed?.txKey, "0102030405060708090A0B0C")
    }

    func testSocks5UdpWrapAndUnwrap() throws {
        let payload = Data([0xAA, 0xBB, 0xCC])
        let wrapped = try XCTUnwrap(Socks5UdpPacket.wrap(ipv4: "8.8.8.8", port: 19302, payload: payload))
        let unwrapped = try XCTUnwrap(Socks5UdpPacket.unwrap(wrapped))
        XCTAssertEqual(unwrapped.address, "8.8.8.8")
        XCTAssertEqual(unwrapped.port, 19302)
        XCTAssertEqual(unwrapped.payload, payload)

        // FRAG != 0 必须拒绝
        var fragmented = wrapped
        fragmented[2] = 0x01
        XCTAssertNil(Socks5UdpPacket.unwrap(fragmented))
    }
}
