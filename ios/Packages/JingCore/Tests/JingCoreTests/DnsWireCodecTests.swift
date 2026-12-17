import XCTest
@testable import JingCore

final class DnsWireCodecTests: XCTestCase {
    func testBuildAndParseAResponse() throws {
        let query = try DnsWireCodec.buildAQuery(host: "claude.ai")
        XCTAssertEqual(query[0], 0x00)
        XCTAssertEqual(query[1], 0x00)
        XCTAssertEqual(query[2], 0x01)

        let resp = buildMockAResponse(host: "claude.ai", ip: (104, 18, 32, 7), ttl: 120)
        let answer = try DnsWireCodec.parseAResponse(resp, expectedHost: "claude.ai")
        XCTAssertEqual(answer.ipv4, "104.18.32.7")
        XCTAssertEqual(answer.ttl, 60) // 上限收敛为 60 秒
    }

    func testRejectsPrivateAndFakeIPResponse() {
        let fakeIPResp = buildMockAResponse(host: "claude.ai", ip: (198, 18, 0, 5), ttl: 30)
        XCTAssertThrowsError(try DnsWireCodec.parseAResponse(fakeIPResp, expectedHost: "claude.ai"))

        let lanResp = buildMockAResponse(host: "claude.ai", ip: (192, 168, 1, 1), ttl: 30)
        XCTAssertThrowsError(try DnsWireCodec.parseAResponse(lanResp, expectedHost: "claude.ai"))
    }

    func testIncomingVirtualDnsQueryAndReplies() throws {
        // 构造带非零事务 ID (0x1234) 的客户端查询报文
        var query = try DnsWireCodec.buildAQuery(host: "ip123.in")
        query[0] = 0x12
        query[1] = 0x34

        let parsed = try DnsWireCodec.parseIncomingQuery(query)
        XCTAssertEqual(parsed.transactionID, 0x1234)
        XCTAssertEqual(parsed.qname, "ip123.in")
        XCTAssertEqual(parsed.qtype, DnsWireCodec.qtypeA)

        let aReply = DnsWireCodec.buildAReply(for: parsed, ipv4: "104.21.40.8", ttl: 45)
        XCTAssertEqual(aReply[0], 0x12)
        XCTAssertEqual(aReply[1], 0x34)
        XCTAssertEqual(aReply[7], 0x01) // ANCOUNT = 1
        XCTAssertEqual(Array(aReply.suffix(4)), [104, 21, 40, 8])

        let emptyNoError = DnsWireCodec.buildEmptyReply(for: parsed, rcode: 0)
        XCTAssertEqual(emptyNoError[7], 0x00) // ANCOUNT = 0
        XCTAssertEqual(emptyNoError[3] & 0x0F, 0x00) // NOERROR

        let servFail = DnsWireCodec.buildEmptyReply(for: parsed, rcode: 2)
        XCTAssertEqual(servFail[3] & 0x0F, 0x02) // SERVFAIL
    }

    private func buildMockAResponse(host: String, ip: (UInt8, UInt8, UInt8, UInt8), ttl: UInt32) -> Data {
        var d = Data([
            0x00, 0x00, // ID = 0
            0x81, 0x80, // QR=1, RD=1, RA=1, RCODE=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00,
            0x00, 0x00
        ])
        for label in host.split(separator: ".") {
            let utf8 = Array(label.utf8)
            d.append(UInt8(utf8.count))
            d.append(contentsOf: utf8)
        }
        d.append(0x00)
        d.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        // Answer RR with pointer 0xC00C
        d.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01])
        d.append(UInt8((ttl >> 24) & 0xFF))
        d.append(UInt8((ttl >> 16) & 0xFF))
        d.append(UInt8((ttl >> 8) & 0xFF))
        d.append(UInt8(ttl & 0xFF))
        d.append(contentsOf: [0x00, 0x04, ip.0, ip.1, ip.2, ip.3])
        return d
    }
}
