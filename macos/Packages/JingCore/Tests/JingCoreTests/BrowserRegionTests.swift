import XCTest
@testable import JingCore

final class BrowserRegionTests: XCTestCase {
    func testVirginiaPhoenixCorrection() throws {
        let json = #"{"ip":"38.147.20.11","country_code":"US","region":"Virginia","city":"Leesburg","time_zone":"America/Phoenix"}"#
        let region = try BrowserRegion.parse(jsonText: json)
        XCTAssertEqual(region.ip, "38.147.20.11")
        XCTAssertEqual(region.timeZone, "America/New_York")
        XCTAssertTrue(region.zoneCorrected)
        XCTAssertEqual(region.language, "en-US")
        XCTAssertTrue(region.summary.contains("按州校正"))
    }

    func testMultilingualRegions() throws {
        let montreal = try BrowserRegion.parse(jsonText: #"{"data":{"ip":"24.200.1.2","country_code":"CA","region":"Quebec","city":"Montreal","timezone":"America/Toronto"}}"#)
        XCTAssertEqual(montreal.language, "fr-CA")

        let lugano = try BrowserRegion.parse(jsonText: #"{"ip":"85.1.2.3","country_code":"CH","region":"Ticino","city":"Lugano","timezone":{"id":"Europe/Zurich"}}"#)
        XCTAssertEqual(lugano.language, "it-CH")
        XCTAssertEqual(lugano.timeZone, "Europe/Zurich")

        let brussels = try BrowserRegion.parse(jsonText: #"{"ip":"81.240.1.2","country_code":"BE","region":"Brussels","city":"Brussels","time_zone":"Europe/Brussels"}"#)
        XCTAssertEqual(brussels.language, "fr-BE")
    }

    func testCloudflareTraceValidation() throws {
        let valid = """
        fl=123f45
        h=www.cloudflare.com
        ip=38.147.20.11
        ts=1734182400.123
        colo=EWR
        """
        let parsed = try BrowserRegion.parseCloudflareTrace(valid)
        XCTAssertEqual(parsed.ip, "38.147.20.11")
        XCTAssertEqual(parsed.colo, "EWR")

        // 篡改宿主名或私网 IP 均应拒绝
        let badHost = "h=evil.example\nip=38.147.20.11\ncolo=EWR\n"
        XCTAssertThrowsError(try BrowserRegion.parseCloudflareTrace(badHost))

        let privateIP = "h=www.cloudflare.com\nip=192.168.1.2\ncolo=EWR\n"
        XCTAssertThrowsError(try BrowserRegion.parseCloudflareTrace(privateIP))
    }
}
