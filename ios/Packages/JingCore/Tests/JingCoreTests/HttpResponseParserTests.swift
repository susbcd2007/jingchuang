import XCTest
@testable import JingCore

final class HttpResponseParserTests: XCTestCase {
    func testContentLengthAndMediaType() throws {
        let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 4\r\n\r\nABCD"
        let body = try HttpResponseParser.parseBody(from: Data(raw.utf8), requiredContentType: "application/dns-message")
        XCTAssertEqual(body, Data("ABCD".utf8))

        XCTAssertThrowsError(try HttpResponseParser.parseBody(from: Data(raw.utf8), requiredContentType: "application/json"))
    }

    func testChunkedDecoding() throws {
        let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        let body = try HttpResponseParser.parseBody(from: Data(raw.utf8), requiredContentType: "application/json")
        XCTAssertEqual(String(data: body, encoding: .utf8), "hello world")
    }

    func testRejectsSmuggledOrNon200() {
        let conflict = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
        XCTAssertThrowsError(try HttpResponseParser.parseBody(from: Data(conflict.utf8)))

        let gzipped = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nOK"
        XCTAssertThrowsError(try HttpResponseParser.parseBody(from: Data(gzipped.utf8)))

        let notFound = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
        XCTAssertThrowsError(try HttpResponseParser.parseBody(from: Data(notFound.utf8)))
    }
}
