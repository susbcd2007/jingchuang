import Foundation

/// 严格 HTTP/1.1 200 响应解析器（1:1 复刻桌面版 Zone.cs ExitZone.ReadBody），防响应走私与超大内存分配。
public enum HttpResponseParser {
    public static let maxBodyBytes = 65536

    public static func parseBody(from rawResponse: Data, requiredContentType: String? = nil) throws -> Data {
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let sepRange = rawResponse.range(of: separator) else {
            throw JingError.gatewayBroken("HTTP 响应缺少头部结束标记。")
        }
        let headerData = rawResponse[..<sepRange.lowerBound]
        let bodySlice = rawResponse[sepRange.upperBound...]

        guard let headerString = String(data: headerData, encoding: .ascii) else {
            throw JingError.gatewayBroken("HTTP 响应头包含非 ASCII 字符。")
        }
        let lines = headerString.components(separatedBy: "\r\n")
        guard let statusLine = lines.first, lines.count <= 90 else {
            throw JingError.gatewayBroken("HTTP 响应头行数异常。")
        }
        guard statusLine.hasPrefix("HTTP/1.1 200") || statusLine.hasPrefix("HTTP/1.0 200") else {
            throw JingError.gatewayBroken("HTTP 响应状态非 200（\(statusLine.prefix(40))）。")
        }
        // 确认状态码后只能是行尾或空格
        if statusLine.count > 12 {
            let idx = statusLine.index(statusLine.startIndex, offsetBy: 12)
            if statusLine[idx] != " " {
                throw JingError.gatewayBroken("HTTP 状态行格式异常。")
            }
        }

        var mediaType: String?
        var isChunked = false
        var contentLength: Int?

        for line in lines.dropFirst() {
            if line.isEmpty { break }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            switch key {
            case "content-type":
                guard mediaType == nil else {
                    throw JingError.gatewayBroken("HTTP 响应存在重复的 Content-Type。")
                }
                mediaType = val.split(separator: ";", maxSplits: 1).first?
                    .trimmingCharacters(in: .whitespaces).lowercased()
            case "transfer-encoding":
                guard !isChunked, val.lowercased() == "chunked" else {
                    throw JingError.gatewayBroken("不支持或重复的 Transfer-Encoding。")
                }
                isChunked = true
            case "content-length":
                guard contentLength == nil, let parsed = Int(val), parsed >= 0 else {
                    throw JingError.gatewayBroken("Content-Length 非法或重复。")
                }
                contentLength = parsed
            case "content-encoding":
                guard val.lowercased() == "identity" else {
                    throw JingError.gatewayBroken("拒绝非 identity 压缩编码响应。")
                }
            default:
                break
            }
        }

        if isChunked && contentLength != nil {
            throw JingError.gatewayBroken("HTTP 响应同时出现 Transfer-Encoding 与 Content-Length。")
        }
        if let required = requiredContentType?.lowercased(), mediaType != required {
            throw JingError.resolutionDenied("响应 Content-Type 不匹配（期望 \(required)）。")
        }

        if isChunked {
            return try decodeChunked(Data(bodySlice))
        }
        if let expectedLen = contentLength {
            guard expectedLen <= maxBodyBytes, bodySlice.count >= expectedLen else {
                throw JingError.gatewayBroken("HTTP 响应正文长度不完整或超限。")
            }
            return Data(bodySlice.prefix(expectedLen))
        }
        guard bodySlice.count <= maxBodyBytes else {
            throw JingError.gatewayBroken("HTTP 响应正文超过 64KB 限制。")
        }
        return Data(bodySlice)
    }

    private static func decodeChunked(_ data: Data) throws -> Data {
        var out = Data()
        var cursor = data.startIndex
        let crlf = Data([0x0D, 0x0A])
        for _ in 0..<256 {
            guard let lineEnd = data[cursor...].range(of: crlf) else {
                throw JingError.gatewayBroken("分块响应缺少长度行结束符。")
            }
            let sizeLine = String(data: data[cursor..<lineEnd.lowerBound], encoding: .ascii) ?? ""
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard !hexPart.isEmpty, let chunkLen = Int(hexPart, radix: 16), chunkLen >= 0 else {
                throw JingError.gatewayBroken("分块长度非法。")
            }
            cursor = lineEnd.upperBound
            if chunkLen == 0 {
                return out
            }
            guard out.count + chunkLen <= maxBodyBytes,
                  cursor + chunkLen + 2 <= data.endIndex else {
                throw JingError.gatewayBroken("分块正文越界或超出大小上限。")
            }
            out.append(data[cursor..<(cursor + chunkLen)])
            cursor += chunkLen
            guard data[cursor] == 0x0D, data[cursor + 1] == 0x0A else {
                throw JingError.gatewayBroken("分块末尾缺少 CRLF。")
            }
            cursor += 2
        }
        throw JingError.gatewayBroken("分块数量超限。")
    }
}
