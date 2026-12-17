import Foundation

/// 出口地区、IANA 时区与首选语言推导（1:1 复刻桌面版 Zone.cs BrowserRegion 与 ExitAudit.ParseCloud）。
public struct BrowserRegion: Equatable, Sendable {
    public let ip: String
    public let timeZone: String
    public let countryCode: String
    public let regionName: String
    public let city: String
    public let language: String
    public let acceptLanguageHeader: String
    public let posixLocale: String
    public let zoneCorrected: Bool

    public init(
        ip: String,
        timeZone: String,
        countryCode: String,
        regionName: String,
        city: String,
        language: String,
        acceptLanguageHeader: String,
        posixLocale: String,
        zoneCorrected: Bool
    ) {
        self.ip = ip
        self.timeZone = timeZone
        self.countryCode = countryCode
        self.regionName = regionName
        self.city = city
        self.language = language
        self.acceptLanguageHeader = acceptLanguageHeader
        self.posixLocale = posixLocale
        self.zoneCorrected = zoneCorrected
    }

    public var summary: String {
        let place = city.isEmpty ? countryCode : "\(countryCode) · \(city)"
        return "\(place) · \(language) · \(timeZone)\(zoneCorrected ? "（按州校正）" : "")"
    }

    /// 解析 `ip123.in`、`api.ip.sb` 或 `ipwho.is` 的 JSON 响应。
    public static func parse(jsonText: String) throws -> BrowserRegion {
        guard let data = jsonText.data(using: .utf8),
              let rootObj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw JingError.exitUnavailable("IP 地区接口未返回合法 JSON。")
        }
        let dict: [String: Any]
        if (stringValue(rootObj["ip"]).isEmpty || stringValue(rootObj["country_code"]).isEmpty),
           let nested = rootObj["data"] as? [String: Any] {
            dict = nested
        } else {
            dict = rootObj
        }

        let ip = stringValue(dict["ip"]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard Policy.isCanonicalPublicIPv4(ip) else {
            throw JingError.exitUnavailable("未返回有效的公网 IPv4 出口。")
        }

        var apiZone = stringValue(dict["time_zone"]).trimmingCharacters(in: .whitespacesAndNewlines)
        if apiZone.isEmpty {
            if let tzDict = dict["timezone"] as? [String: Any] {
                apiZone = stringValue(tzDict["id"]).trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                apiZone = stringValue(dict["timezone"]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        guard isValidIANAZone(apiZone) else {
            throw JingError.exitUnavailable("未返回有效的 IANA 时区名称。")
        }

        let cc = stringValue(dict["country_code"]).trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard cc.count == 2, cc.allSatisfy({ $0 >= "A" && $0 <= "Z" }) else {
            throw JingError.exitUnavailable("出口国家代码无效。")
        }
        let regionName = stringValue(dict["region"]).trimmingCharacters(in: .whitespacesAndNewlines)
        let city = stringValue(dict["city"]).trimmingCharacters(in: .whitespacesAndNewlines)

        let correctedZone = correctLocalZone(countryCode: cc, region: regionName, supplied: apiZone)
        let lang = primaryLanguage(countryCode: cc, region: regionName, city: city)
        let languageTag = "\(lang)-\(cc)"
        let acceptHeader = "\(languageTag),\(lang);q=0.9"
        let posix = "\(lang)_\(cc).UTF-8"

        return BrowserRegion(
            ip: ip,
            timeZone: correctedZone,
            countryCode: cc,
            regionName: regionName,
            city: city,
            language: languageTag,
            acceptLanguageHeader: acceptHeader,
            posixLocale: posix,
            zoneCorrected: correctedZone != apiZone
        )
    }

    /// 解析 `https://www.cloudflare.com/cdn-cgi/trace` 文本并严格核对字段唯一性。
    public static func parseCloudflareTrace(_ text: String) throws -> (ip: String, colo: String) {
        guard text.utf8.count <= 16384 else {
            throw JingError.exitUnavailable("Cloudflare Trace 响应过大。")
        }
        var ips: [String] = []
        var colos: [String] = []
        var hosts: [String] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if line.hasPrefix("ip=") {
                ips.append(String(line.dropFirst(3)))
            } else if line.hasPrefix("colo=") {
                colos.append(String(line.dropFirst(5)))
            } else if line.hasPrefix("h=") {
                hosts.append(String(line.dropFirst(2)))
            }
        }
        guard ips.count == 1, colos.count == 1, hosts.count == 1,
              hosts[0] == "www.cloudflare.com" else {
            throw JingError.exitUnavailable("Cloudflare Trace 响应字段缺失或被篡改。")
        }
        let ip = ips[0]
        let colo = colos[0]
        guard Policy.isCanonicalPublicIPv4(ip),
              colo.count == 3,
              colo.allSatisfy({ $0 >= "A" && $0 <= "Z" }) else {
            throw JingError.exitUnavailable("Cloudflare Trace 返回的 IP 或节点代码非法。")
        }
        return (ip, colo)
    }

    /// 复刻桌面版：IP 库可能同时返回弗吉尼亚州与亚利桑那时区，按州精确校正。
    public static func correctLocalZone(countryCode: String, region: String, supplied: String) -> String {
        if countryCode == "US" && supplied == "America/Phoenix" {
            let lower = region.lowercased()
            if lower == "virginia" || lower == "va" || region == "弗吉尼亚州" {
                return "America/New_York"
            }
        }
        return supplied
    }

    public static func isValidIANAZone(_ zone: String) -> Bool {
        guard !zone.isEmpty, zone.count <= 90 else { return false }
        if zone == "UTC" { return true }
        let parts = zone.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count >= 2 && parts.count <= 4 else { return false }
        guard parts[0].count >= 2 && parts[0].count <= 18,
              parts[0].allSatisfy({ ($0 >= "A" && $0 <= "Z") || ($0 >= "a" && $0 <= "z") }) else {
            return false
        }
        for segment in parts.dropFirst() {
            guard !segment.isEmpty && segment.count <= 40 else { return false }
            let ok = segment.allSatisfy { ch in
                (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9")
                    || ch == "_" || ch == "+" || ch == "-"
            }
            if !ok { return false }
        }
        return true
    }

    public static func primaryLanguage(countryCode: String, region: String, city: String) -> String {
        let place = "\(region) \(city)".lowercased()
        if countryCode == "CA" && containsWord(place, anyOf: ["quebec", "québec", "montreal", "montréal", "laval", "sherbrooke"]) {
            return "fr"
        }
        if countryCode == "CH" {
            if containsWord(place, anyOf: ["ticino", "lugano", "locarno", "bellinzona"]) {
                return "it"
            }
            if containsWord(place, anyOf: ["geneva", "genève", "lausanne", "vaud", "neuchatel", "neuchâtel", "jura"]) {
                return "fr"
            }
        }
        if countryCode == "BE" && containsWord(place, anyOf: ["wallonia", "wallonie", "liege", "liège", "namur", "brussels", "bruxelles"]) {
            return "fr"
        }
        if let mapped = countryLanguageMap[countryCode] {
            return mapped
        }
        let maximal = Locale.Language(identifier: "und-\(countryCode)").maximalIdentifier
        let lang = Locale.Language(identifier: maximal).languageCode?.identifier ?? ""
        if (lang.count == 2 || lang.count == 3), lang != "und", lang.allSatisfy({ $0 >= "a" && $0 <= "z" }) {
            return lang
        }
        return "en"
    }

    private static func containsWord(_ text: String, anyOf words: [String]) -> Bool {
        let tokens = text.components(separatedBy: CharacterSet.letters.inverted).filter { !$0.isEmpty }
        let tokenSet = Set(tokens)
        return words.contains { tokenSet.contains($0) }
    }

    private static func stringValue(_ value: Any?) -> String {
        if let s = value as? String { return s }
        if let n = value as? NSNumber { return n.stringValue }
        return ""
    }

    private static let countryLanguageMap: [String: String] = [
        "US": "en", "GB": "en", "AU": "en", "NZ": "en", "IE": "en", "SG": "en", "CA": "en", "ZA": "en",
        "JP": "ja", "KR": "ko", "CN": "zh", "TW": "zh", "HK": "zh", "MO": "zh",
        "DE": "de", "AT": "de", "CH": "de", "FR": "fr", "NL": "nl", "BE": "nl",
        "ES": "es", "MX": "es", "AR": "es", "CO": "es", "CL": "es", "PE": "es",
        "IT": "it", "PT": "pt", "BR": "pt", "RU": "ru", "UA": "uk", "PL": "pl",
        "SE": "sv", "NO": "nb", "DK": "da", "FI": "fi", "TR": "tr", "IL": "he",
        "TH": "th", "VN": "vi", "ID": "id", "MY": "ms", "PH": "en", "IN": "en",
        "AE": "ar", "SA": "ar", "CZ": "cs", "HU": "hu", "RO": "ro", "GR": "el"
    ]
}
