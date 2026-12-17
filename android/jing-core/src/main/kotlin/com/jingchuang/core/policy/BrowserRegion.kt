package com.jingchuang.core.policy

import com.jingchuang.core.model.JingError
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import java.time.Instant
import java.time.ZoneId

/**
 * Cloudflare Trace 响应结果。
 */
data class CloudflareTraceResult(
    val ip: String,
    val colo: String
)

/**
 * 出口地区、IANA 时区与首选语言推导（1:1 复刻桌面版 Zone.cs BrowserRegion 与 iOS 版）。
 */
data class BrowserRegion(
    val ip: String,
    val timeZone: String,
    val countryCode: String,
    val regionName: String,
    val city: String,
    val language: String,
    val acceptLanguageHeader: String,
    val posixLocale: String,
    val zoneCorrected: Boolean
) {
    val summary: String
        get() {
            val place = if (city.isEmpty()) countryCode else "$countryCode · $city"
            val suffix = if (zoneCorrected) "（按州校正）" else ""
            return "$place · $language · $timeZone$suffix"
        }

    companion object {
        private val json = Json { ignoreUnknownKeys = true; isLenient = false }

        /** 解析 `ip123.in`、`api.ip.sb` 或 `ipwho.is` 的 JSON 响应。 */
        fun parse(jsonText: String): BrowserRegion {
            val rootObj = try {
                json.parseToJsonElement(jsonText).jsonObject
            } catch (_: Exception) {
                throw JingError.ExitUnavailable("IP 地区接口未返回合法 JSON。")
            }
            val dict: JsonObject = if (
                (stringValue(rootObj["ip"]).isEmpty() || stringValue(rootObj["country_code"]).isEmpty()) &&
                rootObj["data"] is JsonObject
            ) {
                rootObj["data"]!!.jsonObject
            } else {
                rootObj
            }

            val ip = stringValue(dict["ip"]).trim()
            if (!Policy.isCanonicalPublicIPv4(ip)) {
                throw JingError.ExitUnavailable("未返回有效的公网 IPv4 出口。")
            }

            var apiZone = stringValue(dict["time_zone"]).trim()
            if (apiZone.isEmpty()) {
                val tzEl = dict["timezone"]
                apiZone = if (tzEl is JsonObject) {
                    stringValue(tzEl["id"]).trim()
                } else {
                    stringValue(tzEl).trim()
                }
            }
            if (!isValidIANAZone(apiZone)) {
                throw JingError.ExitUnavailable("未返回有效的 IANA 时区名称。")
            }

            val cc = stringValue(dict["country_code"]).trim().uppercase()
            if (cc.length != 2 || !cc.all { it in 'A'..'Z' }) {
                throw JingError.ExitUnavailable("出口国家代码无效。")
            }
            val regionName = stringValue(dict["region"]).trim()
            val city = stringValue(dict["city"]).trim()

            val correctedZone = correctLocalZone(cc, regionName, apiZone)
            val lang = primaryLanguage(cc, regionName, city)
            val languageTag = "$lang-$cc"
            val acceptHeader = "$languageTag,$lang;q=0.9"
            val posix = "${lang}_${cc}.UTF-8"

            return BrowserRegion(
                ip = ip,
                timeZone = correctedZone,
                countryCode = cc,
                regionName = regionName,
                city = city,
                language = languageTag,
                acceptLanguageHeader = acceptHeader,
                posixLocale = posix,
                zoneCorrected = correctedZone != apiZone
            )
        }

        /** 解析 `https://www.cloudflare.com/cdn-cgi/trace` 文本并严格核对字段唯一性。 */
        fun parseCloudflareTrace(text: String): CloudflareTraceResult {
            if (text.toByteArray(Charsets.UTF_8).size > 16384) {
                throw JingError.ExitUnavailable("Cloudflare Trace 响应过大。")
            }
            val ips = mutableListOf<String>()
            val colos = mutableListOf<String>()
            val hosts = mutableListOf<String>()
            for (rawLine in text.lineSequence()) {
                val line = rawLine.trimEnd('\r')
                when {
                    line.startsWith("ip=") -> ips.add(line.substring(3))
                    line.startsWith("colo=") -> colos.add(line.substring(5))
                    line.startsWith("h=") -> hosts.add(line.substring(2))
                }
            }
            if (ips.size != 1 || colos.size != 1 || hosts.size != 1 || hosts[0] != "www.cloudflare.com") {
                throw JingError.ExitUnavailable("Cloudflare Trace 响应字段缺失或被篡改。")
            }
            val ip = ips[0]
            val colo = colos[0]
            if (!Policy.isCanonicalPublicIPv4(ip) || colo.length != 3 || !colo.all { it in 'A'..'Z' }) {
                throw JingError.ExitUnavailable("Cloudflare Trace 返回的 IP 或节点代码非法。")
            }
            return CloudflareTraceResult(ip = ip, colo = colo)
        }

        /** 复刻桌面版：IP 库可能同时返回弗吉尼亚州与亚利桑那时区，按州精确校正。 */
        fun correctLocalZone(countryCode: String, region: String, supplied: String): String {
            if (countryCode == "US" && supplied == "America/Phoenix") {
                val lower = region.lowercase()
                if (lower == "virginia" || lower == "va" || region == "弗吉尼亚州") {
                    return "America/New_York"
                }
            }
            return supplied
        }

        fun isValidIANAZone(zone: String): Boolean {
            if (zone.isEmpty() || zone.length > 90) return false
            if (zone == "UTC") return true
            val parts = zone.split('/')
            if (parts.size !in 2..4) return false
            if (parts[0].length !in 2..18 || !parts[0].all { it in 'A'..'Z' || it in 'a'..'z' }) {
                return false
            }
            for (i in 1 until parts.size) {
                val seg = parts[i]
                if (seg.isEmpty() || seg.length > 40) return false
                val ok = seg.all { ch ->
                    ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '_' || ch == '+' || ch == '-'
                }
                if (!ok) return false
            }
            return true
        }

        fun primaryLanguage(countryCode: String, region: String, city: String): String {
            val place = "$region $city".lowercase()
            if (countryCode == "CA" && containsWord(place, listOf("quebec", "québec", "montreal", "montréal", "laval", "sherbrooke"))) {
                return "fr"
            }
            if (countryCode == "CH") {
                if (containsWord(place, listOf("ticino", "lugano", "locarno", "bellinzona"))) {
                    return "it"
                }
                if (containsWord(place, listOf("geneva", "genève", "lausanne", "vaud", "neuchatel", "neuchâtel", "jura"))) {
                    return "fr"
                }
            }
            if (countryCode == "BE" && containsWord(place, listOf("wallonia", "wallonie", "liege", "liège", "namur", "brussels", "bruxelles"))) {
                return "fr"
            }
            return countryLanguageMap[countryCode] ?: "en"
        }

        /**
         * 构造无注入风险的隔离浏览器早期防护脚本（与 iOS WebViewContainer.buildGuardScript 1:1 对齐）。
         */
        fun buildBrowserGuardScript(
            region: BrowserRegion?,
            syncLocaleAndTimezone: Boolean,
            blockWebRTC: Boolean,
            nowInstant: Instant = Instant.now()
        ): String {
            val chunks = mutableListOf<String>()

            if (syncLocaleAndTimezone && region != null) {
                val tz = region.timeZone
                val lang = region.language
                val shortLang = lang.substringBefore('-').ifEmpty { "en" }
                val offsetMinutes = try {
                    val zoneId = ZoneId.of(tz)
                    -(zoneId.rules.getOffset(nowInstant).totalSeconds / 60)
                } catch (_: Exception) {
                    0
                }
                val tzJson = Json.encodeToString(JsonPrimitive.serializer(), JsonPrimitive(tz))
                val langJson = Json.encodeToString(JsonPrimitive.serializer(), JsonPrimitive(lang))
                val shortLangJson = Json.encodeToString(JsonPrimitive.serializer(), JsonPrimitive(shortLang))

                chunks.add(
                    """
                    (() => {
                      const targetTz = $tzJson;
                      const targetLang = $langJson;
                      const targetLangs = Object.freeze([$langJson, $shortLangJson]);
                      const fixedOffset = $offsetMinutes;
                      try {
                        Object.defineProperty(Navigator.prototype, 'language', { get: () => targetLang, configurable: true });
                        Object.defineProperty(Navigator.prototype, 'languages', { get: () => targetLangs, configurable: true });
                      } catch (_) {}
                      try {
                        const OrigDTF = Intl.DateTimeFormat;
                        const WrappedDTF = function(locales, options) {
                          const opts = Object.assign({}, options || {});
                          if (!opts.timeZone) opts.timeZone = targetTz;
                          return new OrigDTF(locales || targetLang, opts);
                        };
                        WrappedDTF.prototype = OrigDTF.prototype;
                        WrappedDTF.supportedLocalesOf = OrigDTF.supportedLocalesOf.bind(OrigDTF);
                        const origResolved = OrigDTF.prototype.resolvedOptions;
                        OrigDTF.prototype.resolvedOptions = function() {
                          const r = origResolved.call(this);
                          return Object.assign({}, r, { timeZone: targetTz, locale: targetLang });
                        };
                        Intl.DateTimeFormat = WrappedDTF;
                      } catch (_) {}
                      try {
                        const utcOffsetMinutes = -fixedOffset;
                        const sign = utcOffsetMinutes >= 0 ? '+' : '-';
                        const absMin = Math.abs(utcOffsetMinutes);
                        const pad2 = (n) => (n < 10 ? '0' + n : '' + n);
                        const gmtSuffix = 'GMT' + sign + pad2(Math.floor(absMin / 60)) + pad2(absMin % 60) + ' (' + targetTz + ')';
                        const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
                        const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
                        const formatTimePart = (shifted) =>
                          pad2(shifted.getUTCHours()) + ':' + pad2(shifted.getUTCMinutes()) + ':' + pad2(shifted.getUTCSeconds()) + ' ' + gmtSuffix;
                        Date.prototype.getTimezoneOffset = function() { return fixedOffset; };
                        Date.prototype.toTimeString = function() {
                          const t = this.getTime();
                          if (Number.isNaN(t)) return 'Invalid Date';
                          return formatTimePart(new Date(t + utcOffsetMinutes * 60000));
                        };
                        Date.prototype.toString = function() {
                          const t = this.getTime();
                          if (Number.isNaN(t)) return 'Invalid Date';
                          const shifted = new Date(t + utcOffsetMinutes * 60000);
                          return days[shifted.getUTCDay()] + ' ' + months[shifted.getUTCMonth()] + ' ' +
                            pad2(shifted.getUTCDate()) + ' ' + shifted.getUTCFullYear() + ' ' + formatTimePart(shifted);
                        };
                      } catch (_) {}
                    })();
                    """.trimIndent()
                )
            }

            if (blockWebRTC) {
                chunks.add(
                    """
                    (() => {
                      try {
                        const blocked = function() {
                          throw new DOMException('WebRTC is disabled by JingChuang strict isolation mode.', 'NotAllowedError');
                        };
                        Object.defineProperty(window, 'RTCPeerConnection', { value: blocked, writable: false, configurable: false });
                        Object.defineProperty(window, 'webkitRTCPeerConnection', { value: blocked, writable: false, configurable: false });
                        Object.defineProperty(window, 'mozRTCPeerConnection', { value: blocked, writable: false, configurable: false });
                        if (window.RTCDataChannel) {
                          Object.defineProperty(window, 'RTCDataChannel', { value: blocked, writable: false, configurable: false });
                        }
                      } catch (_) {}
                    })();
                    """.trimIndent()
                )
            }

            return chunks.joinToString("\n")
        }

        private fun containsWord(text: String, words: List<String>): Boolean {
            val tokens = text.split(Regex("[^\\p{L}]+")).filter { it.isNotEmpty() }.toSet()
            return words.any { it in tokens }
        }

        private fun stringValue(element: JsonElement?): String {
            return (element as? JsonPrimitive)?.contentOrNull ?: ""
        }

        private val countryLanguageMap = mapOf(
            "US" to "en", "GB" to "en", "AU" to "en", "NZ" to "en", "IE" to "en", "SG" to "en", "CA" to "en", "ZA" to "en",
            "JP" to "ja", "KR" to "ko", "CN" to "zh", "TW" to "zh", "HK" to "zh", "MO" to "zh",
            "DE" to "de", "AT" to "de", "CH" to "de", "FR" to "fr", "NL" to "nl", "BE" to "nl",
            "ES" to "es", "MX" to "es", "AR" to "es", "CO" to "es", "CL" to "es", "PE" to "es",
            "IT" to "it", "PT" to "pt", "BR" to "pt", "RU" to "ru", "UA" to "uk", "PL" to "pl",
            "SE" to "sv", "NO" to "nb", "DK" to "da", "FI" to "fi", "TR" to "tr", "IL" to "he",
            "TH" to "th", "VN" to "vi", "ID" to "id", "MY" to "ms", "PH" to "en", "IN" to "en",
            "AE" to "ar", "SA" to "ar", "CZ" to "cs", "HU" to "hu", "RO" to "ro", "GR" to "el"
        )
    }
}
