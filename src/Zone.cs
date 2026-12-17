using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace Jing {
    internal static class JsonMap {
        internal static Dictionary<string, object> Read(string json) {
            return new JavaScriptSerializer { MaxJsonLength = 4194304, RecursionLimit = 80 }.Deserialize<Dictionary<string, object>>(json);
        }
        internal static string Str(this Dictionary<string, object> d, string k) {
            object o;
            return d != null && d.TryGetValue(k, out o) ? Convert.ToString(o, CultureInfo.InvariantCulture) : "";
        }
        internal static Dictionary<string, object> Obj(this Dictionary<string, object> d, string k) {
            object o;
            return d != null && d.TryGetValue(k, out o) ? o as Dictionary<string, object> : null;
        }
    }

    internal sealed class BrowserRegion {
        internal readonly string Zone, CountryCode, RegionName, City, Language, Preferences, PosixLocale;
        internal readonly bool ZoneCorrected;
        // IP 地区库可能同时返回弗吉尼亚州与亚利桑那时区。按州校正这个明确冲突。
        // 使用 IANA 名称保留夏令时；不按出口地址或节点名称硬编码。
        static string LocalZone(string cc, string region, string supplied) {
            if (cc == "US" && supplied == "America/Phoenix" &&
                (String.Equals(region,"Virginia",StringComparison.OrdinalIgnoreCase) ||
                 String.Equals(region,"VA",StringComparison.OrdinalIgnoreCase) || region == "弗吉尼亚州"))
                return "America/New_York";
            return supplied;
        }
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("icu.dll", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true, CharSet = CharSet.Ansi)]
        static extern int uloc_addLikelySubtags(string locale, StringBuilder result, int capacity, ref int error);

        // 使用 Windows 自带 ICU 的地区主要语言。城市级选择只用于已知的多语言地区。
        static string Primary(string region, string area, string city) {
            var result = new StringBuilder(128); int error = 0;
            int n = uloc_addLikelySubtags("und_" + region, result, result.Capacity, ref error);
            var parts = result.ToString().Split('_');
            if (error > 0 || n <= 0 || parts.Length != 3 || parts[2] != region || !Regex.IsMatch(parts[0], @"\A[a-z]{2,3}\z") || parts[0] == "und")
                throw new InvalidDataException("无法匹配地区语言。");
            string place = (area + " " + city).ToLowerInvariant();
            if (region == "CA" && Regex.IsMatch(place, @"\b(qu[eé]bec|montr[eé]al|laval|sherbrooke)\b")) return "fr";
            if (region == "CH") {
                if (Regex.IsMatch(place, @"\b(ticino|lugano|locarno|bellinzona)\b")) return "it";
                if (Regex.IsMatch(place, @"\b(geneva|gen[eè]ve|lausanne|vaud|neuch[aâ]tel|jura)\b")) return "fr";
            }
            if (region == "BE" && Regex.IsMatch(place, @"\b(wallonia|wallonie|li[eè]ge|namur|brussels|bruxelles)\b")) return "fr";
            return parts[0];
        }

        internal BrowserRegion(string json) {
            string apiZone = ExitZone.Parse(json);
            var d = JsonMap.Read(json);
            if (d != null && String.IsNullOrEmpty(d.Str("country_code")) && d.Obj("data") != null)
                d = d.Obj("data");
            string cc = d.Str("country_code").Trim().ToUpperInvariant();
            if (!Regex.IsMatch(cc, @"\A[A-Z]{2}\z") || new RegionInfo(cc).TwoLetterISORegionName != cc)
                throw new InvalidDataException("出口地区未知。");
            CountryCode = cc;
            RegionName = d.Str("region").Trim();
            City = d.Str("city").Trim();
            Zone = LocalZone(cc,RegionName,apiZone);
            ZoneCorrected = Zone != apiZone;
            string lang = Primary(cc, RegionName, City);
            Language = lang + "-" + cc;
            Preferences = Language + "," + lang;
            PosixLocale = lang + "_" + cc + ".UTF-8";
        }

        internal string Summary {
            get {
                string place = !String.IsNullOrEmpty(City) ? CountryCode + " · " + City : CountryCode;
                return place + " · " + Language + " · " + Zone + (ZoneCorrected ? "（按州校正）" : "");
            }
        }
    }

    internal static class ExitZone {
        // 兼容 ip123.in (time_zone)、api.ip.sb (timezone 字符串) 与 ipwho.is (timezone.id 对象)。
        internal static string Parse(string json) {
            var data = JsonMap.Read(json);
            if (data != null && String.IsNullOrEmpty(data.Str("ip")) && data.Obj("data") != null)
                data = data.Obj("data");
            string zone = data.Str("time_zone").Trim();
            if (String.IsNullOrEmpty(zone)) {
                var tzObj = data.Obj("timezone");
                if (tzObj != null) zone = tzObj.Str("id").Trim();
                else zone = data.Str("timezone").Trim();
            }
            IPAddress address;
            if (!IPAddress.TryParse(data.Str("ip").Trim(), out address) || IPAddress.IsLoopback(address) ||
                zone.Length > 90 || !Regex.IsMatch(zone, @"\A(?:UTC|[A-Za-z]{2,18}(?:/[A-Za-z0-9_+-]{1,40}){1,3})\z"))
                throw new InvalidDataException("未返回有效的出口 IP 或时区。");
            return zone;
        }

        static string Line(Stream s, int limit) {
            var b = new StringBuilder();
            while (b.Length < limit) {
                int c = s.ReadByte();
                if (c < 0) throw new EndOfStreamException();
                if (c == 10) return b.ToString().TrimEnd('\r');
                b.Append((char)c);
            }
            throw new InvalidDataException();
        }

        internal static string Body(Stream s) {
            return Encoding.UTF8.GetString(ReadBody(s,null));
        }
        internal static byte[] ReadBody(Stream s, string requiredType) {
            string media = null;
            string status = Line(s, 256);
            if (!Regex.IsMatch(status, @"\AHTTP/1\.[01] 200(?: |$)")) throw new InvalidDataException("HTTP 状态非 200");
            bool chunk = false; int length = -1, lines = 0;
            for (; ; ) {
                if (++lines > 90) throw new InvalidDataException();
                string l = Line(s, 4096);
                if (l == "") break;
                int i = l.IndexOf(':'); if (i < 1) continue;
                string k = l.Substring(0, i).Trim().ToLowerInvariant(), v = l.Substring(i + 1).Trim();
                if (k == "content-type") {
                    if (media != null) throw new InvalidDataException();
                    media = v.Split(';')[0].Trim();
                }
                if (k == "transfer-encoding") {
                    if (chunk || !v.Equals("chunked",StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
                    chunk = true;
                }
                if (k == "content-length") {
                    if (length != -1) throw new InvalidDataException();
                    length = int.Parse(v, NumberStyles.None, CultureInfo.InvariantCulture);
                }
                if (k == "content-encoding" && !v.Equals("identity",StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
            }
            if (chunk && length!=-1) throw new InvalidDataException();
            if (requiredType!=null && !String.Equals(media,requiredType,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
            using (var data = new MemoryStream()) {
                if (chunk) {
                    for (int i = 0; ; i++) {
                        if (i > 256) throw new InvalidDataException();
                        int n = int.Parse(Line(s, 128).Split(';')[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                        if (n == 0) break;
                        if (n < 0 || n > 65536 - data.Length) throw new InvalidDataException();
                        byte[] part = new byte[n]; Upstream.Read(s, part); data.Write(part, 0, n);
                        if (Line(s, 4) != "") throw new InvalidDataException();
                    }
                } else if (length >= 0 && length <= 65536) {
                    var b = new byte[length]; Upstream.Read(s, b); data.Write(b, 0, b.Length);
                } else if (length < 0) {
                    var b = new byte[4096]; int n;
                    while ((n = s.Read(b, 0, b.Length)) > 0) {
                        if (data.Length + n > 65536) throw new InvalidDataException();
                        data.Write(b, 0, n);
                    }
                } else throw new InvalidDataException();
                return data.ToArray();
            }
        }

        static volatile bool allowTls13 = true;

        internal static void AuthenticateModernTls(SslStream tls, string host) {
            const SslProtocols Tls12And13 = (SslProtocols)(0x00000C00 | 0x00003000);
            if (allowTls13) {
                try {
                    tls.AuthenticateAsClient(host, null, Tls12And13, false);
                    return;
                } catch (ArgumentException) {
                    // 较旧 Windows 10 未启用 TLS 1.3 枚举时，立即降级至 TLS 1.2 重试，无需失败一次。
                    allowTls13 = false;
                } catch (System.ComponentModel.Win32Exception) {
                    allowTls13 = false;
                    throw;
                }
            }
            tls.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
        }

        // 只经固定 SOCKS 通道访问诊断端点，不使用系统代理、系统 DNS 或 HTTP 重定向。
        static string FetchEndpoint(Upstream core, string host, string path, CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            using (var client = core.OpenTunnel(new ConnectTarget(host, 443, false), cancel)) {
                using (cancel.Register(client.Close))
                using (var timeout = new Timer(_ => { try { client.Close(); } catch { } }, null, 8000, Timeout.Infinite)) {
                    cancel.ThrowIfCancellationRequested();
                    client.ReceiveTimeout = 6500; client.SendTimeout = 5000;
                    var s = client.GetStream();
                    using (var tls = new SslStream(s, false)) {
                        AuthenticateModernTls(tls, host);
                        var req = Encoding.ASCII.GetBytes(
                            "GET " + path + " HTTP/1.1\r\n" +
                            "Host: " + host + "\r\n" +
                            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) JingChuang/2.8\r\n" +
                            "Accept: application/json, text/plain\r\n" +
                            "Accept-Encoding: identity\r\n" +
                            "Cache-Control: no-cache\r\n" +
                            "Connection: close\r\n\r\n");
                        tls.Write(req, 0, req.Length);
                        tls.Flush();
                        return Body(tls);
                    }
                }
            }
        }

        internal static IPAddress Address(string json) {
            var data = JsonMap.Read(json);
            if (String.IsNullOrEmpty(data.Str("ip"))) data = data.Obj("data");
            return ExitAudit.ParseAddress(data.Str("ip").Trim());
        }

        internal static string Ip123(Upstream core, CancellationToken cancel) {
            return FetchEndpoint(core, "ip123.in", "/ip.json", cancel);
        }

        internal static IPAddress Trace(Upstream core, CancellationToken cancel) {
            string colo;
            return ExitAudit.ParseCloud(FetchEndpoint(core, "www.cloudflare.com", "/cdn-cgi/trace", cancel), out colo);
        }
    }
}
