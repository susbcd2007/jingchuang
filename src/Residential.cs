using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace Jing {
    internal enum ProxyKind {
        ResidentialSocks5 = 0,
        Socks5 = 1,
        HttpConnect = 2
    }

    internal sealed class GatewayException : Exception {
        internal GatewayException(string message) : base(message) { }
    }
    // 网关已完成认证，但明确拒绝某个目标。只拒绝该连接，不通过其他路径重试。
    internal sealed class DestinationRefused : IOException { }

    internal sealed class Residential {
        internal const string Missing = "请先在“代理路线”中保存至少一条代理配置。未配置时不能转发。";
        internal const string Invalid = "代理配置无法读取。请在原 Windows 账户中打开，或重新保存配置。";
        internal const string Changed = "代理配置已变化，请重新确认并启动会话。";
        internal const string AuthError = "代理认证失败。请检查用户名、密码和服务状态。";
        internal const string MethodError = "网关未接受 SOCKS5 用户名密码认证，已拒绝降级。";
        internal const string Broken = "代理网关握手中断或超时，已停止转发。";
        static readonly byte[] LegacyEntropy = Encoding.ASCII.GetBytes("JingChuang.Residential.Public.v1");
        static readonly byte[] ProfilesEntropy = Encoding.ASCII.GetBytes("JingChuang.Profiles.Public.v2");
        static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        internal readonly string Id;
        internal readonly string Name;
        internal readonly ProxyKind Kind;
        internal readonly string Host;
        internal readonly int Port;
        internal readonly UdpMode UdpPreference;
        readonly string user, password;
        internal string Stamp { get; set; }

        internal bool HasCredentials { get { return !String.IsNullOrEmpty(user) && !String.IsNullOrEmpty(password); } }
        internal string UserDisplay { get { return user ?? ""; } }
        internal UdpMode EffectiveUdpMode {
            get { return Kind == ProxyKind.HttpConnect ? UdpMode.BlockAll : UdpPreference; }
        }
        internal string KindBadge {
            get {
                if (Kind == ProxyKind.ResidentialSocks5) return "住宅专线";
                if (Kind == ProxyKind.Socks5) return "通用 SOCKS5";
                return "HTTP 代理";
            }
        }
        internal string KindTitle {
            get {
                if (Kind == ProxyKind.ResidentialSocks5) return "住宅 SOCKS5 专线";
                if (Kind == ProxyKind.Socks5) return "通用 SOCKS5";
                return "通用 HTTP CONNECT";
            }
        }
        internal string RouteLabel {
            get {
                if (Kind == ProxyKind.ResidentialSocks5) return "住宅直连";
                if (Kind == ProxyKind.Socks5) return "通用 SOCKS5";
                return "HTTP 代理";
            }
        }
        internal string EndpointSummary {
            get { return Host + ":" + Port.ToString(CultureInfo.InvariantCulture); }
        }

        internal static string DataDir {
            get {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                    "JingChuang-Residential");
            }
        }
        internal static string FileName {
            get { return Path.Combine(DataDir, "residential.v1.dpapi"); }
        }
        internal static string ProfilesFileName {
            get { return Path.Combine(DataDir, "profiles.v2.dpapi"); }
        }

        internal Residential(string host, int port, string username, string secret)
            : this(Guid.NewGuid().ToString("N"), "默认住宅专线", ProxyKind.ResidentialSocks5, host, port, username, secret, UdpMode.ResidentialStun) { }

        internal Residential(string id, string name, ProxyKind kind, string host, int port, string username, string secret, UdpMode udpPreference) {
            string cleanId = String.IsNullOrWhiteSpace(id) ? Guid.NewGuid().ToString("N") : id.Trim();
            if (cleanId.Length > 64) cleanId = cleanId.Substring(0, 64);
            string cleanName = (name ?? "").Trim();
            if (cleanName.Length == 0 || cleanName.Length > 48 || HasControlChars(cleanName))
                throw new GatewayException("路线名称须为 1 到 48 个非空白字符，不能包含控制字符。");

            if (kind != ProxyKind.ResidentialSocks5 && kind != ProxyKind.Socks5 && kind != ProxyKind.HttpConnect)
                throw new GatewayException("不支持的代理协议类型。");

            string cleanHost = (host ?? "").Trim();
            if (kind == ProxyKind.ResidentialSocks5) {
                IPAddress address;
                if (!Policy.IsCanonicalPublicIPv4(cleanHost, out address))
                    throw new GatewayException("住宅网关请填标准公网 IPv4，避免在连接网关前解析域名。");
                Host = address.ToString();
            } else {
                try { Host = Policy.Host(cleanHost, true); }
                catch { throw new GatewayException("通用代理网关须填写标准公网 IPv4 或有效公网域名（不支持私网、回环及保留地址）。"); }
            }

            if (port < 1 || port > 65535) throw new GatewayException("端口须为 1 到 65535 之间的整数。");

            string u = username ?? "";
            string s = secret ?? "";
            if (kind == ProxyKind.ResidentialSocks5) {
                if (!Field(u) || !Field(s))
                    throw new GatewayException("用户名和密码各需 1 到 255 个 UTF-8 字节，不能是空白或包含控制字符。");
            } else {
                if (u.Length == 0 && s.Length == 0) {
                    u = ""; s = "";
                } else if (!Field(u) || !Field(s)) {
                    throw new GatewayException("启用认证时，用户名和密码均须为 1 到 255 个 UTF-8 字节且不含控制字符。");
                }
            }

            Id = cleanId;
            Name = cleanName;
            Kind = kind;
            Port = port;
            user = u;
            password = s;
            UdpPreference = kind == ProxyKind.HttpConnect ? UdpMode.BlockAll : udpPreference;
        }

        static bool HasControlChars(string value) {
            for (int i = 0; i < value.Length; i++) if (Char.IsControl(value[i])) return true;
            return false;
        }

        static bool Field(string value) {
            if (String.IsNullOrWhiteSpace(value) || value.Length > 255) return false;
            if (HasControlChars(value)) return false;
            return Utf8.GetByteCount(value) <= 255;
        }

        // 未输入的字段仅能在同一协议与同一网关复用，不把旧密码送往新地址或其他账户。
        internal Residential Updated(string host, int port, string account, string secret) {
            return Updated(Name, Kind, host, port, account, secret, UdpPreference);
        }

        internal Residential Updated(string name, ProxyKind kind, string host, int port, string account, string secret, UdpMode udpPreference, bool clearAuth = false) {
            string trimmedHost = (host ?? "").Trim();
            string nextAccount = account ?? "";
            string nextSecret = secret ?? "";
            bool endpointChanged = Kind != kind || !String.Equals(Host, trimmedHost, StringComparison.OrdinalIgnoreCase) || Port != port;

            if (clearAuth && kind != ProxyKind.ResidentialSocks5) {
                return new Residential(Id, name, kind, trimmedHost, port, "", "", udpPreference);
            }
            if (endpointChanged) {
                if (kind == ProxyKind.ResidentialSocks5 && (String.IsNullOrEmpty(nextAccount) || String.IsNullOrEmpty(nextSecret)))
                    throw new GatewayException("更换网关、协议或端口时，请重新填写账号和密码。");
                if (kind != ProxyKind.ResidentialSocks5 && HasCredentials && String.IsNullOrEmpty(nextAccount) && String.IsNullOrEmpty(nextSecret))
                    throw new GatewayException("更换协议、网关或端口时，旧账号与密码不会自动沿用，请重新填写凭据。");
                if (kind != ProxyKind.ResidentialSocks5 && String.IsNullOrEmpty(nextAccount) != String.IsNullOrEmpty(nextSecret))
                    throw new GatewayException("更换网关、协议或端口时，如需认证请同时填写账号和密码。");
                return new Residential(Id, name, kind, trimmedHost, port, nextAccount, nextSecret, udpPreference);
            }
            if (kind == ProxyKind.ResidentialSocks5) {
                if (String.IsNullOrEmpty(nextAccount)) nextAccount = user;
                if (String.IsNullOrEmpty(nextSecret)) {
                    if (nextAccount != user) throw new GatewayException("更换账号时，请同时填写新密码。");
                    nextSecret = password;
                }
                return new Residential(Id, name, kind, trimmedHost, port, nextAccount, nextSecret, udpPreference);
            }
            // 通用 SOCKS5 / HTTP：若两项都留空则沿用原认证状态；若改动账号则必须提供新密码。
            if (String.IsNullOrEmpty(nextAccount) && String.IsNullOrEmpty(nextSecret)) {
                return new Residential(Id, name, kind, trimmedHost, port, user, password, udpPreference);
            }
            if (String.IsNullOrEmpty(nextAccount)) nextAccount = user;
            if (String.IsNullOrEmpty(nextSecret)) {
                if (nextAccount != user || !HasCredentials) throw new GatewayException("更换或新增账号时，请同时填写密码。");
                nextSecret = password;
            }
            return new Residential(Id, name, kind, trimmedHost, port, nextAccount, nextSecret, udpPreference);
        }

        internal string ResolveGatewayIPv4() {
            IPAddress direct;
            if (Policy.IsCanonicalPublicIPv4(Host, out direct)) return direct.ToString();
            if (Kind == ProxyKind.ResidentialSocks5)
                throw new GatewayException("住宅网关必须为标准公网 IPv4。");
            IPAddress[] addresses;
            try { addresses = Dns.GetHostAddresses(Host); }
            catch { throw new GatewayException("无法解析代理网关域名：" + Host); }
            for (int i = 0; i < addresses.Length; i++) {
                if (Policy.IsPublicIPv4(addresses[i])) return addresses[i].ToString();
            }
            throw new GatewayException("代理网关域名未解析到有效公网 IPv4，已阻止连接。");
        }

        internal Dictionary<string, object> ToMap() {
            return new Dictionary<string, object> {
                { "id", Id },
                { "name", Name },
                { "kind", (int)Kind },
                { "host", Host },
                { "port", Port },
                { "user", user },
                { "pass", password },
                { "udp", (int)EffectiveUdpMode }
            };
        }

        internal static Residential FromMap(Dictionary<string, object> map, string stamp) {
            if (map == null) throw new InvalidDataException();
            int kindInt, portInt, udpInt;
            if (!Int32.TryParse(map.Str("kind"), NumberStyles.None, CultureInfo.InvariantCulture, out kindInt) ||
                !Int32.TryParse(map.Str("port"), NumberStyles.None, CultureInfo.InvariantCulture, out portInt))
                throw new InvalidDataException();
            if (!Int32.TryParse(map.Str("udp"), NumberStyles.None, CultureInfo.InvariantCulture, out udpInt))
                udpInt = (int)UdpMode.ResidentialStun;
            UdpMode udp = udpInt == (int)UdpMode.BlockAll ? UdpMode.BlockAll : UdpMode.ResidentialStun;
            var item = new Residential(map.Str("id"), map.Str("name"), (ProxyKind)kindInt, map.Str("host"), portInt, map.Str("user"), map.Str("pass"), udp);
            item.Stamp = stamp;
            return item;
        }

        internal static void VerifyPath(string name) {
            for (string p = name; p != null; p = Path.GetDirectoryName(p))
                if (Directory.Exists(p) || File.Exists(p)) Paths.NotLink(p);
        }

        static byte[] ReadEncryptedFile(string file, bool editing = false) {
            if (!File.Exists(file)) throw new GatewayException(Missing);
            VerifyPath(file);
            using (var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete)) {
                if ((!editing && f.Length < 32) || f.Length > 262144) throw new GatewayException(Invalid);
                byte[] b = new byte[(int)f.Length]; Upstream.Read(f, b); return b;
            }
        }

        internal static string Digest(byte[] bytes) {
            using (var h = SHA256.Create()) return Convert.ToBase64String(h.ComputeHash(bytes));
        }

        static string ActiveStoreFile() {
            if (File.Exists(ProfilesFileName)) return ProfilesFileName;
            if (File.Exists(FileName)) return FileName;
            return null;
        }

        internal static string CurrentStamp(bool editing = false) {
            try {
                string file = ActiveStoreFile();
                return file != null ? Digest(ReadEncryptedFile(file, editing)) : "";
            } catch { throw new GatewayException(Invalid); }
        }

        internal static Residential Load() {
            var ws = ProxyStore.LoadWorkspace();
            var active = ws.Active;
            if (active == null) throw new GatewayException(Missing);
            return active;
        }

        internal static Residential Decode(byte[] encrypted) {
            byte[] data = null;
            try {
                data = ProtectedData.Unprotect(encrypted, LegacyEntropy, DataProtectionScope.CurrentUser);
                string[] parts = Utf8.GetString(data).Split('\n');
                int port;
                if (parts.Length != 4 || !Int32.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out port))
                    throw new InvalidDataException();
                return new Residential(parts[0], port, parts[2], parts[3]) { Stamp = Digest(encrypted) };
            } catch { throw new GatewayException(Invalid); }
              finally { if (data != null) Array.Clear(data, 0, data.Length); }
        }

        internal byte[] Encode() {
            byte[] data = Utf8.GetBytes(String.Join("\n", Host, Port.ToString(CultureInfo.InvariantCulture), user, password));
            try { return ProtectedData.Protect(data, LegacyEntropy, DataProtectionScope.CurrentUser); }
            finally { Array.Clear(data, 0, data.Length); }
        }

        internal void Save(string expected) {
            var ws = new ProxyWorkspace(new List<Residential> { this }, Id, expected);
            ProxyStore.SaveWorkspace(ws, expected);
            Stamp = ws.Stamp;
        }

        // SOCKS5 认证：住宅专线与带凭据通用 SOCKS5 仅声明 RFC 1929 (0x02) 绝不降级；无凭据通用 SOCKS5 使用 0x00。
        internal void Authenticate(Stream stream) {
            if (Kind == ProxyKind.HttpConnect)
                throw new InvalidOperationException("HTTP CONNECT 代理不使用 SOCKS5 认证。");
            var reply = new byte[2];
            if (Kind == ProxyKind.ResidentialSocks5 || HasCredentials) {
                stream.Write(new byte[] { 5, 1, 2 }, 0, 3);
                Upstream.Read(stream, reply);
                if (reply[0] != 5 || reply[1] != 2) throw new GatewayException(MethodError);
                int u = Utf8.GetByteCount(user), p = Utf8.GetByteCount(password);
                byte[] request = new byte[3 + u + p];
                try {
                    request[0] = 1; request[1] = (byte)u;
                    Utf8.GetBytes(user, 0, user.Length, request, 2);
                    request[u + 2] = (byte)p;
                    Utf8.GetBytes(password, 0, password.Length, request, u + 3);
                    stream.Write(request, 0, request.Length);
                } finally { Array.Clear(request, 0, request.Length); }
                Upstream.Read(stream, reply);
                if (reply[0] != 1 || reply[1] != 0) throw new GatewayException(AuthError);
            } else {
                stream.Write(new byte[] { 5, 1, 0 }, 0, 3);
                Upstream.Read(stream, reply);
                if (reply[0] != 5 || reply[1] != 0) throw new GatewayException("SOCKS5 代理要求用户名密码认证，请在“代理路线”中补充凭据。");
            }
        }

        // 通用 HTTP CONNECT 上游建链（目标地址仅允许公网 IPv4，由本地 DoH 先解析，防止网关代查域名）。
        internal void ConnectHttpTunnel(Stream stream, string targetIpv4, int targetPort) {
            IPAddress ip;
            if (targetPort < 1 || targetPort > 65535 || !Policy.IsCanonicalPublicIPv4(targetIpv4, out ip))
                throw new DestinationRefused();
            string authority = targetIpv4 + ":" + targetPort.ToString(CultureInfo.InvariantCulture);
            var sb = new StringBuilder();
            sb.Append("CONNECT ").Append(authority).Append(" HTTP/1.1\r\n");
            sb.Append("Host: ").Append(authority).Append("\r\n");
            if (HasCredentials) {
                byte[] credBytes = Utf8.GetBytes(user + ":" + password);
                try {
                    sb.Append("Proxy-Authorization: Basic ").Append(Convert.ToBase64String(credBytes)).Append("\r\n");
                } finally { Array.Clear(credBytes, 0, credBytes.Length); }
            }
            sb.Append("Proxy-Connection: Keep-Alive\r\n\r\n");
            byte[] req = Encoding.ASCII.GetBytes(sb.ToString());
            try {
                stream.Write(req, 0, req.Length);
                stream.Flush();
            } finally { Array.Clear(req, 0, req.Length); }

            // 读取 HTTP 代理响应头直至 \r\n\r\n
            var resp = new StringBuilder();
            for (int i = 0; i < 4096; i++) {
                int b = stream.ReadByte();
                if (b < 0) throw new GatewayException(Broken);
                resp.Append((char)b);
                int len = resp.Length;
                if (len >= 4 && resp[len - 4] == '\r' && resp[len - 3] == '\n' && resp[len - 2] == '\r' && resp[len - 1] == '\n') {
                    string head = resp.ToString();
                    int eol = head.IndexOf("\r\n", StringComparison.Ordinal);
                    if (eol < 12) throw new GatewayException(Broken);
                    string statusLine = head.Substring(0, eol);
                    if (!statusLine.StartsWith("HTTP/1.", StringComparison.Ordinal)) throw new GatewayException(Broken);
                    string[] parts = statusLine.Split(' ');
                    int code;
                    if (parts.Length < 2 || !Int32.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out code))
                        throw new GatewayException(Broken);
                    if (code >= 200 && code < 300) return;
                    if (code == 407) throw new GatewayException(AuthError);
                    throw new DestinationRefused();
                }
            }
            throw new GatewayException(Broken);
        }

        internal static byte[] ProtectWorkspacePayload(byte[] plain) {
            return ProtectedData.Protect(plain, ProfilesEntropy, DataProtectionScope.CurrentUser);
        }
        internal static byte[] UnprotectWorkspacePayload(byte[] encrypted) {
            return ProtectedData.Unprotect(encrypted, ProfilesEntropy, DataProtectionScope.CurrentUser);
        }
    }

    internal sealed class ProxyWorkspace {
        internal readonly List<Residential> Profiles;
        internal string SelectedId;
        internal string Stamp;

        internal ProxyWorkspace(List<Residential> profiles, string selectedId, string stamp) {
            Profiles = profiles ?? new List<Residential>();
            SelectedId = selectedId ?? "";
            Stamp = stamp ?? "";
        }

        internal Residential Active {
            get {
                if (Profiles.Count == 0) return null;
                for (int i = 0; i < Profiles.Count; i++) {
                    if (String.Equals(Profiles[i].Id, SelectedId, StringComparison.Ordinal))
                        return Profiles[i];
                }
                return Profiles[0];
            }
        }
    }

    internal static class ProxyStore {
        static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        internal static ProxyWorkspace DecodeWorkspace(byte[] encrypted) {
            byte[] data = null;
            try {
                string stamp = Residential.Digest(encrypted);
                data = Residential.UnprotectWorkspacePayload(encrypted);
                var map = JsonMap.Read(Utf8.GetString(data));
                if (map == null) throw new InvalidDataException();
                string selectedId = map.Str("selectedId");
                object listObj;
                var list = new List<Residential>();
                if (map.TryGetValue("profiles", out listObj)) {
                    var seq = listObj as System.Collections.IEnumerable;
                    if (seq != null && !(listObj is string)) {
                        foreach (object item in seq) {
                            var dict = item as Dictionary<string, object>;
                            if (dict != null) list.Add(Residential.FromMap(dict, stamp));
                        }
                    }
                }
                if (list.Count > 32) throw new InvalidDataException();
                return new ProxyWorkspace(list, selectedId, stamp);
            } catch (GatewayException) { throw; }
              catch { throw new GatewayException(Residential.Invalid); }
              finally { if (data != null) Array.Clear(data, 0, data.Length); }
        }

        internal static byte[] EncodeWorkspace(ProxyWorkspace ws) {
            if (ws == null || ws.Profiles.Count > 32) throw new GatewayException("代理路线数量超出上限（最多 32 条）。");
            var arr = new List<Dictionary<string, object>>(ws.Profiles.Count);
            for (int i = 0; i < ws.Profiles.Count; i++) arr.Add(ws.Profiles[i].ToMap());
            var payload = new Dictionary<string, object> {
                { "version", 2 },
                { "selectedId", ws.SelectedId ?? "" },
                { "profiles", arr }
            };
            string json = new JavaScriptSerializer { MaxJsonLength = 1048576 }.Serialize(payload);
            byte[] plain = Utf8.GetBytes(json);
            try { return Residential.ProtectWorkspacePayload(plain); }
            finally { Array.Clear(plain, 0, plain.Length); }
        }

        internal static ProxyWorkspace LoadWorkspace(bool allowEmpty = false) {
            string v2 = Residential.ProfilesFileName;
            string v1 = Residential.FileName;
            if (File.Exists(v2)) {
                Residential.VerifyPath(v2);
                byte[] enc;
                using (var f = new FileStream(v2, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete)) {
                    if (f.Length < 32 || f.Length > 262144) throw new GatewayException(Residential.Invalid);
                    enc = new byte[(int)f.Length]; Upstream.Read(f, enc);
                }
                var ws = DecodeWorkspace(enc);
                if (!allowEmpty && ws.Profiles.Count == 0) throw new GatewayException(Residential.Missing);
                return ws;
            }
            if (File.Exists(v1)) {
                Residential.VerifyPath(v1);
                byte[] enc;
                using (var f = new FileStream(v1, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete)) {
                    if (f.Length < 32 || f.Length > 8192) throw new GatewayException(Residential.Invalid);
                    enc = new byte[(int)f.Length]; Upstream.Read(f, enc);
                }
                var legacy = Residential.Decode(enc);
                return new ProxyWorkspace(new List<Residential> { legacy }, legacy.Id, legacy.Stamp);
            }
            if (allowEmpty) return new ProxyWorkspace(new List<Residential>(), "", "");
            throw new GatewayException(Residential.Missing);
        }

        internal static void SaveWorkspace(ProxyWorkspace ws, string expectedStamp) {
            string path = Residential.ProfilesFileName;
            string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            bool created = false;
            try {
                Residential.VerifyPath(path);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                Residential.VerifyPath(path);
                byte[] bytes = EncodeWorkspace(ws);
                var check = DecodeWorkspace(bytes);
                if (check.Profiles.Count != ws.Profiles.Count) throw new GatewayException(Residential.Invalid);
                using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                    created = true;
                    f.Write(bytes, 0, bytes.Length);
                    f.Flush(true);
                }
                if (!String.Equals(expectedStamp ?? "", Residential.CurrentStamp(true), StringComparison.Ordinal))
                    throw new GatewayException(Residential.Changed);
                if (File.Exists(path)) File.Replace(tmp, path, null);
                else File.Move(tmp, path);
                created = false;
                ws.Stamp = check.Stamp;
                for (int i = 0; i < ws.Profiles.Count; i++) ws.Profiles[i].Stamp = check.Stamp;
                if (Residential.CurrentStamp() != ws.Stamp) throw new GatewayException(Residential.Invalid);
            } catch (GatewayException) { throw; }
              catch { throw new GatewayException("无法保存加密配置，请检查当前账户的文件权限。"); }
              finally { if (created) try { File.Delete(tmp); } catch { } }
        }
    }
}
