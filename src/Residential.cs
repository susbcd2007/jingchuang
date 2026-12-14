using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Security.Cryptography;

namespace Jing {
    internal sealed class GatewayException : Exception {
        internal GatewayException(string message) : base(message) { }
    }
    // 网关已完成认证，但明确拒绝某个目标。只拒绝该连接，不通过其他路径重试。
    internal sealed class DestinationRefused : IOException { }

    internal sealed class Residential {
        internal const string Missing = "请先在“住宅代理”中保存 SOCKS5 配置。未配置时不能转发。";
        internal const string Invalid = "住宅代理配置无法读取。请在原 Windows 账户中打开，或重新保存配置。";
        internal const string Changed = "住宅代理配置已变化，请重新确认并启动会话。";
        internal const string AuthError = "住宅代理认证失败。请检查用户名、密码和服务状态。";
        internal const string MethodError = "网关未接受 SOCKS5 用户名密码认证，已拒绝降级。";
        internal const string Broken = "住宅代理握手中断或超时，已停止转发。";
        static readonly byte[] Entropy = Encoding.ASCII.GetBytes("JingChuang.Residential.Public.v1");
        static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        internal readonly string Host;
        internal readonly int Port;
        readonly string user, password;
        internal string Stamp { get; private set; }
        internal static string FileName {
            get {
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                    "JingChuang-Residential", "residential.v1.dpapi");
            }
        }

        internal Residential(string host, int port, string username, string secret) {
            IPAddress address;
            if (!Policy.IsCanonicalPublicIPv4((host ?? "").Trim(), out address))
                throw new GatewayException("住宅网关请填标准公网 IPv4，避免在连接网关前解析域名。");
            Host = address.ToString();
            if (port < 1 || port > 65535) throw new GatewayException("端口须为 1 到 65535 之间的整数。");
            if (!Field(username) || !Field(secret))
                throw new GatewayException("用户名和密码各需 1 到 255 个 UTF-8 字节，不能是空白或包含控制字符。");
            Port = port;
            user = username;
            password = secret;
        }
        static bool Field(string value) {
            if (String.IsNullOrWhiteSpace(value) || value.Length > 255) return false;
            foreach (char ch in value) if (Char.IsControl(ch)) return false;
            return Utf8.GetByteCount(value) <= 255;
        }

        // 未输入的字段仅能在同一网关复用，不把旧密码送往新地址或其他账户。
        internal Residential Updated(string host, int port, string account, string secret) {
            if (!String.Equals(Host, (host ?? "").Trim(), StringComparison.OrdinalIgnoreCase) || Port != port) {
                if (String.IsNullOrEmpty(account) || String.IsNullOrEmpty(secret))
                    throw new GatewayException("更换网关或端口时，请重新填写账号和密码。");
                return new Residential(host, port, account, secret);
            }
            if (String.IsNullOrEmpty(account)) account = user;
            if (String.IsNullOrEmpty(secret)) {
                if (account != user) throw new GatewayException("更换账号时，请同时填写新密码。");
                secret = password;
            }
            return new Residential(host, port, account, secret);
        }
        static void VerifyPath(string name) {
            for (string p = name; p != null; p = Path.GetDirectoryName(p))
                if (Directory.Exists(p) || File.Exists(p)) Paths.NotLink(p);
        }
        // 空文件或截断文件不可用于认证，但仍可由设置窗口比对摘要后完整重填。
        static byte[] ReadFile(bool editing = false) {
            string file = FileName;
            if (!File.Exists(file)) throw new GatewayException(Missing);
            VerifyPath(file);
            using (var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete)) {
                if ((!editing && f.Length < 32) || f.Length > 8192) throw new GatewayException(Invalid);
                byte[] b = new byte[(int)f.Length]; Upstream.Read(f, b); return b;
            }
        }
        static string Digest(byte[] bytes) {
            using (var h = SHA256.Create()) return Convert.ToBase64String(h.ComputeHash(bytes));
        }
        internal static string CurrentStamp(bool editing = false) {
            try { return File.Exists(FileName) ? Digest(ReadFile(editing)) : ""; }
            catch { throw new GatewayException(Invalid); }
        }
        internal static Residential Load() {
            try { return Decode(ReadFile()); }
            catch (GatewayException) { throw; }
            catch { throw new GatewayException(Invalid); }
        }
        internal static Residential Decode(byte[] encrypted) {
            byte[] data = null;
            try {
                data = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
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
            try { return ProtectedData.Protect(data, Entropy, DataProtectionScope.CurrentUser); }
            finally { Array.Clear(data, 0, data.Length); }
        }
        internal void Save(string expected) {
            string path = FileName, tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            bool created = false;
            try {
                VerifyPath(path);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                VerifyPath(path);
                byte[] bytes = Encode();
                var check = Decode(bytes);
                if (check.Host != Host || check.Port != Port || check.user != user || check.password != password)
                    throw new GatewayException(Invalid);
                using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                    created = true;
                    f.Write(bytes, 0, bytes.Length);
                    f.Flush(true);
                }
                if (!String.Equals(expected, CurrentStamp(true), StringComparison.Ordinal)) throw new GatewayException(Changed);
                if (File.Exists(path)) File.Replace(tmp, path, null);
                else File.Move(tmp, path);
                created = false;
                Stamp = check.Stamp;
                if (CurrentStamp() != Stamp) throw new GatewayException(Invalid);
            } catch (GatewayException) { throw; }
              catch { throw new GatewayException("无法保存加密配置，请检查当前账户的文件权限。"); }
              finally { if (created) try { File.Delete(tmp); } catch { } }
        }

        // 只声明 RFC 1929 认证。必须先收到指定网关支持方法 0x02 的响应，才发送凭据。
        internal void Authenticate(Stream stream) {
            var reply = new byte[2];
            stream.Write(new byte[] {5, 1, 2}, 0, 3);
            Upstream.Read(stream, reply);
            if (reply[0] != 5 || reply[1] != 2) throw new GatewayException(MethodError);
            int u = Utf8.GetByteCount(user), p = Utf8.GetByteCount(password);
            byte[] request = new byte[3 + u + p];
            try {
                request[0] = 1; request[1] = (byte)u;
                Utf8.GetBytes(user, 0, user.Length, request, 2);
                request[u+2] = (byte)p;
                Utf8.GetBytes(password, 0, password.Length, request, u + 3);
                stream.Write(request, 0, request.Length);
            } finally { Array.Clear(request, 0, request.Length); }
            Upstream.Read(stream, reply);
            if (reply[0] != 1 || reply[1] != 0) throw new GatewayException(AuthError);
        }
    }
}
