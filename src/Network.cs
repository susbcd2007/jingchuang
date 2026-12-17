using System;
using System.IO;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Text.RegularExpressions;

namespace Jing {
    internal enum RelayAccess {
        Denied = 0,
        BrowserStrict = 1,
        DesktopApp = 2
    }

    internal sealed class ConnectTarget {
        internal readonly string Host;
        internal readonly int Port;
        internal readonly bool IsIp;
        internal ConnectTarget(string host, int port, bool isIp) {
            Host = host;
            Port = port;
            IsIp = isIp;
        }
    }

    internal static class Policy {
        internal static bool IsPublicIPv4(IPAddress ip) {
            if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) return false;
            byte[] b = ip.GetAddressBytes();
            if (b == null || b.Length != 4) return false;
            if (b[0] == 0) return false;                                     // 0.0.0.0/8 当前网络
            if (b[0] == 10) return false;                                    // 10.0.0.0/8 私网
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false;      // 100.64.0.0/10 CGNAT
            if (b[0] == 127) return false;                                   // 127.0.0.0/8 回环
            if (b[0] == 169 && b[1] == 254) return false;                    // 169.254.0.0/16 链路本地
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;       // 172.16.0.0/12 私网
            if (b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2)) return false; // 保留与 TEST-NET-1
            if (b[0] == 192 && b[1] == 88 && b[2] == 99) return false;       // 6to4 中继
            if (b[0] == 192 && b[1] == 168) return false;                    // 192.168.0.0/16 私网
            if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return false;     // 198.18.0.0/15 基准测试 / Fake-IP
            if (b[0] == 198 && b[1] == 51 && b[2] == 100) return false;      // TEST-NET-2
            if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false;       // TEST-NET-3
            if (b[0] >= 224) return false;                                   // 组播与保留/广播段
            return true;
        }

        internal static bool IsCanonicalPublicIPv4(string raw, out IPAddress address) {
            address = null;
            if (String.IsNullOrEmpty(raw) || raw.Length > 15) return false;
            if (!Regex.IsMatch(raw, @"\A\d{1,3}(?:\.\d{1,3}){3}\z")) return false;
            IPAddress parsed;
            if (!IPAddress.TryParse(raw, out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork) return false;
            if (!String.Equals(parsed.ToString(), raw, StringComparison.Ordinal)) return false;
            if (!IsPublicIPv4(parsed)) return false;
            address = parsed;
            return true;
        }

        internal static string Host(string raw) {
            return Host(raw, false);
        }

        internal static string Host(string raw, bool allowPublicIp) {
            if (String.IsNullOrEmpty(raw) || raw.Length > 253) throw new Exception("请使用完整的公网域名。");
            string s = raw.ToLowerInvariant();
            if (allowPublicIp) {
                IPAddress pub;
                if (IsCanonicalPublicIPv4(s, out pub)) return pub.ToString();
            }
            IPAddress ip;
            if (IPAddress.TryParse(s, out ip) ||
                !Regex.IsMatch(s, @"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])\z"))
                throw new Exception(allowPublicIp ? "仅接受公网域名或标准公网 IPv4，拒绝私网、回环及保留地址。" : "仅接受公网域名，不接受 IP、单段主机名或本地地址。");
            foreach (string ending in new[] { ".local", ".localhost", ".localdomain", ".home", ".lan", ".internal", ".corp", ".home.arpa", ".onion", ".invalid", ".test", ".example", ".arpa" })
                if (s.EndsWith(ending, StringComparison.Ordinal)) throw new Exception("不允许本地或保留域名。");
            return s;
        }

        internal static string Url(string input) {
            string s = (input ?? "").Trim();
            if (s.Length == 0 || s.Length > 2048 || Regex.IsMatch(s, @"[\s\\\p{C}""<>]"))
                throw new Exception("请填写有效网址，不要包含空格、引号或控制字符。");
            if (!s.Contains("://")) s = "https://" + s;
            Uri u;
            if (!Uri.TryCreate(s, UriKind.Absolute, out u) || u.Scheme != "https" || u.Port != 443 || u.UserInfo != "" || u.HostNameType != UriHostNameType.Dns ||
                s.Substring(8).Split('/', '?', '#')[0].Contains("@"))
                throw new Exception("仅支持 HTTPS 的 443 端口，请勿输入 IP、账号或密码。");
            string host = Host(u.IdnHost, false);
            return "https://" + host + u.PathAndQuery + u.Fragment;
        }

        internal static ConnectTarget ParseConnect(string header, bool allowAllPorts, bool allowPublicIp) {
            if (String.IsNullOrEmpty(header) || header.Length > 8192 || !header.EndsWith("\r\n\r\n", StringComparison.Ordinal))
                throw new Exception();
            Match m = Regex.Match(header, @"\ACONNECT ([a-zA-Z0-9.-]{1,253}):(\d{1,5}) HTTP/1\.[01]\r\n");
            if (!m.Success) throw new Exception();
            int port;
            if (!int.TryParse(m.Groups[2].Value, out port) || port < 1 || port > 65535) throw new Exception();
            if (!allowAllPorts && port != 443) throw new Exception();
            string host = Host(m.Groups[1].Value, allowPublicIp);
            IPAddress ip;
            return new ConnectTarget(host, port, IsCanonicalPublicIPv4(host, out ip));
        }

        internal static string Target(string header) {
            return ParseConnect(header, false, false).Host;
        }

        internal static ConnectTarget ParseHttpProxyRequest(string header, out string rewrittenHeader) {
            rewrittenHeader = null;
            if (String.IsNullOrEmpty(header) || header.Length > 8192 || !header.EndsWith("\r\n\r\n", StringComparison.Ordinal))
                throw new Exception();
            int firstEnd = header.IndexOf("\r\n", StringComparison.Ordinal);
            if (firstEnd < 12) throw new Exception();
            string reqLine = header.Substring(0, firstEnd);
            Match m = Regex.Match(reqLine, @"\A(GET|POST|HEAD|PUT|DELETE|PATCH|OPTIONS) (http://[^\s]+) (HTTP/1\.[01])\z");
            if (!m.Success) throw new Exception();
            Uri u;
            if (!Uri.TryCreate(m.Groups[2].Value, UriKind.Absolute, out u) || u.Scheme != "http" || u.UserInfo != "" || u.Port < 1 || u.Port > 65535)
                throw new Exception();
            string host = Host(u.IdnHost, true);
            IPAddress ip;
            bool isIp = IsCanonicalPublicIPv4(host, out ip);
            string path = String.IsNullOrEmpty(u.PathAndQuery) ? "/" : u.PathAndQuery;
            var sb = new StringBuilder();
            sb.Append(m.Groups[1].Value).Append(' ').Append(path).Append(' ').Append(m.Groups[3].Value).Append("\r\n");
            string rest = header.Substring(firstEnd + 2);
            string[] lines = rest.Split(new[] { "\r\n" }, StringSplitOptions.None);
            for (int i = 0; i < lines.Length; i++) {
                string line = lines[i];
                if (line.Length == 0) break;
                if (line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase)) continue;
                sb.Append(line).Append("\r\n");
            }
            sb.Append("\r\n");
            rewrittenHeader = sb.ToString();
            return new ConnectTarget(host, u.Port, isIp);
        }
    }

    // 仅检查本机 IPv4 回环 TCP 端点的进程归属，不记录远端连接或用户访问记录。
    internal static class TcpOwner {
        [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int type, uint reserved);
        static int Port(int n) { return ((n & 255) << 8) | ((n >> 8) & 255); }
        internal static int Find(int local, int remote) {
            int bytes = 0;
            for (int attempt = 0; attempt < 4; attempt++) {
                IntPtr p = IntPtr.Zero;
                try {
                    if (bytes > 0 && bytes < 67108864) p = Marshal.AllocHGlobal(bytes);
                    else if (bytes != 0) break;
                    uint rc = GetExtendedTcpTable(p, ref bytes, false, 2, 5, 0);
                    if (rc == 122) { bytes += 4096; continue; }
                    if (rc != 0 || p == IntPtr.Zero) break;
                    int count = Marshal.ReadInt32(p);
                    if (count < 0 || count > (bytes - 4) / 24) break;
                    for (int i = 0; i < count; i++) {
                        int o = 4 + i * 24;
                        if (Marshal.ReadInt32(p, o) != (remote == 0 ? 2 : 5) ||
                           Marshal.ReadInt32(p, o + 4) != 0x0100007f || Port(Marshal.ReadInt32(p, o + 8)) != local ||
                           (remote != 0 && (Marshal.ReadInt32(p, o + 12) != 0x0100007f || Port(Marshal.ReadInt32(p, o + 16)) != remote))) continue;
                        return Marshal.ReadInt32(p, o + 20);
                    }
                    return -1;
                } finally { if (p != IntPtr.Zero) Marshal.FreeHGlobal(p); }
            }
            return -1;
        }
    }

    internal sealed class Upstream {
        PhysicalPath physical;
        string resolvedGatewayIp;
        internal string Label {
            get {
                var h = TryPeekHome();
                return h != null ? h.RouteLabel : "代理直连";
            }
        }
        internal string RouteName {
            get {
                var h = TryPeekHome();
                return h != null ? h.Name : "";
            }
        }
        internal ProxyKind Kind {
            get {
                var h = TryPeekHome();
                return h != null ? h.Kind : ProxyKind.ResidentialSocks5;
            }
        }
        internal UdpMode EffectiveUdpMode {
            get {
                var h = TryPeekHome();
                return h != null ? h.EffectiveUdpMode : UdpMode.BlockAll;
            }
        }
        internal string Display {
            get {
                var h = TryPeekHome();
                string routeText = h != null ? (h.Name + " (" + h.KindBadge + ")") : "代理专线";
                return physical != null ? (physical.Label + "  →  " + routeText) : routeText;
            }
        }
        Residential TryPeekHome() {
            lock (profileLock) return home;
        }
#if CHECKS
        internal int DirectConnections;
        internal int MockPort, MockPid;
        internal Upstream() { }
        internal void SimulateAdapterLoss() {
            physical = null;
        }
        internal static Upstream MockChoice() {
            return new Upstream { stamp = "preview", residentialStamp = "sample", home = new Residential("9.9.9.9", 7801, "preview-user", "preview-pass") };
        }
#else
        private Upstream() { }
#endif
        string stamp, residentialStamp;
        readonly object profileLock = new object();
        Residential home;
        readonly SecureDns dns = new SecureDns();
        internal bool HasHome { get { return !String.IsNullOrEmpty(residentialStamp); } }
        internal bool ReadyForLaunch { get { return HasHome; } }
        internal string Key { get { return stamp + "-" + residentialStamp; } }
        internal int DnsQueries { get { return dns.Completed; } }
#if CHECKS
        internal void UseLoopbackFixture(Residential fixture, Func<byte[], byte[]> answer) {
            if (stamp != null || MockPid != Process.GetCurrentProcess().Id) throw new InvalidOperationException();
            home = fixture;
            resolvedGatewayIp = fixture != null ? fixture.Host : null;
            dns.Fixture = answer;
        }
#endif
        internal Residential Home() {
            lock (profileLock) {
                if (home != null) return home;
                if (!HasHome) throw new GatewayException(Residential.Missing);
                var candidate = Residential.Load();
                if (candidate.Stamp != residentialStamp) throw new GatewayException(Residential.Changed);
                home = candidate;
                return home;
            }
        }
        internal string GatewayIPv4() {
            var h = Home();
            lock (profileLock) {
                if (!String.IsNullOrEmpty(resolvedGatewayIp)) return resolvedGatewayIp;
                resolvedGatewayIp = h.ResolveGatewayIPv4();
                return resolvedGatewayIp;
            }
        }
        internal static Upstream Inspect() {
            var path = PhysicalPath.Find();
            string rStamp = Residential.CurrentStamp();
            Residential loaded = null;
            if (!String.IsNullOrEmpty(rStamp)) {
                try { loaded = Residential.Load(); }
                catch { rStamp = ""; }
            }
            return new Upstream { physical = path, stamp = path.Stamp, residentialStamp = rStamp, home = loaded };
        }
        internal void VerifyConfig() {
            if (stamp != null && Residential.CurrentStamp() != residentialStamp) throw new GatewayException(Residential.Changed);
            if (physical == null || physical.Stamp != stamp) throw new GatewayException(PhysicalPath.Changed);
            physical.Check(GatewayIPv4());
        }
        internal static Upstream Detect() {
            var c = Inspect();
            c.VerifyConfig();
            return c;
        }
        // 直连复查只比较配置摘要、实时网卡和已确认路径，无需每秒重复解密凭据。
        internal void Recheck() {
            RequireSame(Inspect());
            VerifyConfig();
        }
        internal void RequireSame(Upstream other) {
            if (other == null || Key != other.Key)
                throw new GatewayException("网卡或代理路线配置已变化，请重新确认路线。");
        }
        internal static void Read(Stream s, byte[] data) {
            int off = 0;
            while (off < data.Length) {
                int n = s.Read(data, off, data.Length - off);
                if (n == 0) throw new IOException();
                off += n;
            }
        }
        // 诊断和受控应用共用同一条路线。DNS 端点使用数字地址，避免解析器自举和系统回退。
        internal string ResolvePublicIPv4(string host, CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            Home();
            return dns.Resolve(host, t => OpenAddress(SecureDns.Server, 443, t), cancel);
        }
        internal TcpClient OpenDirectControl(CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            var gateway = Home();
            string gwIp = GatewayIPv4();
            VerifyConfig();
            var client = physical.Connect(gwIp, gateway.Port, cancel);
            try {
                VerifyConfig();
                physical.VerifyConnection(client, gwIp, gateway.Port);
#if CHECKS
                Interlocked.Increment(ref DirectConnections);
#endif
                return client;
            } catch {
                client.Close();
                throw;
            }
        }
        internal Socket OpenDirectUdp(IPAddress relayIp, CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            string gwIp = GatewayIPv4();
            VerifyConfig();
            var udp = physical.OpenUdp(gwIp, relayIp, cancel);
#if CHECKS
            Interlocked.Increment(ref DirectConnections);
#endif
            return udp;
        }
        internal TcpClient OpenTunnel(ConnectTarget target, CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            Home();
            string address = target.IsIp ? target.Host :
                dns.Resolve(target.Host, t => OpenAddress(SecureDns.Server, 443, t), cancel);
            return OpenAddress(address, target.Port, cancel);
        }
        TcpClient OpenAddress(string address, int port, CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            Residential gateway = Home();
            string gwIp = null;
            IPAddress checkedAddress;
            if (!Policy.IsCanonicalPublicIPv4(address, out checkedAddress) || port < 1 || port > 65535)
                throw new DestinationRefused();
            TcpClient client;
#if CHECKS
            bool loopbackMock = MockPort > 0;
            if (loopbackMock) {
                if (gateway.Host == address && gateway.Port == port) throw new DestinationRefused();
                client = new TcpClient(AddressFamily.InterNetwork);
                try {
                    client.ReceiveTimeout = 2500; client.SendTimeout = 2500;
                    if (!client.ConnectAsync(IPAddress.Loopback, MockPort).Wait(2000, cancel)) throw new IOException();
                    int local = ((IPEndPoint)client.Client.LocalEndPoint).Port;
                    if (TcpOwner.Find(MockPort, local) != MockPid) throw new IOException();
                } catch { client.Close(); throw new GatewayException(Residential.Broken); }
            } else {
                gwIp = GatewayIPv4();
                if (gwIp == address && gateway.Port == port) throw new DestinationRefused();
                VerifyConfig();
                client = physical.Connect(gwIp, gateway.Port, cancel);
            }
#else
            gwIp = GatewayIPv4();
            if (gwIp == address && gateway.Port == port) throw new DestinationRefused();
            VerifyConfig();
            client = physical.Connect(gwIp, gateway.Port, cancel);
#endif
            try {
                using (cancel.Register(client.Close))
                using (var timeout = new Timer(_ => { try { client.Close(); } catch { } }, null, 12500, Timeout.Infinite)) {
                    cancel.ThrowIfCancellationRequested();
                    client.ReceiveTimeout = 6200;
                    client.SendTimeout = 4500;
                    var stream = client.GetStream();
#if CHECKS
                    if (!loopbackMock) {
                        // 发送认证前再次确认套接字、路由和加密资料没有变化。
                        VerifyConfig();
                        physical.VerifyConnection(client, gwIp, gateway.Port);
                        Interlocked.Increment(ref DirectConnections);
                    }
#else
                    // 发送认证前再次确认套接字、路由和加密资料没有变化。
                    VerifyConfig();
                    physical.VerifyConnection(client, gwIp, gateway.Port);
#endif
                    cancel.ThrowIfCancellationRequested();
                    if (gateway.Kind == ProxyKind.HttpConnect) {
                        gateway.ConnectHttpTunnel(stream, address, port);
                    } else {
                        gateway.Authenticate(stream);
                        cancel.ThrowIfCancellationRequested();
                        Request(stream, address, port);
                    }
#if CHECKS
                    if (!loopbackMock) physical.VerifyConnection(client, gwIp, gateway.Port);
#else
                    physical.VerifyConnection(client, gwIp, gateway.Port);
#endif
                    cancel.ThrowIfCancellationRequested();
                }
                return client;
            } catch (GatewayException) { client.Close(); throw; }
              catch (DestinationRefused) { client.Close(); throw; }
              catch {
                  client.Close();
                  cancel.ThrowIfCancellationRequested();
                  throw new GatewayException(Residential.Broken);
              }
        }
        // 上游 CONNECT 只允许 ATYP=1，任何路径均不能把域名交给网关代查。
        static void Request(Stream stream, string host, int port) {
            IPAddress ip;
            if (port < 1 || port > 65535 || !Policy.IsCanonicalPublicIPv4(host, out ip))
                throw new DestinationRefused();
            var msg = new byte[] { 5, 1, 0, 1, 0, 0, 0, 0, (byte)(port >> 8), (byte)(port & 255) };
            ip.GetAddressBytes().CopyTo(msg, 4);
            stream.Write(msg, 0, msg.Length);
            byte[] a = new byte[4]; Read(stream, a);
            if (a[0] != 5 || a[1] > 8 || a[2] != 0) throw new IOException();
            int len = a[3] == 1 ? 4 : a[3] == 4 ? 16 : a[3] == 3 ? stream.ReadByte() : 0;
            if (len <= 0) throw new IOException();
            Read(stream, new byte[len + 2]);
            if (a[1] != 0) throw new DestinationRefused();
        }
    }

    // 仅为受控作业中转，禁止私网、回环、IPv6 和 UDP。域名统一通过所选路线使用 DoH。
    internal sealed class Relay : IDisposable {
        readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
        readonly HashSet<TcpClient> clients = new HashSet<TcpClient>();
        readonly Upstream core;
        readonly CancellationTokenSource pending = new CancellationTokenSource();
        internal Func<int, bool> InJob { get; set; }
        internal Func<int, RelayAccess> Access { get; set; }
        internal Action<int> OnTunnel { get; set; }
        internal Func<bool> RouteValid { get; set; }
        internal Action<string> OnFault { get; set; }
        // 拒绝新连接并立即断开双向流，不能等到窗口清理或下一轮定时器。
        void StopListening() {
            stopping = true;
            try { listener.Stop(); } catch (SocketException) { }
        }
        void BreakRoute(string reason) {
            bool fire = false;
            lock (clients) {
                if (!broken && !disposed) { broken = true; fire = true; }
            }
            Fault = true;
            Dispose();
            if (fire) {
                var fault = OnFault;
                if (fault != null) fault(reason);
            }
        }
        bool CanForward() {
            if (stopping || Fault) return false;
            var valid = RouteValid;
            if (valid == null || valid()) return true;
            BreakRoute("出口核验已过期或中止，已切断中转。");
            return false;
        }
        volatile bool stopping, broken, disposed;
        internal volatile bool Fault;
        internal int Opened;
        internal int Port { get; private set; }
        internal Relay(Upstream core) {
            this.core = core; listener.ExclusiveAddressUse = true; listener.Start(128);
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task.Run((Action)Accept);
        }
        void Accept() {
            while (!stopping) {
                TcpClient c;
                try { c = listener.AcceptTcpClient(); } catch { if (!stopping) BreakRoute("本机中转监听已中断。"); return; }
                lock (clients) {
                    if (stopping || clients.Count >= 1024) { c.Close(); continue; }
                    clients.Add(c);
                }
                Task.Run(() => Handle(c));
            }
        }
        RelayAccess ResolveAccess(int pid) {
            if (pid <= 0) return RelayAccess.Denied;
            var fn = Access;
            if (fn != null) return fn(pid);
            var check = InJob;
            if (check != null && check(pid)) return RelayAccess.BrowserStrict;
            return RelayAccess.Denied;
        }
        static void ReplyHttp(Stream s, string status) {
            byte[] b = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + "\r\n\r\n");
            s.Write(b, 0, b.Length);
        }
        static void ReplySocks(Stream s, byte rep) {
            byte[] b = new byte[] { 5, rep, 0, 1, 0, 0, 0, 0, 0, 0 };
            s.Write(b, 0, b.Length);
        }
        static string ReadHttpHeader(Stream s, int firstByte) {
            if (firstByte < 32 || firstByte > 126) throw new IOException();
            var data = new StringBuilder();
            data.Append((char)firstByte);
            for (int i = 1; i < 8192; i++) {
                int b = s.ReadByte();
                if (b < 0 || b > 126 || (b < 32 && b != 9 && b != 13 && b != 10)) throw new IOException();
                data.Append((char)b);
                if (b == 10 && i >= 3 && data[i - 1] == 13 && data[i - 2] == 10 && data[i - 3] == 13)
                    return data.ToString();
            }
            throw new IOException();
        }
        static ConnectTarget ReadSocksRequest(Stream s, bool allowAllPorts, out byte errorCode) {
            errorCode = 0;
            int nMethods = s.ReadByte();
            if (nMethods < 1 || nMethods > 255) { errorCode = 1; return null; }
            byte[] methods = new byte[nMethods];
            Upstream.Read(s, methods);
            bool hasNoAuth = false;
            for (int i = 0; i < methods.Length; i++) if (methods[i] == 0) { hasNoAuth = true; break; }
            if (!hasNoAuth) {
                s.Write(new byte[] { 5, 0xFF }, 0, 2);
                errorCode = 0xFF;
                return null;
            }
            s.Write(new byte[] { 5, 0 }, 0, 2);
            byte[] head = new byte[4];
            Upstream.Read(s, head);
            if (head[0] != 5 || head[2] != 0) { errorCode = 1; return null; }
            if (head[1] != 1) { errorCode = 7; return null; } // 仅允许 TCP CONNECT，禁止 BIND 与 UDP ASSOCIATE
            string host;
            bool isIp;
            if (head[3] == 1) {
                byte[] addr = new byte[4];
                Upstream.Read(s, addr);
                var ip = new IPAddress(addr);
                if (!Policy.IsPublicIPv4(ip)) { errorCode = 2; return null; }
                host = ip.ToString();
                isIp = true;
            } else if (head[3] == 3) {
                int len = s.ReadByte();
                if (len < 1 || len > 253) { errorCode = 1; return null; }
                byte[] name = new byte[len];
                Upstream.Read(s, name);
                try { host = Policy.Host(Encoding.ASCII.GetString(name), false); }
                catch { errorCode = 2; return null; }
                isIp = false;
            } else {
                errorCode = 8; // 禁止 IPv6 与未知地址类型
                return null;
            }
            byte[] portBytes = new byte[2];
            Upstream.Read(s, portBytes);
            int port = (portBytes[0] << 8) | portBytes[1];
            if (port < 1 || port > 65535 || (!allowAllPorts && port != 443)) {
                errorCode = 2;
                return null;
            }
            return new ConnectTarget(host, port, isIp);
        }
        async Task Handle(TcpClient c) {
            TcpClient up = null;
            try {
                c.ReceiveTimeout = 6000; c.SendTimeout = 5000;
                var s = c.GetStream();
                int remote = ((IPEndPoint)c.Client.RemoteEndPoint).Port;
                int pid = TcpOwner.Find(remote, Port);
                RelayAccess access = ResolveAccess(pid);
                if (access == RelayAccess.Denied) {
                    ReplyHttp(s, "403 Forbidden");
                    return;
                }
                int first = s.ReadByte();
                if (first < 0) return;

                bool isSocks = (first == 5);
                ConnectTarget target;
                string forwardHttp = null;

                if (isSocks) {
                    byte err;
                    target = ReadSocksRequest(s, access == RelayAccess.DesktopApp, out err);
                    if (target == null) {
                        if (err != 0xFF && err != 0) ReplySocks(s, err);
                        return;
                    }
                } else {
                    string header;
                    try { header = ReadHttpHeader(s, first); }
                    catch { ReplyHttp(s, "403 Forbidden"); return; }
                    if (header.StartsWith("CONNECT ", StringComparison.Ordinal)) {
                        try { target = Policy.ParseConnect(header, access == RelayAccess.DesktopApp, true); }
                        catch { ReplyHttp(s, "403 Forbidden"); return; }
                    } else if (access == RelayAccess.DesktopApp) {
                        try { target = Policy.ParseHttpProxyRequest(header, out forwardHttp); }
                        catch { ReplyHttp(s, "403 Forbidden"); return; }
                    } else {
                        ReplyHttp(s, "403 Forbidden");
                        return;
                    }
                }

                if (!CanForward() || ResolveAccess(pid) != access) return;
                try { up = core.OpenTunnel(target, pending.Token); }
                catch (OperationCanceledException) { return; }
                catch (ResolutionDenied) {
                    if (isSocks) ReplySocks(s, 4); else ReplyHttp(s, "502 Bad Gateway");
                    return;
                }
                catch (DestinationRefused) {
                    if (isSocks) ReplySocks(s, 4); else ReplyHttp(s, "502 Bad Gateway");
                    return;
                }
                catch (Exception ex) {
                    Fault = true;
                    StopListening();
                    var reason = ex is GatewayException ? ex.Message : "所选住宅路线不可用，已停止转发。";
                    try { if (isSocks) ReplySocks(s, 1); else ReplyHttp(s, "502 Bad Gateway"); }
                    finally { BreakRoute(reason); }
                    return;
                }
                lock (clients) { if (stopping) return; clients.Add(up); }
                if (!CanForward() || ResolveAccess(pid) != access) return;
                var t = up.GetStream();

                // 隧道建立后取消短超时，保障长连接/流式 API 稳定不断开。
                c.ReceiveTimeout = 0; c.SendTimeout = 0;
                up.ReceiveTimeout = 0; up.SendTimeout = 0;

                if (isSocks) {
                    ReplySocks(s, 0);
                } else if (forwardHttp != null) {
                    byte[] reqBytes = Encoding.ASCII.GetBytes(forwardHttp);
                    t.Write(reqBytes, 0, reqBytes.Length);
                } else {
                    ReplyHttp(s, "200 Connection Established");
                }

                Interlocked.Increment(ref Opened);
                var notify = OnTunnel;
                if (notify != null) notify(pid);

                Task a = Pump(s, t), b = Pump(t, s);
                await Task.WhenAny(a, b).ConfigureAwait(false);
            } catch { }
            finally {
                c.Close(); if (up != null) up.Close();
                lock (clients) { clients.Remove(c); if (up != null) clients.Remove(up); }
            }
        }
        static async Task Pump(Stream a, Stream b) {
            try { await a.CopyToAsync(b, 32768).ConfigureAwait(false); } catch { }
        }
        public void Dispose() {
            lock (clients) {
                if (disposed) return;
                disposed = true;
                stopping = true;
                pending.Cancel();
                try { listener.Stop(); } catch (SocketException) { }
                foreach (var c in clients) c.Close();
                clients.Clear();
            }
        }
    }
}
