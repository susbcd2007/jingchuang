using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Jing {
    internal enum UdpMode {
        BlockAll = 0,
        ResidentialStun = 1
    }

    internal sealed class StunEndpoint {
        internal readonly string Host;
        internal readonly int Port;
        internal readonly IPAddress LoopbackIp;
        internal readonly uint LoopbackUInt32;

        internal StunEndpoint(string host, int port, byte slot) {
            Host = Policy.Host(host, false);
            if (port != 3478 && port != 19302) throw new ArgumentOutOfRangeException("port");
            if (slot < 1 || slot > 32) throw new ArgumentOutOfRangeException("slot");
            Port = port;
            LoopbackIp = new IPAddress(new byte[] { 127, 18, 0, slot });
            LoopbackUInt32 = 0x7F120000u | slot;
        }
    }

    // 仅收录主流公网 STUN 服务器并映射到专用回环段 127.18.0.1..N（端口限于 3478 / 19302）。
    // WFP 规则按同一精确地址区间与端口收口，任何未收录域名或外部 IP 字面量仍由内核阻断。
    internal static class StunCatalog {
        internal const uint BaseAddress = 0x7F120001u;
        internal static readonly StunEndpoint[] Default = new[] {
            new StunEndpoint("stun.l.google.com", 19302, 1),
            new StunEndpoint("stun.cloudflare.com", 3478, 2),
            new StunEndpoint("stun1.l.google.com", 19302, 3),
            new StunEndpoint("stun2.l.google.com", 19302, 4),
            new StunEndpoint("stun3.l.google.com", 19302, 5),
            new StunEndpoint("stun4.l.google.com", 19302, 6),
            new StunEndpoint("global.stun.twilio.com", 3478, 7),
            new StunEndpoint("stun.qq.com", 3478, 8),
            new StunEndpoint("stun.bilibili.com", 3478, 9),
            new StunEndpoint("stun.miwifi.com", 3478, 10),
            new StunEndpoint("stun.stunprotocol.org", 3478, 11),
            new StunEndpoint("stun.voip.blackberry.com", 3478, 12)
        };

        internal static int SlotCount { get { return Default.Length; } }

        // Chromium WebRTC P2PSocketManager 查询 STUN 域名时会附带末尾点（如 stun.l.google.com.），
        // 因此同时精确映射带点与不带点两种形式；最后用 MAP * ~NOTFOUND 兜底阻断全部其他域名。
        internal static string HostResolverRules() {
            var sb = new StringBuilder();
            for (int i = 0; i < Default.Length; i++) {
                StunEndpoint e = Default[i];
                sb.Append("MAP ").Append(e.Host).Append(". ").Append(e.LoopbackIp).Append(", ");
                sb.Append("MAP ").Append(e.Host).Append(' ').Append(e.LoopbackIp).Append(", ");
            }
            sb.Append("MAP * ~NOTFOUND, EXCLUDE 127.0.0.1");
            return sb.ToString();
        }
    }

    // 仅检查本机 IPv4 UDP 套接字的进程归属（UDP_TABLE_OWNER_PID），防止非隔离进程借用回环 STUN 中转。
    internal static class UdpOwner {
        [DllImport("iphlpapi.dll")]
        static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int af, int type, uint reserved);

        static int Port(int n) { return ((n & 255) << 8) | ((n >> 8) & 255); }

        internal static int Find(IPAddress localAddress, int localPort) {
            if (localAddress == null || localAddress.AddressFamily != AddressFamily.InterNetwork || localPort < 1 || localPort > 65535)
                return -1;
            uint targetAddr = BitConverter.ToUInt32(localAddress.GetAddressBytes(), 0);
            int bytes = 0;
            for (int attempt = 0; attempt < 4; attempt++) {
                IntPtr p = IntPtr.Zero;
                try {
                    if (bytes > 0 && bytes < 67108864) p = Marshal.AllocHGlobal(bytes);
                    else if (bytes != 0) break;
                    uint rc = GetExtendedUdpTable(p, ref bytes, false, 2, 1, 0);
                    if (rc == 122) { bytes += 4096; continue; }
                    if (rc != 0 || p == IntPtr.Zero) break;
                    int count = Marshal.ReadInt32(p);
                    if (count < 0 || count > (bytes - 4) / 12) break;
                    int wildcardPid = -1;
                    for (int i = 0; i < count; i++) {
                        int o = 4 + i * 12;
                        uint addr = unchecked((uint)Marshal.ReadInt32(p, o));
                        int port = Port(Marshal.ReadInt32(p, o + 4));
                        if (port != localPort) continue;
                        int pid = Marshal.ReadInt32(p, o + 8);
                        if (addr == targetAddr) return pid;
                        if (addr == 0u && wildcardPid < 0) wildcardPid = pid;
                    }
                    return wildcardPid;
                } finally {
                    if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
                }
            }
            return -1;
        }
    }

    // RFC 5389 STUN Binding 请求校验与响应解析。不伪造响应，仅校验报文格式并提取公网 IPv4 映射地址。
    internal static class StunCodec {
        internal const int MaxPacketSize = 1280;

        internal static byte[] BuildBindingRequest(out string txKey) {
            byte[] txId = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(txId);
            byte[] msg = new byte[20];
            msg[0] = 0x00; msg[1] = 0x01; // Binding Request
            msg[2] = 0x00; msg[3] = 0x00; // Length 0
            msg[4] = 0x21; msg[5] = 0x12; msg[6] = 0xA4; msg[7] = 0x42;
            Array.Copy(txId, 0, msg, 8, 12);
            txKey = KeyOf(txId, 0);
            return msg;
        }

        internal static string KeyOf(byte[] data, int offset) {
            var sb = new StringBuilder(24);
            for (int i = 0; i < 12; i++) sb.Append(data[offset + i].ToString("X2"));
            return sb.ToString();
        }

        static bool HasCookie(byte[] data, int offset) {
            return data[offset + 4] == 0x21 && data[offset + 5] == 0x12 &&
                   data[offset + 6] == 0xA4 && data[offset + 7] == 0x42;
        }

        internal static bool IsValidBindingRequest(byte[] data, int offset, int length, out string txKey) {
            txKey = null;
            if (data == null || offset < 0 || length < 20 || length > MaxPacketSize || offset + length > data.Length)
                return false;
            if (data[offset] != 0x00 || data[offset + 1] != 0x01) return false;
            int bodyLen = (data[offset + 2] << 8) | data[offset + 3];
            if (bodyLen != length - 20 || (bodyLen & 3) != 0) return false;
            if (!HasCookie(data, offset)) return false;
            txKey = KeyOf(data, offset + 8);
            return true;
        }

        internal static bool TryParseBindingSuccess(byte[] data, int offset, int length, out string txKey, out IPAddress mappedIp, out int mappedPort) {
            txKey = null; mappedIp = null; mappedPort = 0;
            if (data == null || offset < 0 || length < 20 || length > MaxPacketSize || offset + length > data.Length)
                return false;
            if (data[offset] != 0x01 || data[offset + 1] != 0x01) return false; // Binding Success Response
            int bodyLen = (data[offset + 2] << 8) | data[offset + 3];
            if ((bodyLen & 3) != 0 || 20 + bodyLen > length) return false;
            if (!HasCookie(data, offset)) return false;
            txKey = KeyOf(data, offset + 8);

            IPAddress fallbackIp = null;
            int fallbackPort = 0;
            int pos = offset + 20;
            int end = offset + 20 + bodyLen;
            while (pos + 4 <= end) {
                int attrType = (data[pos] << 8) | data[pos + 1];
                int attrLen = (data[pos + 2] << 8) | data[pos + 3];
                pos += 4;
                if (pos + attrLen > end) return false;
                if (attrType == 0x0020 && attrLen == 8 && data[pos + 1] == 0x01) { // XOR-MAPPED-ADDRESS IPv4
                    int port = ((data[pos + 2] << 8) | data[pos + 3]) ^ 0x2112;
                    byte[] ip = new byte[] {
                        (byte)(data[pos + 4] ^ 0x21),
                        (byte)(data[pos + 5] ^ 0x12),
                        (byte)(data[pos + 6] ^ 0xA4),
                        (byte)(data[pos + 7] ^ 0x42)
                    };
                    var candidate = new IPAddress(ip);
                    if (port >= 1 && port <= 65535 && Policy.IsPublicIPv4(candidate)) {
                        mappedIp = candidate;
                        mappedPort = port;
                        return true;
                    }
                    return false;
                }
                if (attrType == 0x0001 && attrLen == 8 && data[pos + 1] == 0x01 && fallbackIp == null) { // MAPPED-ADDRESS IPv4
                    int port = (data[pos + 2] << 8) | data[pos + 3];
                    byte[] ip = new byte[] { data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7] };
                    var candidate = new IPAddress(ip);
                    if (port >= 1 && port <= 65535 && Policy.IsPublicIPv4(candidate)) {
                        fallbackIp = candidate;
                        fallbackPort = port;
                    }
                }
                pos += attrLen;
                int pad = (4 - (attrLen & 3)) & 3;
                if (pos + pad > end) return false;
                pos += pad;
            }
            if (fallbackIp != null) {
                mappedIp = fallbackIp;
                mappedPort = fallbackPort;
                return true;
            }
            return false;
        }
    }

    // RFC 1928 SOCKS5 UDP 封装（仅允许 IPv4 ATYP=1、非分片 FRAG=0）。
    internal static class Socks5Udp {
        internal static byte[] Wrap(IPAddress targetIp, int targetPort, byte[] payload, int offset, int length) {
            if (targetIp == null || targetIp.AddressFamily != AddressFamily.InterNetwork ||
                targetPort < 1 || targetPort > 65535 || payload == null || offset < 0 || length < 1 || offset + length > payload.Length)
                throw new ArgumentException();
            byte[] packet = new byte[10 + length];
            packet[3] = 1; // ATYP = IPv4
            targetIp.GetAddressBytes().CopyTo(packet, 4);
            packet[8] = (byte)(targetPort >> 8);
            packet[9] = (byte)(targetPort & 0xFF);
            Buffer.BlockCopy(payload, offset, packet, 10, length);
            return packet;
        }

        internal static bool TryUnwrap(byte[] packet, int length, out IPAddress sourceIp, out int sourcePort, out int payloadOffset, out int payloadLength) {
            sourceIp = null; sourcePort = 0; payloadOffset = 0; payloadLength = 0;
            if (packet == null || length < 11 || length > packet.Length) return false;
            if (packet[0] != 0 || packet[1] != 0 || packet[2] != 0 || packet[3] != 1) return false;
            var ip = new IPAddress(new byte[] { packet[4], packet[5], packet[6], packet[7] });
            int port = (packet[8] << 8) | packet[9];
            if (port < 1 || port > 65535) return false;
            sourceIp = ip;
            sourcePort = port;
            payloadOffset = 10;
            payloadLength = length - 10;
            return true;
        }

        internal static void DisableConnReset(Socket udp) {
            try {
                // SIO_UDP_CONNRESET = 0x9800000C，避免远端返回 ICMP Port Unreachable 导致共享 UDP 接收循环中断。
                udp.IOControl(-1744830452, new byte[] { 0 }, null);
            } catch { }
        }
    }

    // 受控住宅 UDP 中转：管理物理网卡上的 RFC 1928 UDP ASSOCIATE 与 127.18.0.1..N 回环 STUN 监听器。
    internal sealed class StunUdpRelay : IDisposable {
        internal const string Unsupported = "住宅 SOCKS5 网关不支持 UDP ASSOCIATE，无法开启住宅 UDP。请改用“拦截 UDP”或更换支持 UDP 的住宅代理。";
        internal const string Mismatch = "检测到公网 UDP 出口与 TCP 住宅出口不一致，已阻止 UDP 并停止会话。";
        internal const string ControlClosed = "住宅 SOCKS5 UDP 控制连接已断开，已停止会话。";
        internal const string PortBusy = "本机 STUN 回环端口（3478/19302）被其他程序占用，无法开启住宅 UDP。请关闭占用程序或改用“拦截 UDP”。";

        sealed class PendingTx {
            internal Socket LocalSocket;
            internal IPEndPoint Client;
            internal IPAddress TargetIp;
            internal int TargetPort;
            internal int CreatedTick;
            internal bool IsProbe;
            internal TaskCompletionSource<IPAddress> ProbeTcs;
        }

        readonly Upstream core;
        readonly StunEndpoint[] endpoints;
        readonly List<Socket> localSockets = new List<Socket>();
        readonly ConcurrentDictionary<string, PendingTx> pending = new ConcurrentDictionary<string, PendingTx>(StringComparer.Ordinal);
        readonly SemaphoreSlim resolveSlots = new SemaphoreSlim(6, 6);
        readonly CancellationTokenSource stop = new CancellationTokenSource();
        readonly object sync = new object();
        TcpClient controlTcp;
        Socket upstreamUdp;
        IPEndPoint relayEndPoint;
        volatile bool stopping;
        internal volatile bool Fault;
        internal int ForwardedRequests;
        internal int VerifiedReplies;

        internal Func<int, RelayAccess> Access { get; set; }
        internal Func<bool> RouteValid { get; set; }
        internal Func<IPAddress, bool> VerifyUdpExit { get; set; }
        internal Action<string> OnFault { get; set; }

        internal StunUdpRelay(Upstream upstream, StunEndpoint[] catalog = null) {
            if (upstream == null) throw new ArgumentNullException("upstream");
            core = upstream;
            endpoints = catalog ?? StunCatalog.Default;
        }

        internal static StunUdpRelay StartDirect(Upstream upstream, CancellationToken cancel) {
            if (upstream == null)
                throw new GatewayException("请先确认住宅直连路线。");
            var relay = new StunUdpRelay(upstream);
            try {
                relay.OpenDirectAssociation(cancel);
                relay.BindLocalListeners();
                relay.StartLoops();
                return relay;
            } catch {
                relay.Dispose();
                throw;
            }
        }

#if CHECKS
        internal static StunUdpRelay StartMock(Upstream upstream, IPAddress mockRelayIp, int mockRelayPort, StunEndpoint[] catalog, CancellationToken cancel) {
            var relay = new StunUdpRelay(upstream, catalog);
            try {
                relay.relayEndPoint = new IPEndPoint(mockRelayIp, mockRelayPort);
                relay.upstreamUdp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                Socks5Udp.DisableConnReset(relay.upstreamUdp);
                relay.upstreamUdp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                relay.BindLocalListeners();
                relay.StartLoops();
                return relay;
            } catch {
                relay.Dispose();
                throw;
            }
        }
        internal void AttachMockControl(TcpClient mockControl) {
            controlTcp = mockControl;
            Task.Run((Action)WatchControlTcp);
        }
#endif

        void OpenDirectAssociation(CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            var home = core.Home();
            TcpClient ctrl = core.OpenDirectControl(cancel);
            bool ok = false;
            try {
                using (cancel.Register(ctrl.Close))
                using (var timeout = new Timer(_ => { try { ctrl.Close(); } catch { } }, null, 10000, Timeout.Infinite)) {
                    ctrl.ReceiveTimeout = 6000;
                    ctrl.SendTimeout = 4500;
                    var stream = ctrl.GetStream();
                    home.Authenticate(stream);
                    cancel.ThrowIfCancellationRequested();
                    byte[] req = new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 };
                    stream.Write(req, 0, req.Length);
                    stream.Flush();
                    byte[] head = new byte[4];
                    Upstream.Read(stream, head);
                    if (head[0] != 5 || head[2] != 0) throw new GatewayException(Residential.Broken);
                    if (head[1] != 0) throw new GatewayException(Unsupported);
                    IPAddress bndAddr;
                    if (head[3] == 1) {
                        byte[] addr = new byte[4];
                        Upstream.Read(stream, addr);
                        bndAddr = new IPAddress(addr);
                    } else {
                        throw new GatewayException(Unsupported);
                    }
                    byte[] pb = new byte[2];
                    Upstream.Read(stream, pb);
                    int bndPort = (pb[0] << 8) | pb[1];
                    if (bndAddr.Equals(IPAddress.Any)) bndAddr = IPAddress.Parse(core.GatewayIPv4());
                    if (!Policy.IsPublicIPv4(bndAddr) || bndPort < 1 || bndPort > 65535)
                        throw new GatewayException(Unsupported);
                    Socket udp = core.OpenDirectUdp(bndAddr, cancel);
                    Socks5Udp.DisableConnReset(udp);
                    ctrl.ReceiveTimeout = 0;
                    ctrl.SendTimeout = 0;
                    controlTcp = ctrl;
                    upstreamUdp = udp;
                    relayEndPoint = new IPEndPoint(bndAddr, bndPort);
                    ok = true;
                }
            } catch (OperationCanceledException) { throw; }
              catch (GatewayException) { throw; }
              catch {
                cancel.ThrowIfCancellationRequested();
                throw new GatewayException(Unsupported);
            } finally {
                if (!ok) ctrl.Close();
            }
        }

        void BindLocalListeners() {
            for (int i = 0; i < endpoints.Length; i++) {
                StunEndpoint ep = endpoints[i];
                var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try {
                    s.ExclusiveAddressUse = true;
                    Socks5Udp.DisableConnReset(s);
                    s.Bind(new IPEndPoint(ep.LoopbackIp, ep.Port));
                    localSockets.Add(s);
                } catch (SocketException ex) {
                    s.Close();
                    if (ex.SocketErrorCode == SocketError.AddressAlreadyInUse || ex.SocketErrorCode == SocketError.AccessDenied)
                        throw new Exception(PortBusy);
                    throw;
                } catch {
                    s.Close();
                    throw;
                }
            }
        }

        void StartLoops() {
            if (controlTcp != null) Task.Run((Action)WatchControlTcp);
            Task.Run((Action)ReceiveUpstreamLoop);
            for (int i = 0; i < endpoints.Length; i++) {
                StunEndpoint ep = endpoints[i];
                Socket sock = localSockets[i];
                Task.Run(() => ReceiveLocalLoop(ep, sock));
            }
        }

        void BreakRoute(string reason) {
            if (stopping) return;
            Fault = true;
            var fault = OnFault;
            Dispose();
            if (fault != null) fault(reason);
        }

        bool CanForward() {
            if (stopping || Fault) return false;
            var valid = RouteValid;
            if (valid == null || valid()) return true;
            BreakRoute("出口核验已过期或中止，已切断住宅 UDP 中转。");
            return false;
        }

        void WatchControlTcp() {
            try {
                var stream = controlTcp.GetStream();
                byte[] buf = new byte[16];
                while (!stopping) {
                    int n = stream.Read(buf, 0, buf.Length);
                    if (n == 0) break;
                }
            } catch { }
            if (!stopping) BreakRoute(ControlClosed);
        }

        void PrunePending() {
            if (pending.Count < 64) return;
            int now = Environment.TickCount;
            foreach (var kv in pending) {
                if (unchecked((uint)(now - kv.Value.CreatedTick)) > 8000u) {
                    PendingTx removed;
                    if (pending.TryRemove(kv.Key, out removed) && removed.IsProbe && removed.ProbeTcs != null)
                        removed.ProbeTcs.TrySetCanceled();
                }
            }
        }

        void ReceiveLocalLoop(StunEndpoint ep, Socket sock) {
            byte[] buf = new byte[2048];
            while (!stopping) {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int n;
                try { n = sock.ReceiveFrom(buf, ref from); }
                catch { if (!stopping) BreakRoute("本机 STUN 回环监听已中断。"); return; }

                if (!CanForward()) return;
                var client = from as IPEndPoint;
                if (client == null || client.AddressFamily != AddressFamily.InterNetwork || !IPAddress.IsLoopback(client.Address))
                    continue;
                int pid = UdpOwner.Find(client.Address, client.Port);
                var accessFn = Access;
                if (pid <= 0 || accessFn == null || accessFn(pid) != RelayAccess.BrowserStrict)
                    continue;
                string txKey;
                if (!StunCodec.IsValidBindingRequest(buf, 0, n, out txKey))
                    continue;

                byte[] copy = new byte[n];
                Buffer.BlockCopy(buf, 0, copy, 0, n);
                Task.Run(() => ForwardBrowserStun(ep, sock, client, txKey, copy));
            }
        }

        void ForwardBrowserStun(StunEndpoint ep, Socket sock, IPEndPoint client, string txKey, byte[] stunBytes) {
            if (!CanForward()) return;
            if (!resolveSlots.Wait(0)) return;
            try {
                string ipText = core.ResolvePublicIPv4(ep.Host, stop.Token);
                IPAddress targetIp = IPAddress.Parse(ipText);
                if (!CanForward()) return;
                PrunePending();
                if (pending.Count >= 256) return;
                pending[txKey] = new PendingTx {
                    LocalSocket = sock,
                    Client = client,
                    TargetIp = targetIp,
                    TargetPort = ep.Port,
                    CreatedTick = Environment.TickCount,
                    IsProbe = false
                };
                byte[] wrapped = Socks5Udp.Wrap(targetIp, ep.Port, stunBytes, 0, stunBytes.Length);
                lock (sync) {
                    if (stopping || upstreamUdp == null) return;
                    upstreamUdp.SendTo(wrapped, relayEndPoint);
                }
                Interlocked.Increment(ref ForwardedRequests);
            } catch (OperationCanceledException) { }
              catch (ResolutionDenied) { }
              catch (GatewayException ex) { BreakRoute(ex.Message); }
              catch { }
              finally { resolveSlots.Release(); }
        }

        void ReceiveUpstreamLoop() {
            byte[] buf = new byte[2048];
            while (!stopping) {
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                int n;
                try { n = upstreamUdp.ReceiveFrom(buf, ref from); }
                catch { if (!stopping) BreakRoute("住宅 UDP 中转通道已中断。"); return; }

                var sender = from as IPEndPoint;
                if (sender == null || !sender.Equals(relayEndPoint)) continue;

                IPAddress srcIp; int srcPort, off, len;
                if (!Socks5Udp.TryUnwrap(buf, n, out srcIp, out srcPort, out off, out len)) continue;

                string txKey; IPAddress mappedIp; int mappedPort;
                if (!StunCodec.TryParseBindingSuccess(buf, off, len, out txKey, out mappedIp, out mappedPort)) continue;

                PendingTx tx;
                if (!pending.TryRemove(txKey, out tx)) continue;
                if (unchecked((uint)(Environment.TickCount - tx.CreatedTick)) > 8000u) continue;
                if (!srcIp.Equals(tx.TargetIp) || srcPort != tx.TargetPort) continue;

                if (tx.IsProbe) {
                    if (tx.ProbeTcs != null) tx.ProbeTcs.TrySetResult(mappedIp);
                    continue;
                }

                if (!CanForward()) return;
                var verify = VerifyUdpExit;
                if (verify == null || !verify(mappedIp)) {
                    BreakRoute(Mismatch);
                    return;
                }

                try {
                    byte[] rawStun = new byte[len];
                    Buffer.BlockCopy(buf, off, rawStun, 0, len);
                    tx.LocalSocket.SendTo(rawStun, tx.Client);
                    Interlocked.Increment(ref VerifiedReplies);
                } catch { }
            }
        }

        // 启动前与运行中定时核验公网 UDP 出口（先查 Cloudflare STUN，超时再试 Google STUN）。
        // 同时保持住宅 SOCKS5 UDP 关联活跃；失败或与 TCP 出口不一致即拒绝/停机。
        internal IPAddress VerifyLive(CancellationToken cancel) {
            if (stopping || Fault) throw new GatewayException("住宅 UDP 中转已停止。");
            var candidates = new[] {
                Tuple.Create("stun.cloudflare.com", 3478),
                Tuple.Create("stun.l.google.com", 19302)
            };
            Exception lastError = null;
            for (int i = 0; i < candidates.Length; i++) {
                cancel.ThrowIfCancellationRequested();
                try {
                    return ProbeOnce(candidates[i].Item1, candidates[i].Item2, cancel);
                } catch (OperationCanceledException) { throw; }
                  catch (GatewayException) { throw; }
                  catch (Exception ex) { lastError = ex; }
            }
            throw new GatewayException(lastError != null ? lastError.Message : "无法经住宅代理核对公网 UDP 出口，已阻止转发。");
        }

        internal IPAddress ProbeOnce(string host, int port, CancellationToken cancel) {
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(stop.Token, cancel)) {
                var token = linked.Token;
                token.ThrowIfCancellationRequested();
                string ipText = core.ResolvePublicIPv4(host, token);
                IPAddress targetIp = IPAddress.Parse(ipText);
                string txKey;
                byte[] stun = StunCodec.BuildBindingRequest(out txKey);
                var tcs = new TaskCompletionSource<IPAddress>();
                pending[txKey] = new PendingTx {
                    TargetIp = targetIp,
                    TargetPort = port,
                    CreatedTick = Environment.TickCount,
                    IsProbe = true,
                    ProbeTcs = tcs
                };
                try {
                    byte[] wrapped = Socks5Udp.Wrap(targetIp, port, stun, 0, stun.Length);
                    using (token.Register(() => tcs.TrySetCanceled())) {
                        for (int attempt = 0; attempt < 2; attempt++) {
                            token.ThrowIfCancellationRequested();
                            lock (sync) {
                                if (stopping || upstreamUdp == null) throw new GatewayException(ControlClosed);
                                upstreamUdp.SendTo(wrapped, relayEndPoint);
                            }
                            if (tcs.Task.Wait(2200, token)) return tcs.Task.Result;
                        }
                    }
                    throw new TimeoutException("住宅 UDP STUN 探测超时（" + host + "）。");
                } finally {
                    PendingTx removed;
                    pending.TryRemove(txKey, out removed);
                }
            }
        }

        public void Dispose() {
            lock (sync) {
                if (stopping) return;
                stopping = true;
                try { stop.Cancel(); } catch { }
                for (int i = 0; i < localSockets.Count; i++) {
                    try { localSockets[i].Close(); } catch { }
                }
                localSockets.Clear();
                if (upstreamUdp != null) {
                    try { upstreamUdp.Close(); } catch { }
                    upstreamUdp = null;
                }
                if (controlTcp != null) {
                    try { controlTcp.Close(); } catch { }
                    controlTcp = null;
                }
                foreach (var kv in pending) {
                    if (kv.Value.IsProbe && kv.Value.ProbeTcs != null) kv.Value.ProbeTcs.TrySetCanceled();
                }
                pending.Clear();
                try { stop.Dispose(); } catch { }
            }
        }
    }
}
