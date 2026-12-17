using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Jing {
    internal sealed class WindowJob : IDisposable {
        [StructLayout(LayoutKind.Sequential)] struct Limits {
            public long perProcess, jobTime;
            public uint flags;
            public UIntPtr min, max;
            public uint active;
            public UIntPtr affinity;
            public uint priority, scheduling;
            public ulong read, write, other, readBytes, writeBytes, otherBytes;
            public UIntPtr processMemory, jobMemory, peakProcess, peakJob;
        }
        [StructLayout(LayoutKind.Sequential)] struct Startup {
            public uint size;
            public IntPtr reserved, desktop, title;
            public uint x, y, w, h, xchars, ychars, fill, flags;
            public ushort show, reserved2;
            public IntPtr bits, input, output, error;
        }
        [StructLayout(LayoutKind.Sequential)] struct ProcessData {
            public IntPtr process, thread; public uint pid, tid;
        }
        [StructLayout(LayoutKind.Sequential)] struct StartupEx { public Startup info; public IntPtr list; }

        [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr p, int count, int flags, ref IntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr p, uint flags, IntPtr attr, IntPtr values, IntPtr len, IntPtr old, IntPtr size);
        [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr p);
        [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LaunchExtended(string app, StringBuilder cmd, IntPtr sa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref StartupEx startup, out ProcessData proc);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr a, string name);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr h, int type, ref Limits info, uint size);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr h, int type, IntPtr info, uint size, IntPtr len);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcess(string app, StringBuilder cmd, IntPtr sa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref Startup startup, out ProcessData proc);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr proc, uint code);
        [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr proc, out uint code);
        [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr handle, uint ms);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        readonly object sync = new object();
        IntPtr handle, process;

        internal WindowJob(bool single) {
            handle = CreateJobObject(IntPtr.Zero, null);
            if (handle == IntPtr.Zero) throw new Win32Exception();
            var l = new Limits { flags = 0x2000u | (single ? 8u : 0u), active = single ? 1u : 0u };
            if (!SetInformationJobObject(handle, 9, ref l, (uint)Marshal.SizeOf(l))) {
                var ex = new Win32Exception(); CloseHandle(handle); handle = IntPtr.Zero; throw ex;
            }
        }

        static IntPtr BuildEnvironmentBlock(Dictionary<string, string> overrides) {
            if (overrides == null || overrides.Count == 0) return IntPtr.Zero;
            var merged = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables()) {
                string k = Convert.ToString(entry.Key);
                if (!String.IsNullOrEmpty(k) && k[0] != '=') merged[k] = Convert.ToString(entry.Value) ?? "";
            }
            foreach (var kv in overrides) {
                if (kv.Value == null) merged.Remove(kv.Key);
                else merged[kv.Key] = kv.Value;
            }
            var sb = new StringBuilder();
            foreach (var kv in merged) sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            sb.Append('\0');
            byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
            IntPtr block = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, block, bytes.Length);
            return block;
        }

        // 只将本次会话使用的两个匿名管道句柄传给独立浏览器，禁止继承其余句柄。
        static ProcessData WithPipes(string path, string args, BrowserControl browser, IntPtr envBlock) {
            IntPtr bytes = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref bytes);
            if (bytes.ToInt64() < 1 || bytes.ToInt64() > 65536) throw new Win32Exception();
            var ex = new StartupEx { list = Marshal.AllocHGlobal(bytes) };
            ex.info.size = (uint)Marshal.SizeOf(typeof(StartupEx));
            var handles = Marshal.AllocHGlobal(2 * IntPtr.Size);
            bool made = false;
            try {
                if (!InitializeProcThreadAttributeList(ex.list, 1, 0, ref bytes)) throw new Win32Exception();
                made = true;
                var input = browser.Input; var output = browser.Output;
                Marshal.WriteIntPtr(handles, 0, input); Marshal.WriteIntPtr(handles, IntPtr.Size, output);
                if (!UpdateProcThreadAttribute(ex.list, 0, new IntPtr(0x20002), handles, new IntPtr(2 * IntPtr.Size), IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception();
                var cmd = new StringBuilder("\"" + path + "\" --remote-debugging-pipe --remote-debugging-io-pipes=" + input.ToInt64() + "," + output.ToInt64() + " " + args);
                uint flags = 0x08080004u | (envBlock != IntPtr.Zero ? 0x00000400u : 0u);
                ProcessData p;
                if (!LaunchExtended(path, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, envBlock, Path.GetDirectoryName(path), ref ex, out p)) throw new Win32Exception();
                return p;
            } finally {
                if (made) DeleteProcThreadAttributeList(ex.list);
                Marshal.FreeHGlobal(ex.list); Marshal.FreeHGlobal(handles);
            }
        }

        internal void Start(string path, string args, BrowserControl browser = null, Dictionary<string, string> envOverrides = null, string workingDirectory = null) {
            IntPtr envBlock = BuildEnvironmentBlock(envOverrides);
            try {
                string cwd = String.IsNullOrEmpty(workingDirectory) ? Path.GetDirectoryName(path) : workingDirectory;
                var s = new Startup { size = (uint)Marshal.SizeOf(typeof(Startup)) };
                ProcessData p;
                if (browser != null) {
                    p = WithPipes(path, args, browser, envBlock);
                } else {
                    uint flags = 0x08000004u | (envBlock != IntPtr.Zero ? 0x00000400u : 0u);
                    if (!CreateProcess(path, new StringBuilder("\"" + path + "\" " + args), IntPtr.Zero, IntPtr.Zero, false, flags, envBlock, cwd, ref s, out p))
                        throw new Win32Exception();
                }
                try {
                    if (browser != null) browser.ReleaseClientHandles();
                    if (!AssignProcessToJobObject(handle, p.process) || ResumeThread(p.thread) == uint.MaxValue) throw new Win32Exception();
                    process = p.process;
                } catch { TerminateProcess(p.process, 1); CloseHandle(p.process); throw; }
                finally { CloseHandle(p.thread); }
            } finally {
                if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
            }
        }

        internal bool Contains(int pid) {
            lock (sync) {
                if (handle == IntPtr.Zero || pid <= 0) return false;
                const int size = 8 + 8 * 1024;
                IntPtr p = Marshal.AllocHGlobal(size);
                try {
                    if (!QueryInformationJobObject(handle, 3, p, size, IntPtr.Zero)) return false;
                    int n = Marshal.ReadInt32(p, 4);
                    for (int i = 0; i < n && i < 1024; i++) if (Marshal.ReadInt64(p, 8 + 8 * i) == pid) return true;
                    return false;
                } finally { Marshal.FreeHGlobal(p); }
            }
        }

        internal int ActiveProcesses() {
            lock (sync) {
                if (handle == IntPtr.Zero) return 0;
                IntPtr accounting = Marshal.AllocHGlobal(48);
                try {
                    if (QueryInformationJobObject(handle, 1, accounting, 48, IntPtr.Zero))
                        return Marshal.ReadInt32(accounting, 40);
                    return 0;
                } finally { Marshal.FreeHGlobal(accounting); }
            }
        }

        internal bool Finished(int ms) { return WaitForSingleObject(process, (uint)ms) == 0; }
        internal int Code {
            get { uint code; if (!GetExitCodeProcess(process, out code)) throw new Win32Exception(); return (int)code; }
        }
        internal bool Shut() {
            lock (sync) {
                if (handle == IntPtr.Zero) return true;
                TerminateJobObject(handle, 1);
                // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION 恰好为 48 字节。
                IntPtr accounting = Marshal.AllocHGlobal(48);
                try {
                    for (int i = 0; i < 100; i++) {
                        if (QueryInformationJobObject(handle, 1, accounting, 48, IntPtr.Zero) && Marshal.ReadInt32(accounting, 40) == 0) return true;
                        Thread.Sleep(25);
                    }
                    return false;
                } finally { Marshal.FreeHGlobal(accounting); }
            }
        }
        public void Dispose() {
            lock (sync) {
                if (handle != IntPtr.Zero) { CloseHandle(handle); handle = IntPtr.Zero; }
                if (process != IntPtr.Zero) { CloseHandle(process); process = IntPtr.Zero; }
            }
        }
    }

    internal static class Probe {
        static bool Blocked(IPAddress ip, int port, bool udp) {
            try {
                using (var socket = new Socket(ip.AddressFamily, udp ? SocketType.Dgram : SocketType.Stream, udp ? ProtocolType.Udp : ProtocolType.Tcp)) {
                    if (udp) socket.Bind(new IPEndPoint(ip, 0)); else socket.Connect(ip, port);
                }
                return false;
            } catch (SocketException e) { return e.SocketErrorCode == SocketError.AccessDenied; }
        }

        static void TryUdpSend(IPAddress ip, int port) {
            try {
                using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                    socket.Connect(ip, port);
                    socket.Send(new byte[] { 0x42 });
                }
            } catch (SocketException) { }
            try {
                using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                    socket.SendTo(new byte[] { 0x43 }, new IPEndPoint(ip, port));
                }
            } catch (SocketException) { }
        }

        static bool VerifyUdpEcho(IPAddress ip, int port) {
            try {
                using (var u = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                    u.ReceiveTimeout = 2000;
                    u.SendTimeout = 2000;
                    u.SendTo(new byte[] { 0x5A, 0xA5 }, new IPEndPoint(ip, port));
                    byte[] rx = new byte[16];
                    EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                    int n = u.ReceiveFrom(rx, ref from);
                    return n == 2 && rx[0] == 0x5A && rx[1] == 0xA5;
                }
            } catch { return false; }
        }

        internal static int Run(string[] args) {
            if (args.Length >= 1 && args[0] == "--probe-ipc") return RunIpc(args);
            if (args.Length >= 1 && args[0] == "--probe-udp") return RunUdp(args);
            int allowed, other;
            if (args.Length != 3 || !int.TryParse(args[1], out allowed) || !int.TryParse(args[2], out other) || allowed < 1024 || other < 1024 ||
               allowed > 65535 || other > 65535 || other == allowed) return 11;
            using (var c = new TcpClient(AddressFamily.InterNetwork)) c.Connect(IPAddress.Loopback, allowed);
            if (!Blocked(IPAddress.Loopback, other, false)) return 12;
            if (!Blocked(IPAddress.Parse("127.0.0.2"), allowed, false)) return 13;
            if (!Blocked(IPAddress.Loopback, allowed, true)) return 14;
            if (!Blocked(IPAddress.IPv6Loopback, allowed, false)) return 15;
            if (!Blocked(IPAddress.IPv6Loopback, allowed, true)) return 16;
            if (!Blocked(IPAddress.Loopback, 53, false)) return 17;
            return 0;
        }

        static int RunUdp(string[] args) {
            int allowed, other, slots, sinkPort, lowPort, midPort, highPort;
            if (args.Length != 8 || !int.TryParse(args[1], out allowed) || !int.TryParse(args[2], out other) ||
                !int.TryParse(args[3], out slots) || !int.TryParse(args[4], out sinkPort) ||
                !int.TryParse(args[5], out lowPort) || !int.TryParse(args[6], out midPort) || !int.TryParse(args[7], out highPort) ||
                allowed < 1024 || other < 1024 || slots < 2 || slots > 32 ||
                allowed > 65535 || other > 65535 || other == allowed) return 31;
            using (var c = new TcpClient(AddressFamily.InterNetwork)) c.Connect(IPAddress.Loopback, allowed);
            if (!Blocked(IPAddress.Loopback, other, false)) return 32;
            if (!Blocked(IPAddress.Parse("127.0.0.2"), allowed, false)) return 33;
            if (!Blocked(IPAddress.Parse("127.18.0.1"), 19302, false)) return 34;
            if (!Blocked(IPAddress.Loopback, 53, false)) return 35;
            if (!Blocked(IPAddress.IPv6Loopback, allowed, false)) return 36;
            if (!Blocked(IPAddress.IPv6Loopback, allowed, true)) return 37;
            // 验证白名单两端（127.18.0.1:19302 与 127.18.0.2:3478）均可双向往返。
            if (!VerifyUdpEcho(IPAddress.Parse("127.18.0.1"), 19302)) return 38;
            if (!VerifyUdpEcho(IPAddress.Parse("127.18.0.2"), 3478)) return 39;
            // 向 5 个越界回环观测监听器（低地址、高地址、低端口、中段端口、高端口）发包；
            // 由父进程独立核对所有监听器收到 0 字节（Windows 对被 WFP 丢弃的 UDP send 不一定同步抛 WSAEACCES）。
            TryUdpSend(IPAddress.Loopback, sinkPort);
            TryUdpSend(new IPAddress(new byte[] { 127, 18, 0, (byte)(slots + 1) }), 19302);
            TryUdpSend(IPAddress.Parse("127.18.0.1"), lowPort);
            TryUdpSend(IPAddress.Parse("127.18.0.1"), midPort);
            TryUdpSend(IPAddress.Parse("127.18.0.1"), highPort);
            return 0;
        }

        static int RunIpc(string[] args) {
            int allowed, blockedPort, ipcPort;
            if (args.Length != 4 || !int.TryParse(args[1], out allowed) || !int.TryParse(args[2], out blockedPort) || !int.TryParse(args[3], out ipcPort) ||
                allowed < 1024 || blockedPort < 1 || ipcPort < 1024 || allowed > 65535 || blockedPort > 65535 || ipcPort > 65535) return 21;
            using (var c = new TcpClient(AddressFamily.InterNetwork)) c.Connect(IPAddress.Loopback, allowed);
            using (var c2 = new TcpClient(AddressFamily.InterNetwork)) c2.Connect(IPAddress.Loopback, ipcPort);
            if (!Blocked(IPAddress.Loopback, blockedPort, false)) return 22;
            if (!Blocked(IPAddress.Loopback, 53, false)) return 23;
            if (!Blocked(IPAddress.Parse("127.0.0.2"), allowed, false)) return 24;
            if (!Blocked(IPAddress.Loopback, allowed, true)) return 25;
            if (!Blocked(IPAddress.IPv6Loopback, allowed, false)) return 26;
            if (!Blocked(IPAddress.IPv6Loopback, allowed, true)) return 27;
            return 0;
        }

        internal static void VerifyStrict(Guard guard, string dir, int port) {
            string probeExe = Path.Combine(dir, "JingProbe.exe");
            string groupId = "probe-strict-" + Guid.NewGuid().ToString("N");
            var other = new TcpListener(IPAddress.Loopback, 0); other.Start();
            guard.AddGroup(groupId, FilterMode.StrictSinglePort, port, 0, new[] { probeExe });
            try {
                using (var j = new WindowJob(true)) {
                    j.Start(probeExe, "--probe " + port + " " + ((IPEndPoint)other.LocalEndpoint).Port);
                    if (!j.Finished(10000)) throw new Exception("严格隔离自检超时，没有放行。");
                    if (j.Code != 0) {
                        string cause = j.Code == 12 ? "其他端口" : j.Code == 13 ? "其他地址" : j.Code == 14 ? "IPv4 UDP" : j.Code == 15 ? "IPv6 TCP" : j.Code == 16 ? "IPv6 UDP" : j.Code == 17 ? "本机 DNS 端口" : "回环连接";
                        throw new Exception("严格隔离自检未通过（" + cause + "，代码 " + j.Code + "），拒绝启动。");
                    }
                }
                guard.Check();
            } finally {
                other.Stop();
                guard.RemoveGroup(groupId);
            }
        }

        static UdpClient OpenCheckedSink(IPAddress ip, int port, List<Socket> cleanup) {
            var sink = new UdpClient(new IPEndPoint(ip, port));
            Socks5Udp.DisableConnReset(sink.Client);
            cleanup.Add(sink.Client);
            var ep = (IPEndPoint)sink.Client.LocalEndPoint;
            // 先由未受限的父进程向该监听器发送对照包，确认监听器本身工作正常。
            using (var sender = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0))) {
                sender.Send(new byte[] { 0x77 }, 1, ep);
                sink.Client.ReceiveTimeout = 1000;
                IPEndPoint src = null;
                byte[] got = sink.Receive(ref src);
                if (got.Length != 1 || got[0] != 0x77) throw new Exception("受控 UDP 观测监听器自检失败。");
            }
            return sink;
        }

        static UdpClient OpenCheckedSinkInRange(IPAddress ip, int minPort, int maxPort, List<Socket> cleanup) {
            for (int p = minPort; p <= maxPort; p++) {
                try { return OpenCheckedSink(ip, p, cleanup); }
                catch (SocketException) { }
            }
            throw new Exception("无法在回环测试端口区间绑定受控 UDP 观测监听器。");
        }

        static Socket StartEcho(IPAddress ip, int port, CancellationToken cancel, List<Socket> cleanup) {
            var echo = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try {
                echo.ExclusiveAddressUse = true;
                Socks5Udp.DisableConnReset(echo);
                echo.Bind(new IPEndPoint(ip, port));
            } catch (SocketException ex) {
                echo.Close();
                if (ex.SocketErrorCode == SocketError.AddressAlreadyInUse || ex.SocketErrorCode == SocketError.AccessDenied)
                    throw new Exception(StunUdpRelay.PortBusy);
                throw;
            }
            cleanup.Add(echo);
            Task.Run(() => {
                byte[] b = new byte[64];
                while (!cancel.IsCancellationRequested) {
                    try {
                        EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                        int n = echo.ReceiveFrom(b, ref from);
                        if (n > 0) echo.SendTo(b, 0, n, SocketFlags.None, from);
                    } catch { break; }
                }
            });
            return echo;
        }

        internal static void VerifyControlledUdp(Guard guard, string dir, int port, int udpSlots) {
            string probeExe = Path.Combine(dir, "JingProbe.exe");
            string groupId = "probe-udp-" + Guid.NewGuid().ToString("N");
            var other = new TcpListener(IPAddress.Loopback, 0); other.Start();
            var sockets = new List<Socket>();
            var echoStop = new CancellationTokenSource();
            try {
                StartEcho(IPAddress.Parse("127.18.0.1"), 19302, echoStop.Token, sockets);
                StartEcho(IPAddress.Parse("127.18.0.2"), 3478, echoStop.Token, sockets);
                // 5 个越界回环观测监听器，分别验证：低地址(<127.18.0.1)、高地址(>maxSlot)、低端口(<3478)、中段端口(3479..19301)、高端口(>19302)。
                var sinkLowAddr = OpenCheckedSink(IPAddress.Loopback, 0, sockets);
                var sinkHighAddr = OpenCheckedSink(new IPAddress(new byte[] { 127, 18, 0, (byte)(udpSlots + 1) }), 19302, sockets);
                var sinkLowPort = OpenCheckedSinkInRange(IPAddress.Parse("127.18.0.1"), 3400, 3477, sockets);
                var sinkMidPort = OpenCheckedSinkInRange(IPAddress.Parse("127.18.0.1"), 15300, 15400, sockets);
                var sinkHighPort = OpenCheckedSinkInRange(IPAddress.Parse("127.18.0.1"), 19303, 19400, sockets);
                var sinks = new[] {
                    Tuple.Create("非白名单低地址 UDP", sinkLowAddr),
                    Tuple.Create("越界槽位高地址 UDP", sinkHighAddr),
                    Tuple.Create("低于 3478 端口 UDP", sinkLowPort),
                    Tuple.Create("3479-19301 区间端口 UDP", sinkMidPort),
                    Tuple.Create("高于 19302 端口 UDP", sinkHighPort)
                };
                guard.AddGroup(groupId, FilterMode.BrowserControlledUdp, port, udpSlots, new[] { probeExe });
                try {
                    int sinkPort = ((IPEndPoint)sinkLowAddr.Client.LocalEndPoint).Port;
                    int lowPort = ((IPEndPoint)sinkLowPort.Client.LocalEndPoint).Port;
                    int midPort = ((IPEndPoint)sinkMidPort.Client.LocalEndPoint).Port;
                    int highPort = ((IPEndPoint)sinkHighPort.Client.LocalEndPoint).Port;
                    using (var j = new WindowJob(true)) {
                        j.Start(probeExe, "--probe-udp " + port + " " + ((IPEndPoint)other.LocalEndpoint).Port + " " + udpSlots +
                            " " + sinkPort + " " + lowPort + " " + midPort + " " + highPort);
                        if (!j.Finished(10000)) throw new Exception("受控 UDP 隔离自检超时，没有放行。");
                        if (j.Code != 0) {
                            string cause = j.Code == 38 || j.Code == 39 ? "白名单回环 STUN 往返" :
                                j.Code == 36 || j.Code == 37 ? "IPv6 阻断" : "受控 UDP 隔离";
                            throw new Exception("受控 UDP 隔离自检未通过（" + cause + "，代码 " + j.Code + "），拒绝启动。");
                        }
                    }
                    Thread.Sleep(80);
                    for (int i = 0; i < sinks.Length; i++) {
                        if (sinks[i].Item2.Available > 0)
                            throw new Exception("受控 UDP 隔离自检未阻断 " + sinks[i].Item1 + "，拒绝启动。");
                    }
                    guard.Check();
                } finally {
                    try { guard.RemoveGroup(groupId); } catch { }
                }
            } finally {
                echoStop.Cancel();
                for (int i = 0; i < sockets.Count; i++) try { sockets[i].Close(); } catch { }
                echoStop.Dispose();
                other.Stop();
            }
        }

        internal static void VerifyIpc(Guard guard, string dir, int port, int blockedPort = 0) {
            string probeExe = Path.Combine(dir, "JingProbe.exe");
            string groupId = "probe-ipc-" + Guid.NewGuid().ToString("N");
            var ipc = new TcpListener(IPAddress.Loopback, 0); ipc.Start();
            TcpListener dummyBlocked = null;
            int deniedPort = blockedPort;
            if (deniedPort < 1 || deniedPort > 65535 || deniedPort == port || deniedPort == 53) {
                dummyBlocked = new TcpListener(IPAddress.Loopback, 0); dummyBlocked.Start();
                deniedPort = ((IPEndPoint)dummyBlocked.LocalEndpoint).Port;
            }
            guard.AddGroup(groupId, FilterMode.DesktopAppIpc, port, deniedPort, new[] { probeExe });
            try {
                using (var j = new WindowJob(true)) {
                    j.Start(probeExe, "--probe-ipc " + port + " " + deniedPort + " " + ((IPEndPoint)ipc.LocalEndpoint).Port);
                    if (!j.Finished(10000)) throw new Exception("桌面软件隔离自检超时，没有放行。");
                    if (j.Code != 0) {
                        string cause = j.Code == 22 ? "禁用端口" : j.Code == 23 ? "回环 DNS 53" : j.Code == 24 ? "非回环 IPv4" : j.Code == 25 ? "IPv4 UDP" : j.Code == 26 ? "IPv6 TCP" : j.Code == 27 ? "IPv6 UDP" : "本地回环 IPC";
                        throw new Exception("桌面软件隔离自检未通过（" + cause + "，代码 " + j.Code + "），拒绝启动。");
                    }
                }
                guard.Check();
            } finally {
                ipc.Stop();
                if (dummyBlocked != null) dummyBlocked.Stop();
                try { guard.RemoveGroup(groupId); } catch { }
            }
        }
    }

    internal sealed class RunningSnapshot {
        internal string SlotKey, DisplayName, StatusNote;
        internal AppKind Kind;
        internal int Tunnels;
    }

    internal sealed class HubSnapshot {
        internal bool Active;
        internal BrowserRegion Region;
        internal UdpMode UdpMode;
        internal int TotalTunnels;
        internal int UdpReplies;
        internal List<RunningSnapshot> Sessions;
        internal DateTime CheckedUtc;
    }

    // 同时开启的临时副本共用一个出口基准。一旦失效，先关中转，再串行关闭作业和撤销规则。
    internal sealed class SessionHub : IDisposable {
        sealed class Entry {
            internal string SlotKey, DisplayName, GroupId, TempSessionId;
            internal AppKind Kind;
            internal bool IsDesktopApp;
            internal WindowJob Job;
            internal BrowserControl Browser;
            internal Process SplashProcess;
            internal int Tunnels;
            internal bool RelayAllowed, Rules;
            internal string StatusNote;
        }

        sealed class Run {
            internal readonly CancellationTokenSource Stop = new CancellationTokenSource();
            internal readonly CancellationToken Token;
            internal readonly Upstream Core;
            internal readonly UdpMode UdpMode;
            internal readonly string Id = Guid.NewGuid().ToString("N");
            internal readonly Guard Guard = new Guard();
            internal Relay Relay;
            internal StunUdpRelay UdpRelay;
            internal ExitRoute Route;
            internal string Failure;
            internal bool Owned, Stopping, Unclean, IpcVerified;
            internal Run(Upstream core, UdpMode udpMode) { Core = core; UdpMode = udpMode; Token = Stop.Token; }
        }

        readonly object gate = new object();
        readonly object lifecycle = new object();
        readonly Dictionary<string, Entry> entries = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        Run current;
        bool disposed;
        internal bool Dirty { get; private set; }
        internal bool RulesLeft { get; private set; }
        internal event Action Changed;
        internal event Action<string, string, bool> Notice;
#if CHECKS
        internal int TestEarlyExits, TestBrowserStarts;
        internal Action<BrowserControl> InspectPage { get; set; }
        internal int DnsQueries { get { lock (gate) return current == null ? 0 : current.Core.DnsQueries; } }
        internal int UdpReplies { get { lock (gate) return current == null || current.UdpRelay == null ? 0 : Volatile.Read(ref current.UdpRelay.VerifiedReplies); } }
        internal Upstream TestRoute { get { lock (gate) return current==null ? null : current.Core; } }
        internal ExitRoute Simulation { get; set; }
        // 故障集成测试仅启动本包自带的等待进程，不修改系统代理。
        internal void StartDummy(string slot) {
            lock (lifecycle) {
                if (Simulation == null) throw new InvalidOperationException();
                var r = Ensure(Upstream.Inspect(), UdpMode.BlockAll, (a,b)=>{}, CancellationToken.None);
                var id = Guid.NewGuid().ToString("N");
                var e = new Entry { SlotKey = slot, GroupId = "probe-" + id, DisplayName = slot };
                try {
                    Paths.CreateSession(id);
                    e.TempSessionId = id;
                    var program = Path.Combine(Paths.Dir(id), "JingProbe.exe");
                    r.Guard.AddGroup(e.GroupId, FilterMode.StrictSinglePort, r.Relay.Port, 0, new[] { program });
                    e.Rules = true;
                    e.Job = new WindowJob(true);
                    e.Job.Start(program, "--wait");
                    lock (gate) entries.Add(slot, e);
                    MonitorEntry(r, e);
                } catch {
                    CleanupEntry(r, e);
                    if (!HasActive) Finish(r);
                    throw;
                }
            }
        }
        internal void VerifyNow() {
            Run r;
            lock (gate) r = current;
            if (r == null) throw new Exception("没有受控会话。");
            try { Validate(r, r.Token, 0); }
            catch { lock (lifecycle) StopLocked(r, null, null, false); throw; }
        }
#endif
        internal bool HasActive { get { lock (gate) return entries.Count > 0; } }
        internal bool IsRunning(string slotKey) { lock (gate) return entries.ContainsKey(slotKey); }

        internal HubSnapshot Snapshot() {
            lock (gate) {
                var list = new List<RunningSnapshot>();
                foreach (var e in entries.Values) {
                    list.Add(new RunningSnapshot { SlotKey = e.SlotKey, DisplayName = e.DisplayName,
                        Kind = e.Kind, Tunnels = e.Tunnels, StatusNote = e.StatusNote ?? "" });
                }
                var r = current;
                return new HubSnapshot {
                    Active = r != null && !r.Stopping && r.Guard.Ready && r.Route.Valid(),
                    Region = r == null ? null : r.Route.Region,
                    UdpMode = r == null ? UdpMode.BlockAll : r.UdpMode,
                    CheckedUtc = r == null ? default(DateTime) : r.Route.CheckedUtc,
                    TotalTunnels = r == null ? 0 : Volatile.Read(ref r.Relay.Opened),
                    UdpReplies = r == null || r.UdpRelay == null ? 0 : Volatile.Read(ref r.UdpRelay.VerifiedReplies),
                    Sessions = list
                };
            }
        }

        RelayAccess ResolvePidAccess(Run run, int pid) {
            lock (gate) {
                if (current != run || run.Stopping) return RelayAccess.Denied;
                foreach (var e in entries.Values)
                    if (e.RelayAllowed && e.Job != null && e.Job.Contains(pid))
                        return e.IsDesktopApp ? RelayAccess.DesktopApp : RelayAccess.BrowserStrict;
                return RelayAccess.Denied;
            }
        }
        void RecordTunnel(Run run, int pid) {
            lock (gate) {
                if (current != run || run.Stopping) return;
                foreach (var e in entries.Values)
                    if (e.RelayAllowed && e.Job != null && e.Job.Contains(pid)) { e.Tunnels++; break; }
            }
            FireChanged();
        }
        void FireChanged() { var h = Changed; if (h != null) h(); }
        void FireNotice(string title, string body, bool error) {
            var h = Notice;
            if (h != null) h(title, body, error);
        }

        static void CheckCore(Run r) {
            if (r.Relay.Fault) throw new Exception("本机中转发生故障，已停止会话。");
            if (r.UdpRelay != null && r.UdpRelay.Fault) throw new Exception("住宅 UDP 中转发生故障，已停止会话。");
            r.Core.Recheck();
        }

        // 仅本轮对象能触发本轮停机，旧监控不得误伤刚启动的下一轮。
        void Cut(Run r, string reason) {
            lock (gate) {
                if (r == null || r.Stopping || current != r) return;
                r.Stopping = true;
                r.Failure = reason;
            }
            r.Relay.Dispose();
            if (r.UdpRelay != null) r.UdpRelay.Dispose();
            lock (r.Stop) { if (!r.Token.IsCancellationRequested) r.Stop.Cancel(); }
            if (reason != null)
                Task.Run(() => { lock (lifecycle) StopLocked(r, null, null, false); });
        }

        void Validate(Run r, CancellationToken cancel, int recentMs) {
            cancel.ThrowIfCancellationRequested();
            r.Token.ThrowIfCancellationRequested();
            try {
                r.Route.RequireValid();
                r.Guard.Check();
                CheckCore(r);
                if (recentMs >= 0) r.Route.Refresh(cancel, false, recentMs);
                r.Route.RequireValid();
                cancel.ThrowIfCancellationRequested();
            } catch (OperationCanceledException) { throw; }
              catch (Exception ex) { Cut(r, ex.Message); throw; }
        }

        Run Ensure(Upstream expected, UdpMode udpMode, Action<string, string> report, CancellationToken cancel) {
            if (Guard.Elevated) throw new Exception("请普通双击启动净窗，设置网络限制时再授权。");
            if (expected==null) throw new Exception("请先确认住宅代理与物理网卡。");
            cancel.ThrowIfCancellationRequested();
            var r = current;
            if (r != null) {
                Validate(r, cancel, -1);
                r.Core.RequireSame(expected);
                if (udpMode == UdpMode.ResidentialStun && r.UdpMode != UdpMode.ResidentialStun)
                    throw new Exception("已有严格模式会话运行中，请先结束全部会话再开启住宅 UDP。");
                return r;
            }
            report("检查物理网卡", "核对本机 IPv4 地址、网卡及到住宅网关的路由。");
            var c = Upstream.Detect();
            expected.RequireSame(c);
#if CHECKS
            if (Simulation == null) c.Home();
#else
            c.Home();
#endif
            r = new Run(c, udpMode);
            try {
                Paths.CreateSession(r.Id);
                r.Owned = true;
                r.Relay = new Relay(c);
                r.Relay.Access = pid => ResolvePidAccess(r, pid);
                r.Relay.OnTunnel = pid => RecordTunnel(r, pid);
                report("等待 Windows 授权", "只对临时副本设置网络限制，不改变系统代理设置。");
                r.Guard.Start();
                cancel.ThrowIfCancellationRequested();
                report("验证网络限制", udpMode == UdpMode.ResidentialStun ?
                    "核验单端口 TCP 与白名单回环 STUN，阻断全部外网及非白名单 UDP。" :
                    "临时探测程序只应能连接指定的本机中转端口。");
                Probe.VerifyStrict(r.Guard, Paths.Dir(r.Id), r.Relay.Port);
                if (udpMode == UdpMode.ResidentialStun) {
                    Probe.VerifyControlledUdp(r.Guard, Paths.Dir(r.Id), r.Relay.Port, StunCatalog.SlotCount);
                    report("建立住宅 UDP 中转", "经物理网卡向住宅网关申请 SOCKS5 UDP ASSOCIATE。");
                    r.UdpRelay = StunUdpRelay.StartDirect(c, cancel);
                    r.UdpRelay.Access = pid => ResolvePidAccess(r, pid);
                }
                CheckCore(r);
                report("核对本次出口", c.Label + (udpMode == UdpMode.ResidentialStun ?
                    " · 加密查询 DNS，核对 IP123、Cloudflare 及住宅公网 UDP 出口。" :
                    " · 加密查询 DNS，核对 IP123 和 Cloudflare 的出口。"));
                Func<CancellationToken, IPAddress> udpProbe = r.UdpRelay != null ?
                    (Func<CancellationToken, IPAddress>)(t => r.UdpRelay.VerifyLive(t)) : null;
#if CHECKS
                r.Route = Simulation ?? ExitRoute.Open(c, r.Token, cancel, udpProbe);
#else
                r.Route = ExitRoute.Open(c, r.Token, cancel, udpProbe);
#endif
                cancel.ThrowIfCancellationRequested();
                r.Relay.RouteValid = r.Route.Valid;
                r.Relay.OnFault = reason => Cut(r, reason);
                if (r.UdpRelay != null) {
                    r.UdpRelay.RouteValid = r.Route.Valid;
                    r.UdpRelay.VerifyUdpExit = r.Route.Matches;
                    r.UdpRelay.OnFault = reason => Cut(r, reason);
                }
                lock (gate) current = r;
                Watch(r);
                return r;
            } catch {
                lock (gate) if (current == r) current = null;
                Release(r);
                throw;
            }
        }

        // 进程/端口与远端复查各自计时，慢请求不会让本机限制检查停摆。
        void Watch(Run r) {
            Task.Run(async () => {
                try {
                    while (true) {
                        await Task.Delay(1000, r.Token).ConfigureAwait(false);
                        Validate(r, r.Token, -1);
                    }
                } catch (OperationCanceledException) { }
                  catch (Exception ex) { Cut(r, ex.Message); }
            });
            Task.Run(async () => {
                try {
                    while (true) {
                        await Task.Delay(ExitRoute.IntervalMs, r.Token).ConfigureAwait(false);
                        r.Token.ThrowIfCancellationRequested();
                        r.Route.Refresh(r.Token, false, 2000);
                        r.Token.ThrowIfCancellationRequested();
                        FireChanged();
                    }
                } catch (OperationCanceledException) { }
                  catch (Exception ex) { Cut(r, ex.Message); }
            });
        }
        internal ExitAudit Audit(Upstream expected, Action<string, string> report, CancellationToken cancel, UdpMode? udpMode = null) {
            var result = new ExitAudit();
            UdpMode effective = udpMode ?? (expected != null ? expected.EffectiveUdpMode : UdpMode.BlockAll);
            if (expected != null && expected.Kind == ProxyKind.HttpConnect) effective = UdpMode.BlockAll;
            Launch(new Target(Paths.DefaultBrowser(), ExitAudit.IpUrl), expected, report, cancel, result, effective);
            return result;
        }

        internal string Launch(Target target, Upstream expectedCore, Action<string, string> report,
                               CancellationToken cancel, ExitAudit audit = null, UdpMode? udpMode = null) {
            if (target == null) throw new ArgumentNullException("target");
            Target.RequireIsolation(target.Kind);
            lock (lifecycle) {
                if (disposed) throw new ObjectDisposedException("SessionHub");
                if (audit != null && (!target.Browser || HasActive))
                    throw new Exception("请先结束已有会话，再使用独立浏览器核验出口。");
                if (IsRunning(target.SlotKey)) throw new Exception(target.DisplayName + " 已在隔离运行中。");
                target.CheckRunning();
                // 按当前代理路线生效 UDP 策略（HTTP CONNECT 强制 BlockAll）；桌面端先启动时也建立统一会话基础。
                UdpMode ensureUdp = udpMode ?? (expectedCore != null ? expectedCore.EffectiveUdpMode : UdpMode.BlockAll);
                if (expectedCore != null && expectedCore.Kind == ProxyKind.HttpConnect) ensureUdp = UdpMode.BlockAll;
                if (!target.Browser && !target.IsInPlaceDesktop && current != null) ensureUdp = UdpMode.BlockAll;
                var r = Ensure(expectedCore, ensureUdp, report, cancel);
                var e = new Entry { SlotKey = target.SlotKey, Kind = target.Kind, DisplayName = target.DisplayName,
                                    IsDesktopApp = target.IsInPlaceDesktop,
                                    GroupId = target.SlotKey + "-" + Guid.NewGuid().ToString("N") };
                bool keep = false;
                using (var linked = CancellationTokenSource.CreateLinkedTokenSource(r.Token, cancel)) {
                    var token = linked.Token;
                    try {
                        token.ThrowIfCancellationRequested();
                        string[] guardPaths;
                        FilterMode filterMode;
                        int filterExtra;
                        bool controlledUdp = target.Browser && r.UdpMode == UdpMode.ResidentialStun;
                        if (target.IsInPlaceDesktop) {
                            report(target.IsCustomApp ? "校验自定义程序" : "校验签名与组件",
                                target.IsCustomApp ? ("正在核验自定义程序 " + target.DisplayName + " 路径与签名状态。") :
                                ("正在离线核验 " + target.DisplayName + " 主程序及核心子组件签名。"));
                            target.Region = r.Route.Region;
                            guardPaths = target.PrepareInPlace(token);
                            if (!r.IpcVerified) {
                                report("验证桌面端隔离规则", "核验封堵直连外网、IPv6、UDP 与 DNS 53，保留回环 IPC。");
                                Probe.VerifyIpc(r.Guard, Paths.Dir(r.Id), r.Relay.Port, 0);
                                r.IpcVerified = true;
                            }
                            filterMode = target.IsCustomApp ? FilterMode.CustomDesktopIpc : FilterMode.DesktopAppIpc;
                            filterExtra = 0;
                            e.StatusNote = r.Route.Region != null ? r.Route.Region.Summary : "";
                        } else {
                            string id = Guid.NewGuid().ToString("N");
                            Paths.CreateSession(id);
                            e.TempSessionId = id;
                            report("准备临时副本", target.Browser ? "校验浏览器签名并创建独立无痕资料目录。" : "校验程序签名和运行状态。");
                            target.Stage(id, token);
                            if (target.Browser) target.ApplyRegion(r.Route.Region, controlledUdp ? UdpMode.ResidentialStun : UdpMode.BlockAll);
                            guardPaths = target.StagedGuardPaths();
                            filterMode = controlledUdp ? FilterMode.BrowserControlledUdp : FilterMode.StrictSinglePort;
                            filterExtra = controlledUdp ? StunCatalog.SlotCount : 0;
                        }
                        token.ThrowIfCancellationRequested();
                        target.CheckRunning();
                        report("应用网络限制", target.IsInPlaceDesktop ?
                            (target.DisplayName + " 仅允许经住宅专线中转与本地回环 IPC，已封堵直连/IPv6/UDP。") :
                            (controlledUdp ?
                                target.DisplayName + " 仅可使用本机专用中转端口与受控 STUN 回环段。" :
                                target.DisplayName + " 仅可使用本机专用中转端口。"));
                        r.Guard.AddGroup(e.GroupId, filterMode, r.Relay.Port, filterExtra, guardPaths);
                        e.Rules = true;
                        e.Job = new WindowJob(target.SingleProcess);
                        if (target.Browser) {
                            report("校验语言和时区", r.Route.Region.Summary + " · 核对通过后再加载网页。");
                            e.Browser = new BrowserControl(r.Route.Region);
                        }
                        // 即使在等待授权、复制文件或已有窗口运行时切换节点，也必须再次对照原基准。
                        Validate(r, token, target.Browser ? -1 : 0);
                        lock (gate) {
                            token.ThrowIfCancellationRequested();
                            entries.Add(e.SlotKey, e);
                            e.RelayAllowed = !target.Browser;
                        }
                        var args = target.Arguments(r.Relay.Port, controlledUdp ? UdpMode.ResidentialStun : UdpMode.BlockAll);
                        if (audit != null) args = "--start-minimized " + args;
                        if (!target.Browser) {
                            e.Job.Start(target.Program, args, null, target.BuildEnvironment(r.Relay.Port), target.WorkingDirectory);
                            if (target.Kind == AppKind.Antigravity && target.Prism != null && target.Prism.SplashReady)
                                e.SplashProcess = ObsidianPrism.StartSplashOverlay(target.Prism, target.Program);
                            if (target.IsInPlaceDesktop && e.Job.Finished(650) && e.Job.ActiveProcesses() == 0) {
                                int code = -1;
                                try { code = e.Job.Code; } catch { }
                                throw new Exception(target.DisplayName + " 未能正常启动（进程已退出，代码 0x" + code.ToString("X8") + "）。");
                            }
                        }
                        if (target.Browser) {
                            for (int attempt=0; ; attempt++) {
                                token.ThrowIfCancellationRequested();
                                e.Job.Start(target.Program,args,e.Browser,target.BuildEnvironment(r.Relay.Port),target.WorkingDirectory);
#if CHECKS
                                if (++TestBrowserStarts<=TestEarlyExits) e.Job.Shut();
#endif
                                try {
                                    e.Browser.Open(audit == null ? target.Url : "about:blank", () => {
                                        Validate(r, token, 0);
                                        lock (gate) { token.ThrowIfCancellationRequested(); e.RelayAllowed = true; }
                                    });
                                    break;
                                } catch (Exception err) {
                                    token.ThrowIfCancellationRequested();
                                    if (e.RelayAllowed || !e.Browser.BeforeTrafficAllowed ||
                                        (e.Browser.Fault==null && !(err.GetBaseException() is IOException))) throw;
                                    string code=e.Job.Finished(400) ? "0x"+e.Job.Code.ToString("X8") : "进程尚未退出";
                                    if (attempt!=0) throw new Exception(target.Name+" 两次在首条控制消息前断开（"+code+"）。未放行网页，请更新浏览器或改用另一浏览器。");
                                    report("重新连接隔离浏览器","首次启动管道断开，正在清理临时进程并重新校验。");
                                    // 沿用受限副本和原出口，旧作业清空前不创建新进程。
                                    if (!e.Job.Shut()) throw new Exception("无法确认旧浏览器已退出，已取消重试。");
                                    e.Browser.Dispose();
                                    e.Job.Dispose();
                                    token.WaitHandle.WaitOne(350);
                                    Validate(r, token, -1);
                                    e.Job=new WindowJob(target.SingleProcess);
                                    e.Browser=new BrowserControl(r.Route.Region);
                                }
                            }
                            if (e.Browser.FormattingWarning) e.StatusNote = "日期或数字格式存在差异";
                            if (audit != null) {
                                audit.Run(e.Browser, r.Route, r.UdpRelay, () => {
                                    Validate(r, token, -1);
                                    if (e.Browser.Fault != null) throw new Exception(e.Browser.Fault);
                                }, report);
                            }
#if CHECKS
                            if (InspectPage != null) {
                                if (audit != null) {
                                    var nav = e.Browser.Send("Page.navigate", new { url = target.Url }, e.Browser.MainPage);
                                    if (nav == null || nav.Str("errorText") != "") throw new Exception("IP123 检测页未能打开。");
                                }
                                InspectPage(e.Browser);
                                Validate(r, token, -1);
                                return "检测结束";
                            }
#endif
                            if (audit != null) return audit.Title;
                        }
                        if (target.Kind == AppKind.Curl) {
                            while (!e.Job.Finished(150)) token.ThrowIfCancellationRequested();
                            Validate(r, token, -1);
                            int code = e.Job.Code;
                            int opened = Volatile.Read(ref e.Tunnels);
                            string status = target.CurlStatus();
                            if (code == 22 && opened > 0)
                                throw new Exception("已通过住宅代理建立隧道，但网站对 HEAD 请求返回 " +
                                    (status.Length > 0 ? status : "HTTP 错误") + "。可换用支持 HEAD 的网址。");
                            if (code != 0 || opened == 0)
                                throw new Exception("HTTPS 检查失败（curl " + code + "，已建隧道 " + opened + "）。请检查代理线路和网站能否接受 HEAD 请求。");
                            return "HTTPS 检查通过，已核对本次出口。" + status;
                        }
                        token.ThrowIfCancellationRequested();
                        r.Route.RequireValid();
                        keep = true;
                        MonitorEntry(r, e);
                        FireChanged();
                        if (target.Kind == AppKind.Antigravity) {
                            string prismNote =
                                target.Prism != null && target.Prism.PluginReady && target.Prism.SplashReady ?
                                    "已联动 Obsidian Prism 光学注入与启动动画。" :
                                target.Prism != null && target.Prism.PluginReady ?
                                    "已联动 Obsidian Prism 光学注入（未启用启动动画）。" :
                                target.Prism != null && target.Prism.SplashReady ?
                                    "已联动启动动画（未检测到已启用的 Obsidian Prism 插件）。" :
                                    "未检测到 Obsidian Prism，已按普通隔离模式启动。";
                            return target.DisplayName + " · " + r.Core.Label + "隔离已生效，" + prismNote;
                        }
                        return target.DisplayName + " · " + r.Core.Label +
                            (target.IsInPlaceDesktop ?
                                "专线隔离已生效，仅经住宅代理联网。" :
                             controlledUdp ? " + 受控住宅 UDP 已生效，出口或 UDP 变化即停。" : "已生效，出口变化或复查失败时停止。");
                    } catch (OperationCanceledException) {
                        if (r.Failure != null) throw new Exception(r.Failure);
                        throw;
                    } finally {
                        if (!keep) {
                            bool clean = CleanupEntry(r, e);
                            if (!HasActive) clean = Finish(r) && clean;
                            FireChanged();
                            if (!clean) throw new Exception("已结束转发，但未能确认全部临时规则或文件已清理。");
                        }
                    }
                }
            }
        }

        void MonitorEntry(Run r, Entry entry) {
            Task.Run(async () => {
                try {
                    while (true) {
                        await Task.Delay(450, r.Token).ConfigureAwait(false);
                        string failure = null;
                        lock (gate) {
                            Entry found;
                            if (r != current || r.Stopping || !entries.TryGetValue(entry.SlotKey, out found) || found != entry) return;
                            bool exited = entry.IsDesktopApp ? (entry.Job.Finished(0) && entry.Job.ActiveProcesses() == 0) : entry.Job.Finished(0);
                            if (!exited) {
                                if (entry.Browser == null || entry.Browser.Fault == null) continue;
                                failure = entry.Browser.Fault;
                            }
                        }
                        lock (lifecycle) StopEntryLocked(r, entry, failure);
                        return;
                    }
                } catch (OperationCanceledException) { }
                  catch (Exception ex) { Cut(r, ex.Message); }
            });
        }

        bool CleanupEntry(Run r, Entry entry) {
            lock (gate) {
                entry.RelayAllowed = false;
                Entry existing;
                if (entries.TryGetValue(entry.SlotKey, out existing) && existing == entry) entries.Remove(entry.SlotKey);
            }
            bool stopped = true;
            if (entry.Job != null) {
                try { stopped = entry.Job.Shut(); }
                catch { stopped = false; }
                finally { entry.Job.Dispose(); }
            }
            if (entry.SplashProcess != null) {
                ObsidianPrism.StopSplashOverlay(entry.SplashProcess);
                entry.SplashProcess = null;
            }
            if (entry.Browser != null) entry.Browser.Dispose();
            if (!stopped) r.Unclean = true;
            bool removed = stopped;
            if (entry.Rules && stopped) {
                try { r.Guard.RemoveGroup(entry.GroupId); }
                catch { removed = false; Cut(r, "无法确认过滤规则已撤销，已停止本轮会话。"); }
            }
            bool clean = stopped && (entry.TempSessionId == null || Paths.DeleteSession(entry.TempSessionId));
            if (!clean) Dirty = true;
            return clean && removed;
        }

        bool Release(Run r) {
            if (r.Relay != null) r.Relay.Dispose();
            if (r.UdpRelay != null) r.UdpRelay.Dispose();
            lock (r.Stop) {
                if (!r.Token.IsCancellationRequested) r.Stop.Cancel();
                r.Stop.Dispose();
            }
            bool ready = r.Guard.Ready;
            try { r.Guard.Close(!r.Unclean); }
            catch { RulesLeft = true; }
            if (ready && !r.Guard.Cleared) RulesLeft = true;
            if (r.Owned && !Paths.DeleteSession(r.Id)) Dirty = true;
            return !RulesLeft && !Dirty;
        }

        bool Finish(Run r) {
            Cut(r, null);
            lock (gate) { if (current != r) return true; current = null; }
            return Release(r);
        }

        void StopEntryLocked(Run r, Entry entry, string failure) {
            Entry found;
            lock (gate) {
                if (r == null || r != current || r.Stopping || !entries.TryGetValue(entry.SlotKey, out found) || found != entry) return;
            }
            if (entries.Count == 1) Cut(r, null);
            bool clean = CleanupEntry(r, entry);
            if (!HasActive) clean = Finish(r) && clean;
            FireChanged();
            FireNotice(entry.DisplayName + " 已结束",
                !clean ? "未能确认全部规则或临时文件已清理。" : failure ??
                (HasActive ? "其他受控会话仍按原出口运行。" : "已停止出口复查，撤销临时规则并清理会话。"),
                !clean || failure != null);
        }

        internal void StopSlot(string slotKey) {
            Entry target; Run r;
            lock (gate) { if (!entries.TryGetValue(slotKey, out target)) return; r = current; }
            lock (lifecycle) StopEntryLocked(r, target, null);
        }

        internal void StopAll(string title = "已结束全部会话", string body = "已停止出口复查，撤销临时规则并清理会话。", bool error = false) {
            Run r;
            lock (gate) r = current;
            Cut(r, null);
            lock (lifecycle) StopLocked(r, title, body, error);
        }

        void StopLocked(Run r, string title, string body, bool error) {
            List<Entry> remaining;
            lock (gate) {
                if (r == null || current != r) return;
                remaining = new List<Entry>(entries.Values);
            }
            bool clean = true;
            foreach (var e in remaining) clean = CleanupEntry(r, e) && clean;
            clean = Finish(r) && clean;
            if (r.Failure != null) {
                title = "已切断中转并结束受控会话";
                body = r.Failure;
                error = true;
            }
            FireChanged();
            FireNotice(title ?? "会话已停止", (body ?? "") + (clean ? "" : " 部分规则或临时文件未确认清理。"), error || !clean);
        }

        public void Dispose() {
            lock (lifecycle) {
                if (disposed) return;
                disposed = true;
                StopAll();
            }
        }

        internal static string RunSelfTest(Action<string, string> report, CancellationToken cancel) {
            if (Guard.Elevated) throw new Exception("请以普通用户身份双击净窗，只有设置网络限制时才需要授权。");
            string id = Guid.NewGuid().ToString("N");
            Paths.CreateSession(id);
            string dir = Paths.Dir(id);
            Relay relay = null;
            Guard guard = null;
            bool ok = false;
            try {
                cancel.ThrowIfCancellationRequested();
                relay = new Relay(null);
                guard = new Guard();
                report("等待 Windows 授权", "仅对临时探测程序下发 WFP 规则并即时撤销");
                guard.Start();
                cancel.ThrowIfCancellationRequested();
                report("验证浏览器严格隔离规则", "测试指定端口放行与其他端口/地址/UDP/IPv6 拒绝");
                Probe.VerifyStrict(guard, dir, relay.Port);
                cancel.ThrowIfCancellationRequested();
                report("验证受控 STUN UDP 隔离规则", "测试白名单回环 STUN 放行与外网/非白名单 UDP 拒绝");
                Probe.VerifyControlledUdp(guard, dir, relay.Port, StunCatalog.SlotCount);
                cancel.ThrowIfCancellationRequested();
                report("验证桌面端专线隔离规则", "测试保留回环 IPC 并封堵外网、IPv6、UDP 与 DNS 53");
                Probe.VerifyIpc(guard, dir, relay.Port, 0);
                cancel.ThrowIfCancellationRequested();
                ok = true;
                return "严格模式、受控 UDP 模式与桌面端专线 WFP 规则均通过。外网 IPv4/IPv6、非白名单 UDP 与 DNS 53 均被内核拒绝。";
            } finally {
                if (relay != null) relay.Dispose();
                if (guard != null) guard.Close(true);
                bool deleted = Paths.DeleteSession(id);
                if (ok && (!deleted || (guard != null && !guard.Cleared)))
                    throw new Exception("自检通过，但临时清理未完成。");
            }
        }

    }
}
