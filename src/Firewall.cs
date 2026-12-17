using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace Jing {
    internal enum FilterMode {
        StrictSinglePort = 0,
        DesktopAppIpc = 1,
        BrowserControlledUdp = 2,
        CustomDesktopIpc = 3
    }

    // 只使用阻止规则。按程序完整路径与会话分组动态管理，不写全局允许规则，不改任何网卡。
    internal sealed class Filters : IDisposable {
        [StructLayout(LayoutKind.Sequential)] struct Display {
            [MarshalAs(UnmanagedType.LPWStr)] public string name;
            [MarshalAs(UnmanagedType.LPWStr)] public string description;
        }
        [StructLayout(LayoutKind.Sequential)] struct Blob { public uint count; public IntPtr ptr; }
        [StructLayout(LayoutKind.Sequential)] struct Val {
            public uint type;
            public IntPtr data;
            internal Val(uint type, IntPtr data) { this.type = type; this.data = data; }
        }
        [StructLayout(LayoutKind.Sequential)] struct Range {
            public Val low;
            public Val high;
            internal Range(uint type, IntPtr lowVal, IntPtr highVal) {
                low = new Val(type, lowVal);
                high = new Val(type, highVal);
            }
        }
        [StructLayout(LayoutKind.Sequential)] struct Condition {
            public Guid key; public uint match; public Val value;
            internal Condition(Guid key, uint match, uint type, IntPtr data) {
                this.key = key; this.match = match; this.value = new Val(type, data);
            }
        }
        [StructLayout(LayoutKind.Sequential)] struct ActionData { public uint type; public Guid key; }
        [StructLayout(LayoutKind.Sequential)] struct Filter {
            public Guid key; public Display info; public uint flags; public IntPtr provider;
            public Blob providerData; public Guid layer; public Guid sub; public Val weight;
            public uint count; public IntPtr conditions; public ActionData action;
            public ulong raw1, raw2; public IntPtr reserved; public ulong id; public Val effective;
        }
        [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, IntPtr session, out IntPtr handle);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr handle);
        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr id);
        [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr ptr);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionAbort0(IntPtr engine);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter f, IntPtr sd, out ulong id);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetById0(IntPtr engine, ulong id, out IntPtr data);
        [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);

        static readonly Guid v4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        static readonly Guid v6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        static readonly Guid inbound4 = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        static readonly Guid inbound6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        static readonly Guid bind4 = new Guid("1247d66d-0b60-4a15-8d44-7155d0f53a0c");
        static readonly Guid bind6 = new Guid("55a650e1-5f0a-4eca-a653-88f53b26aa8c");
        static readonly Guid sub = new Guid("eebecc03-ced4-4380-819a-2734397b2b74");
        static readonly Guid app = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
        static readonly Guid address = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        static readonly Guid proto = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        static readonly Guid port = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");

        IntPtr engine;
        readonly Dictionary<string, Dictionary<ulong, Guid>> groups = new Dictionary<string, Dictionary<ulong, Guid>>(StringComparer.Ordinal);

        static void Verify(uint rc) {
            if (rc != 0) throw new Exception("Windows 网络限制失败（0x" + rc.ToString("X8") + "）。");
        }
        internal static bool Layout() {
            return IntPtr.Size == 8 && Marshal.SizeOf(typeof(Condition)) == 40 && Marshal.SizeOf(typeof(Filter)) == 200
                && Marshal.SizeOf(typeof(Range)) == 32
                && Marshal.OffsetOf(typeof(Filter), "action").ToInt32() == 128 && Marshal.OffsetOf(typeof(Filter), "raw1").ToInt32() == 152;
        }
        internal static bool AppIdValid(string path) {
            IntPtr p;
            Verify(FwpmGetAppIdFromFileName0(path, out p));
            try { return p != IntPtr.Zero && Marshal.ReadInt32(p) > 2; } finally { FwpmFreeMemory0(ref p); }
        }
        internal Filters() {
            if (!Layout()) throw new Exception("需要 64 位 Windows。");
            Verify(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out engine));
        }

        internal void AddGroup(string groupId, string[] targets, int allowedPort, FilterMode mode, int extraParam) {
            if (String.IsNullOrWhiteSpace(groupId) || groups.ContainsKey(groupId)) throw new Exception("过滤分组标识冲突。");
            if (allowedPort < 1024 || allowedPort > 65535 || targets == null || targets.Length < 1) throw new Exception("本机端口或目标路径不可用。");
            if (mode == FilterMode.BrowserControlledUdp && (extraParam < 1 || extraParam > 32)) throw new Exception("受控 UDP 槽位数量无效。");
            var added = new Dictionary<ulong, Guid>();
            IntPtr rangeProtoMid = IntPtr.Zero, rangePortMid = IntPtr.Zero;
            if (mode == FilterMode.BrowserControlledUdp) {
                rangeProtoMid = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Range)));
                rangePortMid = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Range)));
                Marshal.StructureToPtr(new Range(1, new IntPtr(7), new IntPtr(16)), rangeProtoMid, false);
                Marshal.StructureToPtr(new Range(2, new IntPtr(3479), new IntPtr(19301)), rangePortMid, false);
            }
            Verify(FwpmTransactionBegin0(engine, 0));
            try {
                foreach (string path in targets) {
                    IntPtr id;
                    Verify(FwpmGetAppIdFromFileName0(path, out id));
                    try {
                        var a = new Condition(app, 0, 12, id);
                        if (mode == FilterMode.StrictSinglePort) {
                            Add(added, v4, a, new Condition(address, 10, 3, new IntPtr(0x7f000001)));
                            Add(added, v4, a, new Condition(proto, 10, 1, new IntPtr(6)));
                            Add(added, v4, a, new Condition(port, 10, 2, new IntPtr(allowedPort)));
                            Add(added, v6, a);
                            Add(added, inbound4, a);
                            Add(added, inbound6, a);
                            Add(added, bind4, a, new Condition(proto, 0, 1, new IntPtr(17)));
                            Add(added, bind6, a, new Condition(proto, 0, 1, new IntPtr(17)));
                        } else if (mode == FilterMode.BrowserControlledUdp) {
                            // 浏览器受控 STUN UDP 模式：仅放行 127.0.0.1 TCP allowedPort 与 127.18.0.1..N UDP {3478,19302}。
                            // 每个过滤条件不复用同一 fieldKey，避免 WFP 同键 OR 语义；全部外网 IPv4、非白名单回环及全部 IPv6 仍由内核阻断。
                            uint minUdp = StunCatalog.BaseAddress;
                            uint maxUdp = StunCatalog.BaseAddress + (uint)(extraParam - 1);
                            Add(added, v4, a, new Condition(proto, 2, 1, new IntPtr(6)));
                            Add(added, v4, a, new Condition(proto, 5, 0x102, rangeProtoMid));
                            Add(added, v4, a, new Condition(proto, 1, 1, new IntPtr(17)));
                            Add(added, v4, a, new Condition(proto, 0, 1, new IntPtr(6)), new Condition(address, 10, 3, new IntPtr(0x7f000001)));
                            Add(added, v4, a, new Condition(proto, 0, 1, new IntPtr(6)), new Condition(port, 10, 2, new IntPtr(allowedPort)));
                            Add(added, v4, a, new Condition(proto, 0, 1, new IntPtr(17)), new Condition(address, 2, 3, new IntPtr(unchecked((int)minUdp))));
                            Add(added, v4, a, new Condition(proto, 0, 1, new IntPtr(17)), new Condition(address, 1, 3, new IntPtr(unchecked((int)maxUdp))));
                            Add(added, v4, a, new Condition(proto, 0, 1, new IntPtr(17)), new Condition(port, 2, 2, new IntPtr(3478)));
                            Add(added, v4, a, new Condition(proto, 0, 1, new IntPtr(17)), new Condition(port, 5, 0x102, rangePortMid));
                            Add(added, v4, a, new Condition(proto, 0, 1, new IntPtr(17)), new Condition(port, 1, 2, new IntPtr(19302)));
                            Add(added, inbound4, a, new Condition(proto, 10, 1, new IntPtr(17)));
                            Add(added, inbound4, a, new Condition(address, 2, 3, new IntPtr(unchecked((int)minUdp))));
                            Add(added, inbound4, a, new Condition(address, 1, 3, new IntPtr(unchecked((int)maxUdp))));
                            Add(added, inbound4, a, new Condition(port, 2, 2, new IntPtr(3478)));
                            Add(added, inbound4, a, new Condition(port, 5, 0x102, rangePortMid));
                            Add(added, inbound4, a, new Condition(port, 1, 2, new IntPtr(19302)));
                            Add(added, v6, a);
                            Add(added, inbound6, a);
                            Add(added, bind6, a, new Condition(proto, 0, 1, new IntPtr(17)));
                        } else {
                            // AI 桌面应用隔离模式：封堵一切非回环 IPv4、所有非 TCP、所有 IPv6、所有 UDP、
                            // 回环 DNS 53 以及额外禁止端口，同时保留必需的 127.0.0.1 本地 TCP IPC。
                            Add(added, v4, a, new Condition(address, 10, 3, new IntPtr(0x7f000001)));
                            Add(added, v4, a, new Condition(proto, 10, 1, new IntPtr(6)));
                            Add(added, v4, a, new Condition(port, 0, 2, new IntPtr(53)));
                            if (extraParam >= 1 && extraParam <= 65535 && extraParam != allowedPort && extraParam != 53)
                                Add(added, v4, a, new Condition(port, 0, 2, new IntPtr(extraParam)));
                            Add(added, v6, a);
                            Add(added, inbound4, a, new Condition(address, 10, 3, new IntPtr(0x7f000001)));
                            Add(added, inbound6, a);
                            Add(added, bind4, a, new Condition(proto, 0, 1, new IntPtr(17)));
                            Add(added, bind6, a, new Condition(proto, 0, 1, new IntPtr(17)));
                        }
                    } finally { FwpmFreeMemory0(ref id); }
                }
                Verify(FwpmTransactionCommit0(engine));
                groups[groupId] = added;
            } catch {
                FwpmTransactionAbort0(engine);
                throw;
            } finally {
                if (rangeProtoMid != IntPtr.Zero) Marshal.FreeHGlobal(rangeProtoMid);
                if (rangePortMid != IntPtr.Zero) Marshal.FreeHGlobal(rangePortMid);
            }
            Check();
        }

        void Add(Dictionary<ulong, Guid> bag, Guid layer, params Condition[] list) {
            Filter f = new Filter();
            f.key = Guid.NewGuid();
            f.info.name = "净窗 · 网络隔离";
            f.info.description = "阻止受控程序绕过净窗代理直连外网、IPv6、UDP 或本机 DNS";
            f.layer = layer; f.sub = sub; f.action.type = 0x1001;
            f.count = (uint)list.Length; int size = Marshal.SizeOf(typeof(Condition));
            f.conditions = Marshal.AllocHGlobal(size * list.Length);
            try {
                for (int i = 0; i < list.Length; i++) Marshal.StructureToPtr(list[i], IntPtr.Add(f.conditions, i * size), false);
                ulong n; Verify(FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out n)); bag.Add(n, f.key);
            } finally { Marshal.FreeHGlobal(f.conditions); }
        }

        internal void Check() {
            foreach (var group in groups.Values) {
                foreach (var pair in group) {
                    IntPtr p; Verify(FwpmFilterGetById0(engine, pair.Key, out p));
                    try {
                        Filter f = (Filter)Marshal.PtrToStructure(p, typeof(Filter));
                        if (f.key != pair.Value || f.action.type != 0x1001 || (f.flags & 32) != 0)
                            throw new Exception("Windows 限制校验失败。");
                    } finally { FwpmFreeMemory0(ref p); }
                }
            }
        }

        void DeleteSet(Dictionary<ulong, Guid> bag) {
            foreach (var pair in bag) {
                IntPtr p;
                uint result = FwpmFilterGetById0(engine, pair.Key, out p);
                if (result == 0x80320003) continue;
                Verify(result);
                try {
                    if (((Filter)Marshal.PtrToStructure(p, typeof(Filter))).key != pair.Value)
                        throw new Exception("过滤规则已变更。");
                } finally { FwpmFreeMemory0(ref p); }
                Verify(FwpmFilterDeleteById0(engine, pair.Key));
            }
        }

        // 事务提交后再按本轮记录的 ID 逐项确认，不枚举或删除其他软件的规则。
        void VerifyRemoved(Dictionary<ulong, Guid> bag) {
            foreach (var pair in bag) {
                IntPtr found;
                uint result = FwpmFilterGetById0(engine, pair.Key, out found);
                if (result == 0x80320003) continue; // FWP_E_FILTER_NOT_FOUND
                Verify(result);
                try {
                    if (((Filter)Marshal.PtrToStructure(found, typeof(Filter))).key == pair.Value)
                        throw new Exception("未确认净窗临时规则已撤销。");
                } finally { FwpmFreeMemory0(ref found); }
            }
        }

        internal void RemoveGroup(string groupId) {
            Dictionary<ulong, Guid> bag;
            if (!groups.TryGetValue(groupId, out bag)) return;
            Verify(FwpmTransactionBegin0(engine, 0));
            bool committed = false;
            try {
                DeleteSet(bag);
                Verify(FwpmTransactionCommit0(engine));
                committed = true;
                VerifyRemoved(bag);
                groups.Remove(groupId);
            } catch { if (!committed) FwpmTransactionAbort0(engine); throw; }
        }

        internal void RemoveAll() {
            if (groups.Count == 0) return;
            Verify(FwpmTransactionBegin0(engine, 0));
            bool committed = false;
            try {
                foreach (var bag in groups.Values) DeleteSet(bag);
                Verify(FwpmTransactionCommit0(engine));
                committed = true;
                foreach (var bag in groups.Values) VerifyRemoved(bag);
                groups.Clear();
            } catch { if (!committed) FwpmTransactionAbort0(engine); throw; }
        }

        public void Dispose() {
            if (engine != IntPtr.Zero) { FwpmEngineClose0(engine); engine = IntPtr.Zero; }
        }
    }

    // 共享提权守护进程：单次 UAC 即可为多个并发隔离会话动态增删 WFP 规则。
    internal sealed class Guard : IDisposable {
        [DllImport("kernel32.dll")] static extern bool GetNamedPipeClientProcessId(SafePipeHandle handle, out uint id);
        [DllImport("kernel32.dll")] static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint id);
        internal static bool Elevated { get { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } }

        readonly string ticket = Guid.NewGuid().ToString("N");
        readonly object rpc = new object();
        NamedPipeServerStream pipe; BinaryReader reader; BinaryWriter writer; Process child;
        internal bool Ready { get; private set; }
        internal bool Cleared { get; private set; }

        internal void Start() {
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User, PipeAccessRights.FullControl, AccessControlType.Allow));
            pipe = new NamedPipeServerStream("Jing-" + ticket, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security);
            IAsyncResult wait = pipe.BeginWaitForConnection(null, null);
            try {
                child = Process.Start(new ProcessStartInfo(Paths.Self, "--guard " + ticket + " " + Process.GetCurrentProcess().Id) {
                    UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.SystemDirectory
                });
            } catch (Win32Exception e) {
                if (e.NativeErrorCode == 1223) throw new Exception("已取消管理员授权，未启动目标程序。");
                throw;
            }
            if (child == null || !wait.AsyncWaitHandle.WaitOne(30000)) throw new Exception("权限检查超时，未启动目标程序。");
            pipe.EndWaitForConnection(wait); uint pid;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out pid) || pid != child.Id) throw new Exception("守护进程校验失败。");
            writer = new BinaryWriter(pipe); reader = new BinaryReader(pipe);
            string hello = Receive();
            if (hello != "HELLO") throw new Exception(hello);
            Ready = true;
        }

        string Receive() {
            var t = Task.Run(() => reader.ReadString());
            if (!t.Wait(10000)) throw new Exception("网络守护进程未响应。");
            return t.Result;
        }

        internal void AddGroup(string groupId, FilterMode mode, int allowedPort, int blockedLoopbackPort, string[] paths) {
            lock (rpc) {
                if (!Ready || child.HasExited) throw new Exception("网络守护进程已退出。");
                writer.Write((byte)3);
                writer.Write(groupId);
                writer.Write((int)mode);
                writer.Write(allowedPort);
                writer.Write(blockedLoopbackPort);
                writer.Write(paths.Length);
                for (int i = 0; i < paths.Length; i++) writer.Write(paths[i]);
                writer.Flush();
                string reply = Receive();
                if (reply != "OK") throw new Exception(reply);
            }
        }

        internal void RemoveGroup(string groupId) {
            lock (rpc) {
                if (!Ready || child.HasExited) return;
                writer.Write((byte)4);
                writer.Write(groupId);
                writer.Flush();
                string reply = Receive();
                if (reply != "OK") throw new Exception(reply);
            }
        }

        internal void Check() {
            lock (rpc) {
                if (!Ready || child.HasExited) throw new Exception("网络守护进程已退出。");
                writer.Write((byte)1); writer.Flush();
                if (Receive() != "OK") throw new Exception("网络限制已失效。");
            }
        }

        internal void Close(bool safe) {
            lock (rpc) {
                if (safe && Ready) {
                    try {
                        writer.Write((byte)2); writer.Flush();
                        Cleared = Receive() == "DONE";
                    } catch { }
                }
                Dispose();
            }
        }

        public void Dispose() {
            Ready = false;
            if (pipe != null) { pipe.Dispose(); pipe = null; }
            if (child != null) { child.Dispose(); child = null; }
        }

        internal static bool IsProbeInsideSessions(string path) {
            try {
                string full = Path.GetFullPath(path);
                if (!File.Exists(full)) return false;
                if (!String.Equals(Path.GetFileName(full), "JingProbe.exe", StringComparison.OrdinalIgnoreCase)) return false;
                string parent = Path.GetDirectoryName(full);
                if (String.IsNullOrEmpty(parent)) return false;
                Guid g;
                if (!Guid.TryParseExact(Path.GetFileName(parent), "N", out g)) return false;
                string sessionsDir = Path.GetDirectoryName(parent);
                if (String.IsNullOrEmpty(sessionsDir) || !String.Equals(Path.GetFileName(sessionsDir), "Sessions", StringComparison.OrdinalIgnoreCase)) return false;
                string appDir = Path.GetDirectoryName(sessionsDir);
                string expectedAppDir = Path.GetFileName(Path.GetDirectoryName(Paths.Root));
                if (String.IsNullOrEmpty(appDir) || !String.Equals(Path.GetFileName(appDir), expectedAppDir, StringComparison.OrdinalIgnoreCase)) return false;
                for (string p = full; p != null; p = Path.GetDirectoryName(p)) Paths.NotLink(p);
                return File.Exists(Path.Combine(parent, ".jing-session"));
            } catch { return false; }
        }

        internal static void ValidateGuardPaths(FilterMode mode, string[] paths) {
            if (mode != FilterMode.StrictSinglePort && mode != FilterMode.BrowserControlledUdp &&
                mode != FilterMode.DesktopAppIpc && mode != FilterMode.CustomDesktopIpc)
                throw new Exception("不支持的过滤规则模式。");
            if (paths == null || paths.Length < 1 || paths.Length > 64) throw new Exception("规则路径数量超出限制。");
            for (int i = 0; i < paths.Length; i++) {
                string full = Path.GetFullPath(paths[i]);
                if (IsProbeInsideSessions(full)) continue;
                if (mode == FilterMode.DesktopAppIpc) {
                    AppCatalog.ValidateGuardDesktopTarget(full);
                    continue;
                }
                if (mode == FilterMode.CustomDesktopIpc) {
                    AppCatalog.ValidateGuardCustomTarget(full);
                    continue;
                }
                Paths.CheckInside(full);
                string file = Path.GetFileName(full).ToLowerInvariant();
                if (!Paths.SupportedSessionCopy(file)) throw new Exception("不支持此临时副本路径。");
                if (mode == FilterMode.BrowserControlledUdp && !Paths.Browser(file))
                    throw new Exception("受控 UDP 规则仅允许用于独立浏览器副本。");
                string rel = full.Substring(Paths.Root.Length + 1);
                string[] pieces = rel.Split(Path.DirectorySeparatorChar);
                Guid id;
                if ((pieces.Length != 3 && pieces.Length != 4) || !Guid.TryParseExact(pieces[0], "N", out id) ||
                    !String.Equals(pieces[1], "App", StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(Path.Combine(Paths.Dir(pieces[0]), ".jing-session")))
                    throw new Exception("未确认临时副本所属的隔离会话。");
            }
        }

        // 提权进程只校验并管理受信任路径的 WFP 阻止规则；不启动用户程序，不访问外网。
        internal static int Serve(string[] args) {
            Guid ticketId; int parentId;
            if (!Elevated || args.Length != 3 || !Guid.TryParseExact(args[1], "N", out ticketId) || !int.TryParse(args[2], out parentId)) return 2;
            using (var parent = Process.GetProcessById(parentId))
            using (var p = new NamedPipeClientStream(".", "Jing-" + ticketId.ToString("N"), PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification)) {
                p.Connect(8000); uint pid;
                if (!GetNamedPipeServerProcessId(p.SafePipeHandle, out pid) || pid != parentId ||
                   !String.Equals(parent.MainModule.FileName, Paths.Self, StringComparison.OrdinalIgnoreCase)) return 3;
                BinaryReader r = new BinaryReader(p); BinaryWriter w = new BinaryWriter(p);
                try {
                    using (var f = new Filters()) {
                        w.Write("HELLO"); w.Flush();
                        try {
                            for (; ; ) {
                                int cmd = r.ReadByte();
                                if (cmd == 1) {
                                    f.Check();
                                    w.Write("OK"); w.Flush();
                                } else if (cmd == 2) {
                                    f.RemoveAll();
                                    w.Write("DONE"); w.Flush();
                                    return 0;
                                } else if (cmd == 3) {
                                    string groupId = r.ReadString();
                                    int rawMode = r.ReadInt32();
                                    int allowedPort = r.ReadInt32();
                                    int blockedPort = r.ReadInt32();
                                    int count = r.ReadInt32();
                                    if (count < 1 || count > 64 || (rawMode != 0 && rawMode != 1 && rawMode != 2 && rawMode != 3)) {
                                        w.Write("无效的规则参数。"); w.Flush();
                                        continue;
                                    }
                                    var list = new string[count];
                                    for (int i = 0; i < count; i++) list[i] = r.ReadString();
                                    try {
                                        FilterMode mode = (FilterMode)rawMode;
                                        ValidateGuardPaths(mode, list);
                                        f.AddGroup(groupId, list, allowedPort, mode, blockedPort);
                                        w.Write("OK"); w.Flush();
                                    } catch (Exception ex) {
                                        w.Write(ex.GetBaseException().Message); w.Flush();
                                    }
                                } else if (cmd == 4) {
                                    string groupId = r.ReadString();
                                    try {
                                        f.RemoveGroup(groupId);
                                        w.Write("OK"); w.Flush();
                                    } catch (Exception ex) {
                                        w.Write(ex.GetBaseException().Message); w.Flush();
                                    }
                                } else {
                                    return 5;
                                }
                            }
                        } catch {
                            // 若父进程已退出，内核 JobObject 会终止全部受控子进程，稍候撤销规则以免残留阻塞。
                            if (parent.WaitForExit(3000)) {
                                Thread.Sleep(1000);
                                try { f.RemoveAll(); } catch { }
                            }
                            throw;
                        }
                    }
                } catch (Exception e) {
                    try { w.Write(e.GetBaseException().Message); w.Flush(); } catch { }
                    return 4;
                }
            }
        }
    }
}
