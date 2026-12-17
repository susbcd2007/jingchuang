using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace Jing {
    internal enum AppKind {
        Edge,
        Chrome,
        Codex,
        Antigravity,
        Claude,
        Curl,
        WinScp,
        Custom
    }

    internal sealed class CustomAppItem {
        internal string Name;
        internal string ExecutablePath;
    }

    internal static class CustomAppStore {
        static string StorePath {
            get { return Path.Combine(Residential.DataDir, "custom-apps.v1.json"); }
        }

        internal static List<CustomAppItem> Load() {
            var list = new List<CustomAppItem>();
            try {
                string path = StorePath;
                if (!File.Exists(path)) return list;
                Residential.VerifyPath(path);
                string json = File.ReadAllText(path, Encoding.UTF8);
                var map = JsonMap.Read(json);
                object itemsObj;
                if (map == null || !map.TryGetValue("apps", out itemsObj)) return list;
                var seq = itemsObj as System.Collections.IEnumerable;
                if (seq == null || itemsObj is string) return list;
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (object item in seq) {
                    var d = item as Dictionary<string, object>;
                    if (d == null) continue;
                    string exe = (d.Str("path") ?? "").Trim();
                    string name = (d.Str("name") ?? "").Trim();
                    if (String.IsNullOrEmpty(exe) || !seen.Add(exe)) continue;
                    if (String.IsNullOrEmpty(name)) name = Path.GetFileNameWithoutExtension(exe);
                    list.Add(new CustomAppItem { Name = name, ExecutablePath = exe });
                    if (list.Count >= 12) break;
                }
            } catch { }
            return list;
        }

        internal static void Save(List<CustomAppItem> items) {
            string path = StorePath;
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            Residential.VerifyPath(path);
            var arr = new List<Dictionary<string, object>>();
            if (items != null) {
                for (int i = 0; i < items.Count && i < 12; i++) {
                    arr.Add(new Dictionary<string, object> {
                        { "name", items[i].Name ?? "" },
                        { "path", items[i].ExecutablePath ?? "" }
                    });
                }
            }
            var ser = new System.Web.Script.Serialization.JavaScriptSerializer();
            string json = ser.Serialize(new Dictionary<string, object> { { "apps", arr } });
            string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            bool created = false;
            try {
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                created = true;
                if (File.Exists(path)) File.Replace(tmp, path, null);
                else File.Move(tmp, path);
                created = false;
            } finally { if (created) try { File.Delete(tmp); } catch { } }
        }

        internal static void AddOrUpdate(string fullPath) {
            string normalized = AppCatalog.ValidateGuardCustomTarget(fullPath);
            var list = Load();
            string name = Path.GetFileNameWithoutExtension(normalized);
            try {
                var vi = FileVersionInfo.GetVersionInfo(normalized);
                if (!String.IsNullOrWhiteSpace(vi.ProductName) && vi.ProductName.Trim().Length <= 32)
                    name = vi.ProductName.Trim();
            } catch { }
            list.RemoveAll(x => String.Equals(x.ExecutablePath, normalized, StringComparison.OrdinalIgnoreCase));
            list.Insert(0, new CustomAppItem { Name = name, ExecutablePath = normalized });
            if (list.Count > 12) list = list.GetRange(0, 12);
            Save(list);
        }

        internal static void Remove(string fullPath) {
            var list = Load();
            if (list.RemoveAll(x => String.Equals(x.ExecutablePath, fullPath, StringComparison.OrdinalIgnoreCase)) > 0)
                Save(list);
        }
    }

    internal sealed class AppDescriptor {
        internal AppKind Kind;
        internal string SlotKey;
        internal string DisplayName;
        internal string Subtitle;
        internal string Publisher;
        internal string ExecutablePath;
        internal string InstallRoot;
        internal bool NeedsUrl;
        internal bool IsInPlaceDesktop;
        internal bool Installed { get { return !String.IsNullOrEmpty(ExecutablePath) && File.Exists(ExecutablePath); } }
    }

    internal static class Paths {
        internal static string Self { get { return System.Reflection.Assembly.GetExecutingAssembly().Location; } }
        internal static string Root { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "JingChuang-Residential", "Sessions"); } }
        internal static string Dir(string id) {
            Guid value;
            if (!Guid.TryParseExact(id, "N", out value)) throw new Exception("会话标识无效。");
            return Path.Combine(Root, value.ToString("N"));
        }
        internal static bool SupportedSessionCopy(string name) {
            return name == "chrome.exe" || name == "msedge.exe" || name == "curl.exe" || name == "winscp.exe";
        }
        internal static bool Supported(string name) {
            return SupportedSessionCopy(name) || name == "antigravity.exe" || name == "claude.exe" || name == "chatgpt.exe" || name == "codex.exe";
        }
        internal static bool Browser(string name) { return name == "chrome.exe" || name == "msedge.exe"; }
        internal static string DefaultBrowser() {
            string path = InstalledBrowser(false);
            if (path == null) throw new Exception("未找到 Google Chrome。可在“其他软件…”中选择 Edge。");
            return path;
        }
        internal static string InstalledBrowser(bool edge) {
            foreach (var location in new[] { Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.LocalApplicationData }) {
                string root = Environment.GetFolderPath(location);
                if (String.IsNullOrWhiteSpace(root)) continue;
                string path = Path.Combine(root, edge ? @"Microsoft\Edge\Application\msedge.exe" : @"Google\Chrome\Application\chrome.exe");
                if (File.Exists(path)) return path;
            }
            return null;
        }
        internal static void NotLink(string path) {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new Exception("为避免路径指向其他目录，禁止使用链接。");
        }
        internal static void CheckInside(string path) {
            string full = Path.GetFullPath(path);
            if (!File.Exists(full) || !full.StartsWith(Root + "\\", StringComparison.OrdinalIgnoreCase))
                throw new Exception("目标程序不在临时目录中。");
            for (string p = full; p != null; p = Path.GetDirectoryName(p)) NotLink(p);
        }
        internal static void CreateSession(string id) {
            Directory.CreateDirectory(Root);
            for (string p = Root; p != null; p = Path.GetDirectoryName(p)) NotLink(p);
            string folder = Dir(id);
            if (Directory.Exists(folder)) throw new Exception("会话已存在。");
            Directory.CreateDirectory(folder);
            File.WriteAllText(Path.Combine(folder, ".jing-session"), id, Encoding.ASCII);
            File.Copy(Self, Path.Combine(folder, "JingProbe.exe"));
        }
        static void RemoveFolder(string path) {
            NotLink(path);
            foreach (var file in Directory.GetFiles(path)) {
                if (Path.GetFileName(file) == ".jing-session") continue;
                NotLink(file); File.Delete(file);
            }
            foreach (var folder in Directory.GetDirectories(path)) {
                if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0) Directory.Delete(folder, false);
                else RemoveFolder(folder);
            }
            var mark = Path.Combine(path, ".jing-session");
            if (File.Exists(mark)) File.Delete(mark);
            Directory.Delete(path, false);
        }
        internal static bool DeleteSession(string id) {
            string folder = Dir(id);
            for (int i = 0; i < 8; i++) {
                if (!Directory.Exists(folder)) return true;
                try {
                    for (string p = folder; p != null; p = Path.GetDirectoryName(p)) NotLink(p);
                    string mark = Path.Combine(folder, ".jing-session");
                    NotLink(mark);
                    if (new FileInfo(mark).Length != 32 || File.ReadAllText(mark) != id) return false;
                    RemoveFolder(folder); return true;
                } catch { Thread.Sleep(180); }
            }
            return false;
        }
        internal static bool Cleanup() {
            try {
                if (!Directory.Exists(Root)) return true;
                NotLink(Root); bool ok = true;
                foreach (string folder in Directory.GetDirectories(Root)) {
                    Guid g; string id = Path.GetFileName(folder);
                    if (Guid.TryParseExact(id, "N", out g) && File.Exists(Path.Combine(folder, ".jing-session"))) ok = DeleteSession(id) && ok;
                }
                return ok;
            } catch { return false; }
        }
    }

    internal static class Signature {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct FileInfoData {
            public uint size;
            [MarshalAs(UnmanagedType.LPWStr)] public string file;
            public IntPtr handle, knownSubject;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData {
            public uint size;
            public IntPtr callback, client;
            public uint ui, revoke, choice;
            public IntPtr file;
            public uint stateAction;
            public IntPtr state, url;
            public uint flags, context;
            public IntPtr signature;
        }
        [DllImport("wintrust.dll", ExactSpelling = true)] static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);

        internal static bool Valid(string path) {
            Guid g = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
            var item = new FileInfoData { size = (uint)Marshal.SizeOf(typeof(FileInfoData)), file = path };
            IntPtr p = Marshal.AllocHGlobal((int)item.size);
            Marshal.StructureToPtr(item, p, false);
            var data = new TrustData { size = (uint)Marshal.SizeOf(typeof(TrustData)), ui = 2, choice = 1, file = p, stateAction = 1, flags = 0x1010 };
            try { return WinVerifyTrust(new IntPtr(-1), ref g, ref data) == 0; }
            finally {
                data.stateAction = 2; WinVerifyTrust(new IntPtr(-1), ref g, ref data);
                Marshal.DestroyStructure(p, typeof(FileInfoData)); Marshal.FreeHGlobal(p);
            }
        }

        internal static string SignerName(string path) {
            using (var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path)))
                return cert.GetNameInfo(X509NameType.SimpleName, false) ?? "";
        }

        internal static void Require(string path, AppKind kind) {
            if (!Valid(path)) throw new Exception("Windows 无法离线验证程序签名，已拒绝启动。");
            var info = FileVersionInfo.GetVersionInfo(path);
            string signer = SignerName(path);
            string orig = info.OriginalFilename ?? "";
            string prod = info.ProductName ?? "";
            bool ok = false;
            switch (kind) {
                case AppKind.Chrome:
                    ok = signer == "Google LLC" && String.Equals(orig, "chrome.exe", StringComparison.OrdinalIgnoreCase);
                    break;
                case AppKind.Edge:
                    ok = signer == "Microsoft Corporation" && String.Equals(orig, "msedge.exe", StringComparison.OrdinalIgnoreCase);
                    break;
                case AppKind.Curl:
                    ok = signer.StartsWith("Microsoft ", StringComparison.Ordinal) && String.Equals(orig, "curl.exe", StringComparison.OrdinalIgnoreCase);
                    break;
                case AppKind.WinScp:
                    ok = (signer == "Martin Prikryl" || signer == "Martin Přikryl") && String.Equals(orig, "winscp.exe", StringComparison.OrdinalIgnoreCase);
                    break;
                case AppKind.Antigravity:
                    ok = signer == "Google LLC" && (String.Equals(prod, "Antigravity", StringComparison.OrdinalIgnoreCase) || String.Equals(Path.GetFileName(path), "Antigravity.exe", StringComparison.OrdinalIgnoreCase));
                    break;
                case AppKind.Claude:
                    ok = signer == "Anthropic, PBC" && String.Equals(orig, "claude.exe", StringComparison.OrdinalIgnoreCase);
                    break;
                case AppKind.Codex:
                    ok = signer == "OpenAI OpCo, LLC" && (String.Equals(prod, "Codex", StringComparison.OrdinalIgnoreCase) || String.Equals(orig, "chrome.exe", StringComparison.OrdinalIgnoreCase));
                    break;
            }
            if (!ok) throw new Exception("发布者或原始程序信息不符，拒绝运行此版本。");
        }
    }

    internal static class AppCatalog {
        const string AppModelPackagesKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

        static Version ParsePackageVersion(string packageName, string prefix) {
            string rest = packageName.Substring(prefix.Length);
            int underscore = rest.IndexOf('_');
            string verText = underscore > 0 ? rest.Substring(0, underscore) : rest;
            Version v;
            return Version.TryParse(verText, out v) ? v : new Version(0, 0, 0, 0);
        }

        static string FindAppxRoot(string prefix, string relativeExe) {
            string bestRoot = null;
            Version bestVer = null;
            try {
                using (var key = Registry.CurrentUser.OpenSubKey(AppModelPackagesKey)) {
                    if (key != null) {
                        foreach (string subName in key.GetSubKeyNames()) {
                            if (!subName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                            using (var sub = key.OpenSubKey(subName)) {
                                if (sub == null) continue;
                                string root = Convert.ToString(sub.GetValue("PackageRootFolder")) ?? "";
                                if (String.IsNullOrWhiteSpace(root)) continue;
                                string exe = Path.Combine(root, relativeExe);
                                if (!File.Exists(exe)) continue;
                                Version v = ParsePackageVersion(subName, prefix);
                                if (bestRoot == null || v > bestVer) {
                                    bestRoot = root;
                                    bestVer = v;
                                }
                            }
                        }
                    }
                }
            } catch { }
            if (bestRoot != null) return bestRoot;

            // 回退扫描 Program Files\WindowsApps（部分环境仍允许列出目录）。
            try {
                string winApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
                if (Directory.Exists(winApps)) {
                    foreach (string dir in Directory.GetDirectories(winApps, prefix + "*")) {
                        string exe = Path.Combine(dir, relativeExe);
                        if (!File.Exists(exe)) continue;
                        Version v = ParsePackageVersion(Path.GetFileName(dir), prefix);
                        if (bestRoot == null || v > bestVer) {
                            bestRoot = dir;
                            bestVer = v;
                        }
                    }
                }
            } catch { }
            return bestRoot;
        }

        internal static AppDescriptor Find(AppKind kind) {
            switch (kind) {
                case AppKind.Edge: {
                    string exe = Paths.InstalledBrowser(true);
                    return new AppDescriptor {
                        Kind = AppKind.Edge, SlotKey = "web", DisplayName = "网页窗口 (Edge)", Subtitle = "独立无痕窗口",
                        Publisher = "Microsoft Corporation", ExecutablePath = exe,
                        InstallRoot = exe == null ? "" : Path.GetDirectoryName(exe),
                        NeedsUrl = true, IsInPlaceDesktop = false
                    };
                }
                case AppKind.Chrome: {
                    string exe = Paths.InstalledBrowser(false);
                    return new AppDescriptor {
                        Kind = AppKind.Chrome, SlotKey = "web", DisplayName = "网页窗口 (Chrome)", Subtitle = "默认独立无痕窗口",
                        Publisher = "Google LLC", ExecutablePath = exe,
                        InstallRoot = exe == null ? "" : Path.GetDirectoryName(exe),
                        NeedsUrl = true, IsInPlaceDesktop = false
                    };
                }
                case AppKind.Codex: {
                    string root = FindAppxRoot("OpenAI.Codex_", @"app\ChatGPT.exe");
                    string exe = root == null ? null : Path.Combine(root, @"app\ChatGPT.exe");
                    return new AppDescriptor {
                        Kind = AppKind.Codex, SlotKey = "codex", DisplayName = "Codex", Subtitle = "OpenAI 桌面端 · 免网址",
                        Publisher = "OpenAI OpCo, LLC", ExecutablePath = exe, InstallRoot = root ?? "",
                        NeedsUrl = false, IsInPlaceDesktop = true
                    };
                }
                case AppKind.Antigravity: {
                    string exe = null;
                    foreach (string candidate in new[] {
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Programs\antigravity\Antigravity.exe"),
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Antigravity\Antigravity.exe"),
                        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Antigravity\Antigravity.exe")
                    }) {
                        if (File.Exists(candidate)) { exe = candidate; break; }
                    }
                    return new AppDescriptor {
                        Kind = AppKind.Antigravity, SlotKey = "antigravity", DisplayName = "Antigravity", Subtitle = "Google AI IDE · 免网址",
                        Publisher = "Google LLC", ExecutablePath = exe,
                        InstallRoot = exe == null ? "" : Path.GetDirectoryName(exe),
                        NeedsUrl = false, IsInPlaceDesktop = true
                    };
                }
                case AppKind.Claude: {
                    string root = FindAppxRoot("Claude_", @"app\claude.exe");
                    string exe = root == null ? null : Path.Combine(root, @"app\claude.exe");
                    if (exe == null) {
                        string fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"AnthropicClaude\claude.exe");
                        if (File.Exists(fallback)) { exe = fallback; root = Path.GetDirectoryName(fallback); }
                    }
                    return new AppDescriptor {
                        Kind = AppKind.Claude, SlotKey = "claude", DisplayName = "Claude", Subtitle = "Anthropic 桌面端 · 免网址",
                        Publisher = "Anthropic, PBC", ExecutablePath = exe, InstallRoot = root ?? "",
                        NeedsUrl = false, IsInPlaceDesktop = true
                    };
                }
                case AppKind.Curl: {
                    string exe = Path.Combine(Environment.SystemDirectory, "curl.exe");
                    if (!File.Exists(exe)) exe = null;
                    return new AppDescriptor {
                        Kind = AppKind.Curl, SlotKey = "curl", DisplayName = "系统 curl", Subtitle = "检查 HTTPS 响应头",
                        Publisher = "Microsoft", ExecutablePath = exe, InstallRoot = Environment.SystemDirectory,
                        NeedsUrl = true, IsInPlaceDesktop = false
                    };
                }
                case AppKind.WinScp: {
                    string exe = null;
                    foreach (string root in new[] {
                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
                    }) {
                        if (String.IsNullOrEmpty(root)) continue;
                        foreach (string rel in new[] { @"WinSCP\WinSCP.exe", @"Programs\WinSCP\WinSCP.exe" }) {
                            string f = Path.Combine(root, rel);
                            if (File.Exists(f)) { exe = f; break; }
                        }
                        if (exe != null) break;
                    }
                    return new AppDescriptor {
                        Kind = AppKind.WinScp, SlotKey = "winscp", DisplayName = "WinSCP", Subtitle = "HTTPS WebDAV",
                        Publisher = "Martin Prikryl", ExecutablePath = exe,
                        InstallRoot = exe == null ? "" : Path.GetDirectoryName(exe),
                        NeedsUrl = true, IsInPlaceDesktop = false
                    };
                }
            }
            return null;
        }

        internal static AppKind IdentifyPath(string fullPath) {
            string name = Path.GetFileName(fullPath).ToLowerInvariant();
            string lower = fullPath.ToLowerInvariant();
            if (name == "msedge.exe") return AppKind.Edge;
            if (name == "chrome.exe") return AppKind.Chrome;
            if (name == "curl.exe") return AppKind.Curl;
            if (name == "winscp.exe") return AppKind.WinScp;
            if (name == "antigravity.exe") return AppKind.Antigravity;
            if (name == "claude.exe" && (lower.Contains(@"\claude_") || lower.Contains(@"\anthropicclaude\"))) return AppKind.Claude;
            if ((name == "chatgpt.exe" || name == "codex.exe") && lower.Contains(@"\openai.codex_")) return AppKind.Codex;
            throw new Exception("尚无该软件的代理适配，已拒绝启动。可选 Edge、Chrome、WinSCP 或系统 curl。");
        }

        static bool SafePathStartsWith(Process p, string prefix) {
            try {
                string file = p.MainModule.FileName;
                return !String.IsNullOrEmpty(file) && file.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
            } catch { return false; }
        }

        internal static bool IsDesktopAppRunning(AppKind kind, string mainExe) {
            if (String.IsNullOrEmpty(mainExe)) return false;
            string appDir = Path.GetDirectoryName(mainExe) ?? "";
            string root = kind == AppKind.Antigravity ? appDir : (Path.GetDirectoryName(appDir) ?? appDir);
            string[] names;
            if (kind == AppKind.Antigravity) names = new[] { "Antigravity", "language_server" };
            else if (kind == AppKind.Claude) names = new[] { "claude", "Claude" };
            else if (kind == AppKind.Codex) names = new[] { "ChatGPT", "Codex", "codex" };
            else return false;

            string extraDir = null;
            if (kind == AppKind.Claude) extraDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Claude-Data");
            else if (kind == AppKind.Codex) extraDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), @".codex\plugins\.plugin-appserver");

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string procName in names) {
                if (!seen.Add(procName)) continue;
                var list = Process.GetProcessesByName(procName);
                try {
                    foreach (var p in list) {
                        if (SafePathStartsWith(p, root) || (!String.IsNullOrEmpty(extraDir) && SafePathStartsWith(p, extraDir)))
                            return true;
                    }
                } finally {
                    foreach (var p in list) p.Dispose();
                }
            }
            return false;
        }

        static void ScanSignedExes(string dir, string expectedSigner, string[] skipNames, List<string> results, HashSet<string> seen, CancellationToken token) {
            if (String.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
            try {
                foreach (string file in Directory.GetFiles(dir, "*.exe", SearchOption.AllDirectories)) {
                    token.ThrowIfCancellationRequested();
                    string fn = Path.GetFileName(file);
                    bool skip = false;
                    for (int i = 0; i < skipNames.Length; i++) {
                        if (String.Equals(fn, skipNames[i], StringComparison.OrdinalIgnoreCase) ||
                            fn.StartsWith("Uninstall", StringComparison.OrdinalIgnoreCase)) { skip = true; break; }
                    }
                    if (skip) continue;
                    string full = Path.GetFullPath(file);
                    if (!seen.Add(full)) continue;
                    try {
                        for (string p = full; p != null; p = Path.GetDirectoryName(p)) Paths.NotLink(p);
                        if (!Signature.Valid(full)) continue;
                        if (!String.Equals(Signature.SignerName(full), expectedSigner, StringComparison.Ordinal)) continue;
                        results.Add(full);
                    } catch { }
                }
            } catch { }
        }

        internal static string[] CollectDesktopExes(AppKind kind, string mainExe, CancellationToken token) {
            string fullMain = Path.GetFullPath(mainExe);
            Signature.Require(fullMain, kind);
            var list = new List<string> { fullMain };
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { fullMain };

            string appDir = Path.GetDirectoryName(fullMain);
            if (kind == AppKind.Antigravity) {
                ScanSignedExes(Path.Combine(appDir, "resources"), "Google LLC", new[] { "elevate.exe" }, list, seen, token);
            } else if (kind == AppKind.Claude) {
                ScanSignedExes(appDir, "Anthropic, PBC", new string[0], list, seen, token);
                string claudeData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Claude-Data");
                if (Directory.Exists(claudeData)) {
                    foreach (string sub in Directory.GetDirectories(claudeData, "claude_*"))
                        ScanSignedExes(Path.Combine(sub, "claude-code"), "Anthropic, PBC", new string[0], list, seen, token);
                }
            } else if (kind == AppKind.Codex) {
                // 排除 Windows 系统级服务进程，仅保护 Codex 主进程与全部用户态工作子进程。
                ScanSignedExes(appDir, "OpenAI OpCo, LLC", new[] { "codex-windows-sandbox-service.exe", "elevation_service.exe", "elevated_tracing_service.exe" }, list, seen, token);
                string pluginServer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), @".codex\plugins\.plugin-appserver");
                ScanSignedExes(pluginServer, "OpenAI OpCo, LLC", new[] { "codex-windows-sandbox-service.exe" }, list, seen, token);
            }
            if (list.Count > 60) list = list.GetRange(0, 60);
            return list.ToArray();
        }

        internal static bool IsElectronOrChromiumApp(string mainExe) {
            try {
                string dir = Path.GetDirectoryName(Path.GetFullPath(mainExe)) ?? "";
                if (String.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return false;
                return File.Exists(Path.Combine(dir, "resources.pak")) ||
                       File.Exists(Path.Combine(dir, "chrome_100_percent.pak")) ||
                       File.Exists(Path.Combine(dir, "icudtl.dat"));
            } catch { return false; }
        }

        internal static string CustomSlotKey(string fullPath) {
            using (var sha = System.Security.Cryptography.SHA256.Create()) {
                byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(Path.GetFullPath(fullPath).ToLowerInvariant()));
                var sb = new StringBuilder("custom-", 23);
                for (int i = 0; i < 8; i++) sb.Append(h[i].ToString("x2"));
                return sb.ToString();
            }
        }

        internal static bool IsCustomAppRunning(string mainExe) {
            if (String.IsNullOrEmpty(mainExe)) return false;
            string full = Path.GetFullPath(mainExe);
            string procName = Path.GetFileNameWithoutExtension(full);
            var list = Process.GetProcessesByName(procName);
            try {
                foreach (var p in list) {
                    try {
                        if (String.Equals(p.MainModule.FileName, full, StringComparison.OrdinalIgnoreCase))
                            return true;
                    } catch { }
                }
            } finally {
                foreach (var p in list) p.Dispose();
            }
            return false;
        }

        // 校验自定义 .exe 路径：仅允许本地固定盘、无符号链接、排除 Windows 系统目录与净窗自身。
        internal static string ValidateGuardCustomTarget(string path) {
            if (String.IsNullOrWhiteSpace(path) || !Regex.IsMatch(path, @"\A[A-Za-z]:\\") || path.Substring(2).Contains(":"))
                throw new Exception("请从本地固定磁盘选择自定义 .exe 程序。");
            string full = Path.GetFullPath(path);
            if (!String.Equals(Path.GetExtension(full), ".exe", StringComparison.OrdinalIgnoreCase))
                throw new Exception("仅支持选择 .exe 可执行文件。");
            if (!File.Exists(full) || new DriveInfo(Path.GetPathRoot(full)).DriveType != DriveType.Fixed)
                throw new Exception("目标自定义程序不存在或不在本地固定磁盘。");
            for (string p = full; p != null; p = Path.GetDirectoryName(p)) Paths.NotLink(p);
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!String.IsNullOrEmpty(winDir)) {
                string winPrefix = Path.GetFullPath(winDir).TrimEnd('\\') + "\\";
                if (full.StartsWith(winPrefix, StringComparison.OrdinalIgnoreCase))
                    throw new Exception("不允许将 Windows 系统目录内的系统程序作为自定义隔离应用。");
            }
            if (String.Equals(full, Path.GetFullPath(Paths.Self), StringComparison.OrdinalIgnoreCase))
                throw new Exception("不能选择净窗自身作为被隔离目标。");
            return full;
        }

        internal static string[] CollectCustomExes(string mainExe, CancellationToken token, out bool signed, out string publisher) {
            string fullMain = ValidateGuardCustomTarget(mainExe);
            var list = new List<string> { fullMain };
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { fullMain };
            signed = Signature.Valid(fullMain);
            publisher = signed ? Signature.SignerName(fullMain) : "";
            if (signed && !String.IsNullOrEmpty(publisher)) {
                string appDir = Path.GetDirectoryName(fullMain);
                ScanSignedExes(appDir, publisher, new[] { "elevate.exe", "elevation_service.exe", "updater.exe", "Update.exe" }, list, seen, token);
                if (list.Count > 32) list = list.GetRange(0, 32);
            }
            return list.ToArray();
        }

        // 提权守护进程独立校验桌面应用目标：必须本地固定盘、无符号链接、签名有效且目录匹配。
        internal static void ValidateGuardDesktopTarget(string path) {
            if (String.IsNullOrWhiteSpace(path) || !Regex.IsMatch(path, @"\A[A-Za-z]:\\") || path.Substring(2).Contains(":"))
                throw new Exception("非法的本机程序路径。");
            string full = Path.GetFullPath(path);
            if (!File.Exists(full) || new DriveInfo(Path.GetPathRoot(full)).DriveType != DriveType.Fixed)
                throw new Exception("目标桌面程序不存在或不在本地固定磁盘。");
            for (string p = full; p != null; p = Path.GetDirectoryName(p)) Paths.NotLink(p);
            if (!Signature.Valid(full)) throw new Exception("桌面程序签名校验失败：" + Path.GetFileName(full));
            string signer = Signature.SignerName(full);
            string lower = full.ToLowerInvariant();
            bool allowed =
                (signer == "Google LLC" && lower.Contains(@"\antigravity\")) ||
                (signer == "Anthropic, PBC" && (lower.Contains(@"\windowsapps\claude_") || lower.Contains(@"\claude-data\claude_") || lower.Contains(@"\anthropicclaude\"))) ||
                (signer == "OpenAI OpCo, LLC" && (lower.Contains(@"\windowsapps\openai.codex_") || lower.Contains(@"\.codex\plugins\.plugin-appserver\")));
            if (!allowed) throw new Exception("不受信任的桌面程序路径或发布者：" + Path.GetFileName(full));
        }
    }

    internal sealed class ObsidianPrismInfo {
        internal string PluginDir = "";
        internal string RepoDir = "";
        internal string SplashExe = "";
        internal bool PluginInstalled;
        internal bool PluginEnabled;
        internal bool SplashSupported;
        internal bool SplashOutdated;
        internal bool PluginReady { get { return PluginInstalled && PluginEnabled; } }
        internal bool SplashReady { get { return !String.IsNullOrEmpty(SplashExe) && SplashSupported; } }

        internal string CardSubtitle {
            get {
                if (PluginReady && SplashReady) return "Prism + 动画";
                if (PluginReady) return "Obsidian Prism";
                if (SplashReady) return "IDE · 启动动画";
                return "Google AI IDE";
            }
        }
    }

    internal static class ObsidianPrism {
        static string ReadSmallUtf8(string path) {
            if (String.IsNullOrEmpty(path) || !File.Exists(path)) return null;
            using (var sr = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8)) {
                if (sr.BaseStream.Length > 4 * 1024 * 1024) return null;
                return sr.ReadToEnd();
            }
        }

        static bool IsSafeLocalFile(string path, out string full) {
            full = "";
            if (String.IsNullOrWhiteSpace(path) || !Regex.IsMatch(path, @"\A[A-Za-z]:\\") || path.Substring(2).Contains(":"))
                return false;
            try {
                string resolved = Path.GetFullPath(path);
                if (!File.Exists(resolved)) return false;
                if (new DriveInfo(Path.GetPathRoot(resolved)).DriveType != DriveType.Fixed) return false;
                for (string p = resolved; p != null; p = Path.GetDirectoryName(p)) Paths.NotLink(p);
                full = resolved;
                return true;
            } catch { return false; }
        }

        static bool IsSafeLocalDir(string path, out string full) {
            full = "";
            if (String.IsNullOrWhiteSpace(path) || !Regex.IsMatch(path, @"\A[A-Za-z]:\\") || path.Substring(2).Contains(":"))
                return false;
            try {
                string resolved = Path.GetFullPath(path);
                if (!Directory.Exists(resolved)) return false;
                if (new DriveInfo(Path.GetPathRoot(resolved)).DriveType != DriveType.Fixed) return false;
                for (string p = resolved; p != null; p = Path.GetDirectoryName(p)) Paths.NotLink(p);
                full = resolved;
                return true;
            } catch { return false; }
        }

        internal static bool SupportsWatchOnly(string splashExe) {
            try {
                if (String.IsNullOrEmpty(splashExe) || !File.Exists(splashExe)) return false;
                var vi = FileVersionInfo.GetVersionInfo(splashExe);
                string comments = vi.Comments ?? "";
                string desc = vi.FileDescription ?? "";
                string product = vi.ProductName ?? "";
                bool hasMarker = comments.IndexOf("watch-only", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    desc.IndexOf("watch-only", StringComparison.OrdinalIgnoreCase) >= 0;
                bool isSplash = desc.IndexOf("AntigravitySplash", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    product.IndexOf("Antigravity Splash", StringComparison.OrdinalIgnoreCase) >= 0;
                return hasMarker && isSplash;
            } catch { return false; }
        }

        static string ReadRepoFromMeta(string pluginDir) {
            try {
                string json = ReadSmallUtf8(Path.Combine(pluginDir, "repo-meta.json"));
                if (String.IsNullOrWhiteSpace(json)) return "";
                var map = JsonMap.Read(json);
                return map != null ? (map.Str("sourceRepoDir") ?? "").Trim() : "";
            } catch { return ""; }
        }

        static string ReadRepoFromSidecar(string pluginDir) {
            try {
                string json = ReadSmallUtf8(Path.Combine(pluginDir, @"sidecars\daemon\sidecar.json"));
                if (String.IsNullOrWhiteSpace(json)) return "";
                var map = JsonMap.Read(json);
                object argsObj;
                if (map == null || !map.TryGetValue("args", out argsObj)) return "";
                var seq = argsObj as System.Collections.IEnumerable;
                if (seq == null || argsObj is string) return "";
                bool nextIsRepo = false;
                foreach (object item in seq) {
                    string s = Convert.ToString(item) ?? "";
                    if (nextIsRepo) return s.Trim();
                    if (String.Equals(s, "--repo", StringComparison.OrdinalIgnoreCase)) nextIsRepo = true;
                }
            } catch { }
            return "";
        }

        internal static ObsidianPrismInfo Detect(string userProfileOverride = null, string desktopOverride = null) {
            var info = new ObsidianPrismInfo();
            try {
                bool customRoot = !String.IsNullOrEmpty(userProfileOverride) || !String.IsNullOrEmpty(desktopOverride);
                string profile = !String.IsNullOrEmpty(userProfileOverride) ? userProfileOverride : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                string desktop = !String.IsNullOrEmpty(desktopOverride) ? desktopOverride : Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (String.IsNullOrWhiteSpace(profile)) return info;

                string geminiConfig = Path.Combine(profile, @".gemini\config");
                string pluginDir = Path.Combine(geminiConfig, @"plugins\obsidian-prism");
                string safePluginDir;
                if (IsSafeLocalDir(pluginDir, out safePluginDir) &&
                    File.Exists(Path.Combine(safePluginDir, "plugin.json")) &&
                    File.Exists(Path.Combine(safePluginDir, @"sidecars\daemon\main.mjs"))) {
                    info.PluginDir = safePluginDir;
                    info.PluginInstalled = true;
                    info.PluginEnabled = true;
                    try {
                        string cfgJson = ReadSmallUtf8(Path.Combine(geminiConfig, "config.json"));
                        if (!String.IsNullOrWhiteSpace(cfgJson)) {
                            var cfg = JsonMap.Read(cfgJson);
                            var plugins = cfg != null ? cfg.Obj("plugins") : null;
                            var prismCfg = plugins != null ? plugins.Obj("obsidian-prism") : null;
                            object en;
                            if (prismCfg != null && prismCfg.TryGetValue("enabled", out en)) {
                                if (en is bool) info.PluginEnabled = (bool)en;
                                else if (String.Equals(Convert.ToString(en), "false", StringComparison.OrdinalIgnoreCase)) info.PluginEnabled = false;
                            }
                        }
                    } catch { }
                }

                var candidates = new List<string>();
                if (!String.IsNullOrEmpty(info.PluginDir)) {
                    string fromMeta = ReadRepoFromMeta(info.PluginDir);
                    if (!String.IsNullOrEmpty(fromMeta)) candidates.Add(fromMeta);
                    string fromSidecar = ReadRepoFromSidecar(info.PluginDir);
                    if (!String.IsNullOrEmpty(fromSidecar)) candidates.Add(fromSidecar);
                }
                if (!String.IsNullOrWhiteSpace(desktop)) candidates.Add(Path.Combine(desktop, "obsidian-prism"));
                if (!customRoot) {
                    string selfDir = Path.GetDirectoryName(Paths.Self) ?? "";
                    string parentDir = Path.GetDirectoryName(selfDir) ?? "";
                    if (!String.IsNullOrWhiteSpace(parentDir)) candidates.Add(Path.Combine(parentDir, "obsidian-prism"));
                }

                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < candidates.Count; i++) {
                    string safeRepo;
                    if (!IsSafeLocalDir(candidates[i], out safeRepo) || !seen.Add(safeRepo)) continue;
                    if (String.IsNullOrEmpty(info.RepoDir) && File.Exists(Path.Combine(safeRepo, "plugin.json")))
                        info.RepoDir = safeRepo;
                    string splashCandidate = Path.Combine(safeRepo, @"Antigravity-Splash\AntigravitySplash.exe");
                    string safeSplash;
                    if (!IsSafeLocalFile(splashCandidate, out safeSplash)) continue;
                    if (String.IsNullOrEmpty(info.RepoDir)) info.RepoDir = safeRepo;
                    if (SupportsWatchOnly(safeSplash)) {
                        info.SplashExe = safeSplash;
                        info.SplashSupported = true;
                        info.SplashOutdated = false;
                        break;
                    }
                    info.SplashOutdated = true;
                }
            } catch { }
            return info;
        }

        // 启动动画独立于 WindowJob 之外运行，不继承代理环境变量、不持有中转权限，仅负责纯视觉贴合跟踪。
        internal static Process StartSplashOverlay(ObsidianPrismInfo info, string antigravityExe) {
            if (info == null || !info.SplashReady) return null;
            try {
                string safeSplash;
                if (!IsSafeLocalFile(info.SplashExe, out safeSplash) || !SupportsWatchOnly(safeSplash)) return null;
                string args = "--watch-only";
                if (!String.IsNullOrWhiteSpace(antigravityExe) && antigravityExe.IndexOfAny(new[] { '"', '\r', '\n' }) < 0)
                    args += " --target \"" + antigravityExe + "\"";
                var psi = new ProcessStartInfo {
                    FileName = safeSplash,
                    Arguments = args,
                    WorkingDirectory = Path.GetDirectoryName(safeSplash) ?? "",
                    UseShellExecute = false
                };
                return Process.Start(psi);
            } catch { return null; }
        }

        internal static void StopSplashOverlay(Process proc) {
            if (proc == null) return;
            try {
                if (!proc.HasExited) proc.Kill();
            } catch { }
            finally {
                try { proc.Dispose(); } catch { }
            }
        }
    }

    internal sealed class Target {
        internal readonly AppKind Kind;
        internal readonly string Source, Name, Url, SlotKey, DisplayName;
        internal string Program, Folder, WorkingDirectory;
        internal BrowserRegion Region;
        internal ObsidianPrismInfo Prism;
        string[] stagedGuardPaths;

        internal bool Browser { get { return Kind == AppKind.Edge || Kind == AppKind.Chrome; } }
        internal bool IsInPlaceDesktop { get { return Kind == AppKind.Codex || Kind == AppKind.Antigravity || Kind == AppKind.Claude || Kind == AppKind.Custom; } }
        internal bool IsCustomApp { get { return Kind == AppKind.Custom; } }
        internal bool IsElectronCustom { get { return Kind == AppKind.Custom && AppCatalog.IsElectronOrChromiumApp(Source); } }
        internal bool NeedsRegion { get { return Browser || IsInPlaceDesktop; } }
        internal bool SingleProcess { get { return Kind == AppKind.Curl || Kind == AppKind.WinScp; } }

        internal Target(string source, string input) : this(ResolveKind(source), source, input) { }

        static AppKind ResolveKind(string source) {
            if (String.IsNullOrWhiteSpace(source) || !Regex.IsMatch(source, @"\A[A-Za-z]:\\") || source.Substring(2).Contains(":"))
                throw new Exception("请从本地磁盘选择程序。");
            return AppCatalog.IdentifyPath(Path.GetFullPath(source));
        }

        internal const string IsolationReason = "尚无该软件的专线隔离适配，已拒绝启动。";
        internal static void RequireIsolation(AppKind kind) {
            if (kind != AppKind.Edge && kind != AppKind.Chrome && kind != AppKind.Curl && kind != AppKind.WinScp &&
                kind != AppKind.Codex && kind != AppKind.Antigravity && kind != AppKind.Claude && kind != AppKind.Custom)
                throw new NotSupportedException(IsolationReason);
        }

        internal Target(AppKind kind, string source, string input) : this(kind, source, input, false) { }

#if CHECKS
        internal static Target CreateTestDesktopTarget(AppKind kind, string source, ObsidianPrismInfo prism) {
            var t = new Target(kind, source, "", true);
            t.Prism = prism;
            return t;
        }
#endif

        Target(AppKind kind, string source, string input, bool skipRunningCheck) {
            RequireIsolation(kind);
            if (String.IsNullOrWhiteSpace(source) || !Regex.IsMatch(source, @"\A[A-Za-z]:\\") || source.Substring(2).Contains(":"))
                throw new Exception("请从本地磁盘选择程序。");
            Kind = kind;
            Source = Path.GetFullPath(source);
            Name = Path.GetFileName(Source).ToLowerInvariant();
            if (Kind == AppKind.Custom) {
                AppCatalog.ValidateGuardCustomTarget(Source);
            } else {
                if (AppCatalog.IdentifyPath(Source) != kind) throw new Exception("选择的文件与程序类型不匹配。");
                if (new DriveInfo(Path.GetPathRoot(Source)).DriveType != DriveType.Fixed || !File.Exists(Source))
                    throw new Exception("请选择本机已安装的程序文件。");
                if (Kind == AppKind.Curl && !String.Equals(Source, Path.Combine(Environment.SystemDirectory, "curl.exe"), StringComparison.OrdinalIgnoreCase))
                    throw new Exception("仅支持 Windows 系统目录中的 curl.exe。");
                for (string p = Source; p != null; p = Path.GetDirectoryName(p)) Paths.NotLink(p);
            }

            switch (Kind) {
                case AppKind.Edge: SlotKey = "web"; DisplayName = "网页窗口 (Edge)"; break;
                case AppKind.Chrome: SlotKey = "web"; DisplayName = "网页窗口 (Chrome)"; break;
                case AppKind.Codex: SlotKey = "codex"; DisplayName = "Codex"; break;
                case AppKind.Antigravity: SlotKey = "antigravity"; DisplayName = "Antigravity"; break;
                case AppKind.Claude: SlotKey = "claude"; DisplayName = "Claude"; break;
                case AppKind.Curl: SlotKey = "curl"; DisplayName = "系统 curl"; break;
                case AppKind.Custom:
                    SlotKey = AppCatalog.CustomSlotKey(Source);
                    DisplayName = Path.GetFileNameWithoutExtension(Source);
                    try {
                        var vi = FileVersionInfo.GetVersionInfo(Source);
                        if (!String.IsNullOrWhiteSpace(vi.ProductName) && vi.ProductName.Trim().Length <= 32)
                            DisplayName = vi.ProductName.Trim();
                    } catch { }
                    break;
                default: SlotKey = "winscp"; DisplayName = "WinSCP"; break;
            }

            if (IsInPlaceDesktop) {
                Url = "";
                if (Kind == AppKind.Antigravity) Prism = ObsidianPrism.Detect();
            } else {
                Url = Policy.Url(input);
            }
            if (!Browser && !skipRunningCheck) CheckRunning();
        }

        internal void CheckRunning() {
            if (Browser) return;
            if (Kind == AppKind.Custom) {
                if (AppCatalog.IsCustomAppRunning(Source))
                    throw new Exception(DisplayName + " 已有普通实例在运行，请先完全退出原窗口后再通过净窗启动。");
                return;
            }
            if (IsInPlaceDesktop) {
                if (AppCatalog.IsDesktopAppRunning(Kind, Source))
                    throw new Exception(DisplayName + " 已有普通实例在运行，请先完全退出原窗口后再通过净窗启动。");
                return;
            }
            var active = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(Name));
            foreach (var p in active) p.Dispose();
            if (active.Length != 0) throw new Exception("该软件已有实例，请先自行关闭。净窗不会关闭原有程序。");
        }

        internal string[] PrepareInPlace(CancellationToken token) {
            RequireIsolation(Kind);
            if (!IsInPlaceDesktop) throw new InvalidOperationException();
            Program = Source;
            WorkingDirectory = Path.GetDirectoryName(Source);
            if (Kind == AppKind.Custom) {
                bool signed; string publisher;
                return AppCatalog.CollectCustomExes(Source, token, out signed, out publisher);
            }
            return AppCatalog.CollectDesktopExes(Kind, Source, token);
        }

        internal string[] StagedGuardPaths() {
            if (stagedGuardPaths == null || stagedGuardPaths.Length == 0) throw new InvalidOperationException();
            return stagedGuardPaths;
        }

        static void CopyTree(string src, string dst, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            Paths.NotLink(src); Directory.CreateDirectory(dst); Paths.NotLink(dst);
            foreach (string path in Directory.GetFiles(src)) {
                token.ThrowIfCancellationRequested(); Paths.NotLink(path);
                string ext = Path.GetExtension(path).ToLowerInvariant();
                if (ext == ".exe" || ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".com" || ext == ".lnk") continue;
                string copy = Path.Combine(dst, Path.GetFileName(path));
                File.Copy(path, copy); File.SetAttributes(copy, FileAttributes.Normal);
            }
            foreach (string path in Directory.GetDirectories(src)) {
                string n = Path.GetFileName(path);
                if (new[] { "Installer", "Extensions", "BHO", "EBWebView", "VisualElements", "PdfPreview", "edge_game_assist", "identity_proxy", "edge_feedback" }.Contains(n, StringComparer.OrdinalIgnoreCase)) continue;
                CopyTree(path, Path.Combine(dst, n), token);
            }
        }

        internal static void BrowserPolicies(string name) {
            string sub = name == "chrome.exe" ? @"Software\Policies\Google\Chrome" : @"Software\Policies\Microsoft\Edge";
            foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
                using (var k = root.OpenSubKey(sub)) if (k != null) {
                    foreach (string n in k.GetValueNames().Concat(k.GetSubKeyNames()))
                        if (n.StartsWith("Proxy", StringComparison.OrdinalIgnoreCase) ||
                            new[] { "UserDataDir", "ExtensionInstallForcelist", "ExtensionSettings", "IncognitoModeAvailability", "InPrivateModeAvailability", "WebRtcIPHandling", "WebRtcIPHandlingPolicy", "BrowserSignin", "DnsOverHttpsMode" }.Contains(n, StringComparer.OrdinalIgnoreCase))
                            throw new Exception("发现可能覆盖隔离设置的浏览器管理策略，拒绝继续。");
                }
        }

        // 将浏览器原安装文件上已有的能力 SID（LPAC 沙盒）读取/执行权限复制到临时 App 目录，兼容新版 Edge 与 Chrome 沙盒。
        static void SandboxReadAccess(string source, string destination) {
            var acl = Directory.GetAccessControl(destination);
            bool changed = false;
            const FileSystemRights rx = FileSystemRights.ReadAndExecute;
            foreach (FileSystemAccessRule rule in File.GetAccessControl(source).GetAccessRules(true, true, typeof(SecurityIdentifier))) {
                if (!rule.IdentityReference.Value.StartsWith("S-1-15-3-1024-", StringComparison.Ordinal) ||
                    rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & rx) != rx) continue;
                acl.AddAccessRule(new FileSystemAccessRule(rule.IdentityReference, rx, InheritanceFlags.ObjectInherit | InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
                changed = true;
            }
            if (changed) Directory.SetAccessControl(destination, acl);
        }

        internal void Stage(string id, CancellationToken token) {
            RequireIsolation(Kind);
            Folder = Paths.Dir(id);
            string dir = Path.Combine(Folder, "App");
            Directory.CreateDirectory(dir); Paths.NotLink(dir);
            Program = Path.Combine(dir, Name);
            WorkingDirectory = dir;
            Signature.Require(Source, Kind);
            File.Copy(Source, Program); File.SetAttributes(Program, FileAttributes.Normal);
            Paths.CheckInside(Program); Signature.Require(Program, Kind);
            var guardList = new List<string> { Program };
            if (!Browser) {
                stagedGuardPaths = guardList.ToArray();
                return;
            }
            BrowserPolicies(Name);
            string version = FileVersionInfo.GetVersionInfo(Program).ProductVersion;
            Version v;
            if (!Version.TryParse(version, out v) || v.Major < 130) throw new Exception("请更新浏览器后再试。");
            string source = Path.Combine(Path.GetDirectoryName(Source), version);
            if (!Directory.Exists(source)) throw new Exception("找不到浏览器对应的版本目录。");
            string dest = Path.Combine(dir, version);
            CopyTree(source, dest, token);
            if (Name == "msedge.exe") {
                string nested = Path.Combine(dest, Name);
                File.Copy(Program, nested);
                Paths.CheckInside(nested);
                Signature.Require(nested, Kind);
                guardList.Add(nested);
            }
            string core = Path.Combine(dest, Name == "chrome.exe" ? "chrome.dll" : "msedge.dll");
            if (!File.Exists(core) || !Signature.Valid(core)) throw new Exception("无法离线验证浏览器核心文件。");
            SandboxReadAccess(Source, dir);
            string profile = Path.Combine(Folder, "Profile", "Default");
            Directory.CreateDirectory(profile);
            File.WriteAllText(Path.Combine(profile, "Preferences"),
                @"{""browser"":{""check_default_browser"":false},""credentials_enable_service"":false,""profile"":{""password_manager_enabled"":false,""default_content_setting_values"":{""geolocation"":2,""media_stream_mic"":2,""media_stream_camera"":2,""notifications"":2,""automatic_downloads"":2}},""net"":{""network_prediction_options"":2},""webrtc"":{""ip_handling_policy"":""disable_non_proxied_udp"",""multiple_routes_enabled"":false,""nonproxied_udp_enabled"":false},""signin"":{""allowed"":false}}", new UTF8Encoding(false));
            stagedGuardPaths = guardList.ToArray();
        }

        internal void ApplyRegion(BrowserRegion region, UdpMode udpMode = UdpMode.BlockAll) {
            if (!Browser || region == null) throw new InvalidOperationException("无法应用浏览器语言。");
            string parent = Path.Combine(Folder, "Profile"), pref = Path.Combine(parent, "Default", "Preferences");
            Paths.CheckInside(pref);
            var data = JsonMap.Read(File.ReadAllText(pref, Encoding.UTF8));
            data["intl"] = new { accept_languages = region.Preferences, selected_languages = region.Preferences };
            if (udpMode == UdpMode.ResidentialStun) {
                data["webrtc"] = new {
                    ip_handling_policy = "default_public_interface_only",
                    multiple_routes_enabled = false,
                    nonproxied_udp_enabled = true
                };
            } else {
                data["webrtc"] = new {
                    ip_handling_policy = "disable_non_proxied_udp",
                    multiple_routes_enabled = false,
                    nonproxied_udp_enabled = false
                };
            }
            var serializer = new System.Web.Script.Serialization.JavaScriptSerializer();
            File.WriteAllText(pref, serializer.Serialize(data), new UTF8Encoding(false));
            File.WriteAllText(Path.Combine(parent, "Local State"),
                serializer.Serialize(new { intl = new { app_locale = region.Language }, dns_over_https = new { mode = "off" } }), new UTF8Encoding(false));
            Region = region;
        }

        internal Dictionary<string, string> BuildEnvironment(int port) {
            string p = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (Browser) {
                // 浏览器统一继承原进程环境块（IntPtr.Zero），语言与时区完全由 CDP 管道与命令行控制，避免自定义环境块干扰沙盒初始化。
                return null;
            }
            if (IsInPlaceDesktop) {
                string httpProxy = "http://127.0.0.1:" + p;
                string socksProxy = "socks5h://127.0.0.1:" + p;
                var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
                    { "HTTP_PROXY", httpProxy },
                    { "HTTPS_PROXY", httpProxy },
                    { "ALL_PROXY", socksProxy },
                    { "NO_PROXY", "127.0.0.1,localhost,::1" },
                    { "NODE_USE_ENV_PROXY", "1" },
                    { "GLOBAL_AGENT_HTTP_PROXY", httpProxy },
                    { "GLOBAL_AGENT_HTTPS_PROXY", httpProxy }
                };
                if (Region != null) {
                    env["TZ"] = Region.Zone;
                    env["LANG"] = Region.PosixLocale;
                    env["LC_ALL"] = Region.PosixLocale;
                }
                if (Kind == AppKind.Antigravity) {
                    // 防止 Obsidian Prism 守护进程在异常慢启动时弹窗引导“脱离净窗直接重启 Antigravity”。
                    env["PRISM_NO_RELAUNCH_PROMPT"] = "1";
                }
                return env;
            }
            return null;
        }

        internal string CurlStatus() {
            if (Kind != AppKind.Curl || String.IsNullOrEmpty(WorkingDirectory)) return "";
            string file = Path.Combine(WorkingDirectory, "jing-http.txt");
            if (!File.Exists(file)) return "";
            Paths.CheckInside(file);
            if (new FileInfo(file).Length != 3) return "";
            string value = File.ReadAllText(file, Encoding.ASCII);
            return Regex.IsMatch(value, @"\A[1-5][0-9]{2}\z") ? "HTTP " + value : "";
        }

        internal string Arguments(int port, UdpMode udpMode = UdpMode.BlockAll) {
            string p = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            string proxy = "http://127.0.0.1:" + p;
            if (Kind == AppKind.Curl)
                return "-q --proxy " + proxy + " --noproxy \"\" --proto =https --globoff --max-time 25 --head --silent --fail --output NUL --write-out %output{jing-http.txt}%{http_code} -- \"" + Url + "\"";
            if (Kind == AppKind.WinScp)
                return "/ini=nul /newinstance \"" + Url + "\" /rawsettings ProxyMethod=3 ProxyHost=127.0.0.1 ProxyPort=" + p + " ProxyDNS=2";
            if (IsInPlaceDesktop) {
                if (Kind == AppKind.Custom && !IsElectronCustom) {
                    // 非 Electron/Chromium 自定义程序不强行附加未知命令行参数，统一依赖代理环境变量与 WFP 内核拦截。
                    return "";
                }
                // Electron / Chromium 桌面端参数（全部采用无空格键值开关，兼容 Claude / Codex / Antigravity 参数白名单解析）。
                string langFlags = Region == null ? "" : ("--lang=" + Region.Language + " --accept-lang=" + Region.Preferences + " ");
                string prismFlags = (Kind == AppKind.Antigravity && Prism != null && Prism.PluginReady) ? "--remote-debugging-port=0 " : "";
                return langFlags + prismFlags +
                    "--proxy-server=" + proxy +
                    " --proxy-bypass-list=127.0.0.1;localhost" +
                    " --disable-quic --dns-prefetch-disable --no-pings" +
                    " --force-webrtc-ip-handling-policy=disable_non_proxied_udp" +
                    " --webrtc-ip-handling-policy=disable_non_proxied_udp" +
                    " --enforce-webrtc-ip-permission-check" +
                    " --disable-features=AsyncDns,DnsOverHttps,MediaRouter";
            }
            if (Region == null) throw new InvalidOperationException("浏览器地区设置未经确认。");
            string webrtcPolicy = udpMode == UdpMode.ResidentialStun ? "default_public_interface_only" : "disable_non_proxied_udp";
            string hostRules = udpMode == UdpMode.ResidentialStun ? StunCatalog.HostResolverRules() : "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1";
            return "--lang=" + Region.Language + " --accept-lang=" + Region.Preferences + " --user-data-dir=\"" + Path.Combine(Folder, "Profile") + "\" " +
                (Kind == AppKind.Edge ? "--inprivate" : "--incognito") +
                " --no-first-run --no-default-browser-check --disable-sync --disable-extensions --disable-background-networking" +
                " --disable-background-mode --disable-component-update --disable-domain-reliability --disable-quic --disable-default-apps" +
                " --disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication,AsyncDns,DnsOverHttps,msEdgeFirstRunExperience,msEdgeSignin" +
                " --disable-breakpad --disable-crash-reporter --dns-prefetch-disable --no-pings" +
                " --force-webrtc-ip-handling-policy=" + webrtcPolicy +
                " --host-resolver-rules=\"" + hostRules + "\"" +
                " --proxy-server=" + proxy + " --proxy-bypass-list=\"<-loopback>\" --new-window about:blank";
        }
    }
}
