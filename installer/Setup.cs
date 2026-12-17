using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("净窗安装程序")]
[assembly: AssemblyProduct("净窗 · Windows 安装向导")]
[assembly: AssemblyVersion("2.8.0.0")]
[assembly: AssemblyFileVersion("2.8.0.0")]
[assembly: AssemblyDescription("净窗 2.8 Windows 一键图形化安装与卸载程序（免安装期 UAC）")]
[assembly: ComVisible(false)]

namespace JingSetup {
    internal static class ShellShortcut {
        [ComImport]
        [Guid("00021401-0000-0000-C000-000000000046")]
        class ShellLinkCom { }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("000214F9-0000-0000-C000-000000000046")]
        interface IShellLinkW {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, int fFlags);
            void GetIDList(out IntPtr ppidl);
            void SetIDList(IntPtr pidl);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
            void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
            void GetHotkey(out short pwHotkey);
            void SetHotkey(short wHotkey);
            void GetShowCmd(out int piShowCmd);
            void SetShowCmd(int iShowCmd);
            void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
            void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, int dwReserved);
            void Resolve(IntPtr hwnd, int fFlags);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
        }

        internal static void Create(string linkPath, string targetPath, string arguments, string workingDir, string description, string iconPath) {
            string parent = Path.GetDirectoryName(linkPath);
            if (!String.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            var link = (IShellLinkW)new ShellLinkCom();
            try {
                link.SetPath(targetPath);
                if (!String.IsNullOrEmpty(arguments)) link.SetArguments(arguments);
                if (!String.IsNullOrEmpty(workingDir)) link.SetWorkingDirectory(workingDir);
                if (!String.IsNullOrEmpty(description)) link.SetDescription(description);
                if (!String.IsNullOrEmpty(iconPath)) link.SetIconLocation(iconPath, 0);
                var file = (IPersistFile)link;
                file.Save(linkPath, false);
            } finally {
                Marshal.ReleaseComObject(link);
            }
        }
    }

    internal sealed class InstallOptions {
        internal string InstallDir = DefaultInstallDir();
        internal bool CreateDesktopShortcut = true;
        internal bool CreateStartMenuShortcuts = true;
        internal bool RegisterUninstall = true;
        internal bool LaunchAfterInstall = true;
        internal bool Silent;
        internal bool UninstallMode;
        internal bool RemoveUserData;
        internal string UninstallRegKeyName = "JingChuang";

        internal static string DefaultInstallDir() {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "JingChuang");
        }
        internal static string UserDataDir() {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "JingChuang-Residential");
        }
    }

    internal static class InstallerCore {
        internal const string VersionText = "2.8.0";
        internal const string AppExeName = "净窗.exe";
        internal const string UninstallerName = "Uninstall.exe";
        internal const string IconName = "Jing.ico";
        const string UninstallRegRoot = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\";

        internal static string SelfPath { get { return Assembly.GetExecutingAssembly().Location; } }
        internal static bool IsElevated {
            get { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
        }

        internal static string DesktopShortcutPath {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "净窗.lnk"); }
        }
        internal static string StartMenuFolder {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", "净窗"); }
        }

        internal static byte[] ReadEmbedded(string resourceName) {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName)) {
                if (s == null) throw new InvalidOperationException("安装包缺少内嵌资源：" + resourceName);
                using (var ms = new MemoryStream()) {
                    s.CopyTo(ms);
                    return ms.ToArray();
                }
            }
        }

        internal static bool IsAppRunning(string targetExe) {
            string full = Path.GetFullPath(targetExe);
            foreach (var name in new[] { "净窗", "JingChuang" }) {
                var procs = Process.GetProcessesByName(name);
                try {
                    foreach (var p in procs) {
                        try {
                            if (String.Equals(p.MainModule.FileName, full, StringComparison.OrdinalIgnoreCase))
                                return true;
                        } catch { }
                    }
                } finally {
                    foreach (var p in procs) p.Dispose();
                }
            }
            return false;
        }

        static void ValidateTargetDir(string dir) {
            if (String.IsNullOrWhiteSpace(dir)) throw new Exception("请选择有效的安装目录。");
            string full = Path.GetFullPath(dir.Trim());
            if (full.Length < 4 || full[1] != ':' || full[2] != '\\')
                throw new Exception("请将净窗安装到本地磁盘目录。");
            string root = Path.GetPathRoot(full);
            if (String.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                throw new Exception("不能直接安装到磁盘根目录，请指定子文件夹（例如 JingChuang）。");
            if (new DriveInfo(root).DriveType != DriveType.Fixed)
                throw new Exception("请将净窗安装到本地固定磁盘。");
        }

        internal static void Install(InstallOptions opts, Action<int, string> progress) {
            if (progress == null) progress = (p, m) => { };
            ValidateTargetDir(opts.InstallDir);
            string dir = Path.GetFullPath(opts.InstallDir.Trim());
            string appExe = Path.Combine(dir, AppExeName);
            string iconPath = Path.Combine(dir, IconName);
            string uninstExe = Path.Combine(dir, UninstallerName);

            progress(10, "检查安装目录与运行状态…");
            if (File.Exists(appExe) && IsAppRunning(appExe))
                throw new Exception("检测到目标目录中的「净窗」正在运行，请先关闭后再重新安装。");

            Directory.CreateDirectory(dir);

            progress(35, "正在释放 净窗 2.8 主程序与图标…");
            byte[] payload = ReadEmbedded("JingPayload.exe");
            byte[] iconBytes = ReadEmbedded("JingIcon.ico");

            string tmpExe = appExe + "." + Guid.NewGuid().ToString("N") + ".tmp";
            bool tmpCreated = false;
            try {
                File.WriteAllBytes(tmpExe, payload);
                tmpCreated = true;
                if (File.Exists(appExe)) File.Replace(tmpExe, appExe, null);
                else File.Move(tmpExe, appExe);
                tmpCreated = false;
            } finally {
                if (tmpCreated) try { File.Delete(tmpExe); } catch { }
            }
            File.WriteAllBytes(iconPath, iconBytes);

            progress(60, "正在写入卸载程序…");
            if (!String.Equals(Path.GetFullPath(SelfPath), uninstExe, StringComparison.OrdinalIgnoreCase)) {
                string tmpUninst = uninstExe + "." + Guid.NewGuid().ToString("N") + ".tmp";
                bool uTmpCreated = false;
                try {
                    File.Copy(SelfPath, tmpUninst, true);
                    uTmpCreated = true;
                    if (File.Exists(uninstExe)) File.Replace(tmpUninst, uninstExe, null);
                    else File.Move(tmpUninst, uninstExe);
                    uTmpCreated = false;
                } finally {
                    if (uTmpCreated) try { File.Delete(tmpUninst); } catch { }
                }
            }

            if (opts.CreateDesktopShortcut) {
                progress(75, "正在创建桌面快捷方式…");
                ShellShortcut.Create(DesktopShortcutPath, appExe, "", dir, "净窗 2.8 · 防泄露代理隔离启动器", appExe);
            }

            if (opts.CreateStartMenuShortcuts) {
                progress(85, "正在创建开始菜单快捷方式…");
                string sm = StartMenuFolder;
                Directory.CreateDirectory(sm);
                ShellShortcut.Create(Path.Combine(sm, "净窗.lnk"), appExe, "", dir, "净窗 2.8 · 防泄露代理隔离启动器", appExe);
                ShellShortcut.Create(Path.Combine(sm, "卸载净窗.lnk"), uninstExe, "--uninstall", dir, "卸载净窗", iconPath);
            }

            if (opts.RegisterUninstall) {
                progress(94, "正在注册 Windows“应用和功能”卸载入口…");
                long totalKb = Math.Max(1, (payload.Length + new FileInfo(uninstExe).Length + iconBytes.Length) / 1024);
                using (var key = Registry.CurrentUser.CreateSubKey(UninstallRegRoot + opts.UninstallRegKeyName)) {
                    if (key != null) {
                        key.SetValue("DisplayName", "净窗 (JingChuang)");
                        key.SetValue("DisplayVersion", VersionText);
                        key.SetValue("Publisher", "JingChuang Open Source");
                        key.SetValue("DisplayIcon", appExe + ",0");
                        key.SetValue("InstallLocation", dir);
                        key.SetValue("UninstallString", "\"" + uninstExe + "\" --uninstall");
                        key.SetValue("QuietUninstallString", "\"" + uninstExe + "\" --uninstall --silent");
                        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
                        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                        key.SetValue("EstimatedSize", (int)Math.Min(Int32.MaxValue, totalKb), RegistryValueKind.DWord);
                    }
                }
            }

            progress(100, "安装完成！");
        }

        internal static void LaunchInstalledNormal(string installDir) {
            string appExe = Path.Combine(Path.GetFullPath(installDir), AppExeName);
            if (!File.Exists(appExe)) return;
            if (IsElevated) {
                // 净窗主程序禁止以管理员权限运行；若安装程序被用户提权启动，通过 Explorer 普通权限拉起。
                Process.Start(new ProcessStartInfo("explorer.exe", "\"" + appExe + "\"") { UseShellExecute = true });
            } else {
                Process.Start(new ProcessStartInfo(appExe) {
                    WorkingDirectory = Path.GetDirectoryName(appExe) ?? "",
                    UseShellExecute = true
                });
            }
        }

        internal static string ResolveUninstallDir(InstallOptions opts) {
            if (!String.IsNullOrWhiteSpace(opts.InstallDir) && Directory.Exists(opts.InstallDir))
                return Path.GetFullPath(opts.InstallDir);
            try {
                using (var key = Registry.CurrentUser.OpenSubKey(UninstallRegRoot + opts.UninstallRegKeyName)) {
                    string loc = key != null ? Convert.ToString(key.GetValue("InstallLocation")) : "";
                    if (!String.IsNullOrWhiteSpace(loc) && Directory.Exists(loc)) return Path.GetFullPath(loc);
                }
            } catch { }
            string selfDir = Path.GetDirectoryName(SelfPath) ?? "";
            if (File.Exists(Path.Combine(selfDir, AppExeName))) return selfDir;
            return InstallOptions.DefaultInstallDir();
        }

        internal static void Uninstall(InstallOptions opts) {
            string dir = ResolveUninstallDir(opts);
            string appExe = Path.Combine(dir, AppExeName);
            if (File.Exists(appExe) && IsAppRunning(appExe))
                throw new Exception("检测到「净窗」正在运行，请先完全退出后再执行卸载。");

            // 1. 删除快捷方式（仅在快捷方式存在且未指定跳过时）
            if (opts.CreateDesktopShortcut) {
                try { if (File.Exists(DesktopShortcutPath)) File.Delete(DesktopShortcutPath); } catch { }
            }
            if (opts.CreateStartMenuShortcuts) {
                try { if (Directory.Exists(StartMenuFolder)) Directory.Delete(StartMenuFolder, true); } catch { }
            }

            // 2. 删除注册表卸载入口
            if (opts.RegisterUninstall) {
                try { Registry.CurrentUser.DeleteSubKeyTree(UninstallRegRoot + opts.UninstallRegKeyName, false); } catch { }
            }

            // 3. 删除已安装文件
            foreach (string name in new[] { AppExeName, IconName }) {
                string f = Path.Combine(dir, name);
                try { if (File.Exists(f)) File.Delete(f); } catch { }
            }

            // 4. 可选清除用户加密代理路线与临时会话目录
            if (opts.RemoveUserData) {
                string dataDir = InstallOptions.UserDataDir();
                try { if (Directory.Exists(dataDir)) Directory.Delete(dataDir, true); } catch { }
            }

            // 5. 清理 Uninstall.exe 与空安装目录
            string uninstExe = Path.Combine(dir, UninstallerName);
            bool runningFromSelf = String.Equals(Path.GetFullPath(SelfPath), Path.GetFullPath(uninstExe), StringComparison.OrdinalIgnoreCase);
            if (!runningFromSelf) {
                try { if (File.Exists(uninstExe)) File.Delete(uninstExe); } catch { }
                try {
                    if (Directory.Exists(dir) && Directory.GetFileSystemEntries(dir).Length == 0)
                        Directory.Delete(dir, false);
                } catch { }
            } else {
                // 自身正在运行时通过延迟命令仅删除自身文件并在目录为空时移除目录，绝不误删其他用户文件。
                string safeUninst = uninstExe.Replace("\"", "");
                string safeDir = dir.Replace("\"", "");
                string cmd = "/c ping 127.0.0.1 -n 2 >nul & del /f /q \"" + safeUninst + "\" & rd \"" + safeDir + "\" 2>nul";
                Process.Start(new ProcessStartInfo("cmd.exe", cmd) {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    WindowStyle = ProcessWindowStyle.Hidden
                });
            }
        }
    }

    internal sealed class SetupForm : Form {
        static Color Hex(string s) { return ColorTranslator.FromHtml("#" + s); }
        static readonly Color Ink = Hex("162D3A"), Muted = Hex("536A77"), Line = Hex("D4E0E3"),
            Accent = Hex("006B60"), Mint = Hex("8CE6C9"), Alert = Hex("9F381D"), Soft = Hex("F8FBFC");

        readonly float scale;
        readonly TextBox dirBox = new TextBox();
        readonly Button browseBtn = new Button(), installBtn = new Button(), closeBtn = new Button();
        readonly CheckBox chkDesktop = new CheckBox(), chkStartMenu = new CheckBox(), chkReg = new CheckBox(), chkLaunch = new CheckBox();
        readonly ProgressBar progressBar = new ProgressBar();
        readonly Label statusLabel = new Label();
        bool busy, completed;

        int U(int n) { return (int)Math.Round(n * scale); }
        Font Face(float size, bool bold = false) { return new Font("Microsoft YaHei UI", size * scale, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Pixel); }

        T Add<T>(T c, int x, int y, int w, int h) where T : Control {
            c.SetBounds(U(x), U(y), U(w), U(h));
            Controls.Add(c);
            return c;
        }

        internal SetupForm(InstallOptions initial) {
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) scale = Math.Max(1f, g.DpiX / 96f);
            AutoScaleMode = AutoScaleMode.None;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            BackColor = Color.White;
            DoubleBuffered = true;
            Font = Face(13.5f);
            Text = "净窗 " + InstallerCore.VersionText + "  ·  Windows 安装程序";
            ClientSize = new Size(U(560), U(412));
            try { Icon = Icon.ExtractAssociatedIcon(InstallerCore.SelfPath); } catch { }

            Add(new Label {
                Text = "净窗 " + InstallerCore.VersionText, ForeColor = Color.White, BackColor = Color.Transparent,
                Font = Face(21, true), TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false
            }, 78, 16, 260, 30);
            Add(new Label {
                Text = "Windows 多路线防泄露代理隔离启动器 · 一键安装向导", ForeColor = Hex("BDD2DA"), BackColor = Color.Transparent,
                Font = Face(12), TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false
            }, 78, 46, 440, 22);

            Add(new Label {
                Text = "安装位置（当前用户目录，全程免管理员弹窗）", ForeColor = Ink, Font = Face(13.5f, true),
                TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false
            }, 28, 96, 504, 24);

            dirBox.Text = initial.InstallDir;
            dirBox.BorderStyle = BorderStyle.FixedSingle;
            dirBox.Font = Face(13);
            dirBox.TabIndex = 0;
            Add(dirBox, 28, 124, 412, 28);

            browseBtn.Text = "浏览…";
            browseBtn.FlatStyle = FlatStyle.Flat;
            browseBtn.FlatAppearance.BorderColor = Line;
            browseBtn.BackColor = Color.White;
            browseBtn.ForeColor = Ink;
            browseBtn.Cursor = Cursors.Hand;
            browseBtn.TabIndex = 1;
            browseBtn.Click += (s, e) => PickDir();
            Add(browseBtn, 448, 123, 84, 30);

            Add(new Label {
                Text = "快捷方式与系统集成", ForeColor = Ink, Font = Face(13.5f, true),
                TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false
            }, 28, 168, 504, 24);

            SetupCheck(chkDesktop, "创建桌面快捷方式（净窗）", initial.CreateDesktopShortcut, 2, 28, 196);
            SetupCheck(chkStartMenu, "创建开始菜单快捷方式（含卸载入口）", initial.CreateStartMenuShortcuts, 3, 28, 224);
            SetupCheck(chkReg, "在 Windows“应用和功能”中注册卸载项", initial.RegisterUninstall, 4, 28, 252);
            SetupCheck(chkLaunch, "安装完成后立即以普通权限启动净窗", initial.LaunchAfterInstall, 5, 28, 280);

            progressBar.Minimum = 0;
            progressBar.Maximum = 100;
            progressBar.Value = 0;
            progressBar.Style = ProgressBarStyle.Continuous;
            Add(progressBar, 28, 318, 504, 14);

            statusLabel.Text = "准备就绪：将安装零依赖单文件 净窗.exe（支持后续覆盖升级，不清除已有代理路线）。";
            statusLabel.ForeColor = Muted;
            statusLabel.Font = Face(12);
            statusLabel.UseMnemonic = false;
            Add(statusLabel, 28, 336, 504, 22);

            closeBtn.Text = "取消";
            closeBtn.FlatStyle = FlatStyle.Flat;
            closeBtn.FlatAppearance.BorderColor = Line;
            closeBtn.BackColor = Color.White;
            closeBtn.ForeColor = Ink;
            closeBtn.Cursor = Cursors.Hand;
            closeBtn.TabIndex = 7;
            closeBtn.Click += (s, e) => Close();
            Add(closeBtn, 284, 364, 96, 36);

            installBtn.Text = "立即安装";
            installBtn.FlatStyle = FlatStyle.Flat;
            installBtn.FlatAppearance.BorderSize = 0;
            installBtn.BackColor = Accent;
            installBtn.ForeColor = Color.White;
            installBtn.FlatAppearance.MouseOverBackColor = Hex("00564E");
            installBtn.Font = Face(14, true);
            installBtn.Cursor = Cursors.Hand;
            installBtn.TabIndex = 6;
            installBtn.Click += async (s, e) => await RunInstallAsync();
            Add(installBtn, 390, 364, 142, 36);

            AcceptButton = installBtn;
            CancelButton = closeBtn;
        }

        void SetupCheck(CheckBox c, string text, bool check, int tab, int x, int y) {
            c.Text = text;
            c.Checked = check;
            c.ForeColor = Ink;
            c.Font = Face(13);
            c.UseMnemonic = false;
            c.TabIndex = tab;
            Add(c, x, y, 504, 24);
        }

        void PickDir() {
            using (var dlg = new FolderBrowserDialog {
                Description = "选择净窗的安装文件夹",
                SelectedPath = Directory.Exists(dirBox.Text) ? dirBox.Text : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            }) {
                if (dlg.ShowDialog(this) == DialogResult.OK && !String.IsNullOrWhiteSpace(dlg.SelectedPath)) {
                    string sel = dlg.SelectedPath.TrimEnd('\\');
                    if (!sel.EndsWith("\\JingChuang", StringComparison.OrdinalIgnoreCase) &&
                        !sel.EndsWith("\\净窗", StringComparison.OrdinalIgnoreCase))
                        sel = Path.Combine(sel, "JingChuang");
                    dirBox.Text = sel;
                }
            }
        }

        async Task RunInstallAsync() {
            if (busy) return;
            if (completed) {
                try { InstallerCore.LaunchInstalledNormal(dirBox.Text); }
                catch (Exception ex) { MessageBox.Show(this, ex.GetBaseException().Message, "启动失败", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
                Close();
                return;
            }
            var opts = new InstallOptions {
                InstallDir = dirBox.Text.Trim(),
                CreateDesktopShortcut = chkDesktop.Checked,
                CreateStartMenuShortcuts = chkStartMenu.Checked,
                RegisterUninstall = chkReg.Checked,
                LaunchAfterInstall = chkLaunch.Checked
            };
            busy = true;
            SetInputsEnabled(false);
            statusLabel.ForeColor = Accent;
            try {
                await Task.Run(() => InstallerCore.Install(opts, (pct, msg) => {
                    if (!IsDisposed && IsHandleCreated) {
                        BeginInvoke((Action)(() => {
                            if (IsDisposed) return;
                            progressBar.Value = Math.Max(0, Math.Min(100, pct));
                            statusLabel.Text = msg;
                        }));
                    }
                }));
                completed = true;
                progressBar.Value = 100;
                statusLabel.ForeColor = Accent;
                statusLabel.Text = "安装成功！路径：" + Path.GetFullPath(opts.InstallDir);
                if (opts.LaunchAfterInstall) {
                    InstallerCore.LaunchInstalledNormal(opts.InstallDir);
                    Close();
                    return;
                }
                installBtn.Text = "立即启动净窗";
                installBtn.Enabled = true;
                closeBtn.Text = "完成";
                closeBtn.Enabled = true;
            } catch (Exception ex) {
                progressBar.Value = 0;
                statusLabel.ForeColor = Alert;
                statusLabel.Text = "安装未完成：" + ex.GetBaseException().Message;
                MessageBox.Show(this, ex.GetBaseException().Message, "安装失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                SetInputsEnabled(true);
            } finally {
                busy = false;
            }
        }

        void SetInputsEnabled(bool enabled) {
            dirBox.Enabled = browseBtn.Enabled = chkDesktop.Enabled = chkStartMenu.Enabled =
                chkReg.Enabled = chkLaunch.Enabled = installBtn.Enabled = closeBtn.Enabled = enabled;
        }

        protected override void OnPaint(PaintEventArgs e) {
            base.OnPaint(e);
            var g = e.Graphics;
            g.ScaleTransform(scale, scale);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var dark = new SolidBrush(Ink))
            using (var white = new Pen(Color.White, 2.4f))
            using (var green = new Pen(Mint, 2.8f))
            using (var hair = new Pen(Line, 1)) {
                g.FillRectangle(dark, 0, 0, 560, 82);
                g.DrawRectangle(white, 28, 26, 30, 27);
                g.DrawLine(white, 29, 34, 57, 34);
                g.DrawLines(green, new[] { new Point(37, 44), new Point(43, 49), new Point(52, 39) });
                g.DrawLine(hair, 28, 358, 532, 358);
            }
        }
    }

    internal sealed class UninstallForm : Form {
        readonly CheckBox removeData = new CheckBox();
        internal bool ShouldRemoveData { get { return removeData.Checked; } }

        internal UninstallForm(string installDir) {
            float scale;
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) scale = Math.Max(1f, g.DpiX / 96f);
            Func<int, int> U = n => (int)Math.Round(n * scale);
            AutoScaleMode = AutoScaleMode.None;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            BackColor = Color.White;
            Font = new Font("Microsoft YaHei UI", 13.5f * scale, FontStyle.Regular, GraphicsUnit.Pixel);
            Text = "卸载净窗";
            ClientSize = new Size(U(460), U(214));

            Controls.Add(new Label {
                Text = "确认从以下位置卸载「净窗」？", ForeColor = Color.FromArgb(22, 45, 58),
                Font = new Font("Microsoft YaHei UI", 15f * scale, FontStyle.Bold, GraphicsUnit.Pixel),
                Bounds = new Rectangle(U(24), U(18), U(412), U(26)), UseMnemonic = false
            });
            Controls.Add(new Label {
                Text = installDir, ForeColor = Color.FromArgb(83, 106, 119),
                Bounds = new Rectangle(U(24), U(48), U(412), U(36)), UseMnemonic = false
            });
            removeData.Text = "同时删除本机已加密保存的代理路线与临时会话数据";
            removeData.Checked = false;
            removeData.ForeColor = Color.FromArgb(159, 56, 29);
            removeData.Bounds = new Rectangle(U(24), U(96), U(412), U(28));
            removeData.UseMnemonic = false;
            Controls.Add(removeData);

            var cancel = new Button {
                Text = "取消", DialogResult = DialogResult.Cancel, FlatStyle = FlatStyle.Flat,
                BackColor = Color.White, ForeColor = Color.FromArgb(22, 45, 58),
                Bounds = new Rectangle(U(228), U(156), U(96), U(36))
            };
            cancel.FlatAppearance.BorderColor = Color.FromArgb(212, 224, 227);
            var ok = new Button {
                Text = "确认卸载", DialogResult = DialogResult.OK, FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(159, 56, 29), ForeColor = Color.White,
                Bounds = new Rectangle(U(334), U(156), U(102), U(36))
            };
            ok.FlatAppearance.BorderSize = 0;
            Controls.Add(cancel);
            Controls.Add(ok);
            AcceptButton = ok;
            CancelButton = cancel;
        }
    }

    internal static class Program {
        static InstallOptions ParseArgs(string[] args) {
            var opts = new InstallOptions();
            opts.InstallDir = "";
            for (int i = 0; i < args.Length; i++) {
                string a = args[i];
                if (String.Equals(a, "--uninstall", StringComparison.OrdinalIgnoreCase)) opts.UninstallMode = true;
                else if (String.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase) || String.Equals(a, "/S", StringComparison.OrdinalIgnoreCase)) opts.Silent = true;
                else if (String.Equals(a, "--no-desktop", StringComparison.OrdinalIgnoreCase)) opts.CreateDesktopShortcut = false;
                else if (String.Equals(a, "--no-startmenu", StringComparison.OrdinalIgnoreCase)) opts.CreateStartMenuShortcuts = false;
                else if (String.Equals(a, "--no-reg", StringComparison.OrdinalIgnoreCase)) opts.RegisterUninstall = false;
                else if (String.Equals(a, "--no-launch", StringComparison.OrdinalIgnoreCase)) opts.LaunchAfterInstall = false;
                else if (String.Equals(a, "--remove-data", StringComparison.OrdinalIgnoreCase)) opts.RemoveUserData = true;
                else if (String.Equals(a, "--dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length) opts.InstallDir = args[++i];
                else if (String.Equals(a, "--reg-key", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length) opts.UninstallRegKeyName = args[++i];
            }
            if (!opts.UninstallMode && String.IsNullOrWhiteSpace(opts.InstallDir))
                opts.InstallDir = InstallOptions.DefaultInstallDir();
            return opts;
        }

        [STAThread]
        static int Main(string[] args) {
            try {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                var opts = ParseArgs(args);

                if (opts.UninstallMode) {
                    if (!opts.Silent) {
                        string targetDir = InstallerCore.ResolveUninstallDir(opts);
                        using (var dlg = new UninstallForm(targetDir)) {
                            if (dlg.ShowDialog() != DialogResult.OK) return 0;
                            opts.RemoveUserData = dlg.ShouldRemoveData;
                        }
                    }
                    InstallerCore.Uninstall(opts);
                    if (!opts.Silent)
                        MessageBox.Show("已成功卸载「净窗」。", "卸载完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 0;
                }

                if (opts.Silent) {
                    InstallerCore.Install(opts, null);
                    if (opts.LaunchAfterInstall) InstallerCore.LaunchInstalledNormal(opts.InstallDir);
                    return 0;
                }

                Application.Run(new SetupForm(opts));
                return 0;
            } catch (Exception ex) {
                if (args == null || Array.FindIndex(args, a => String.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase) || String.Equals(a, "/S", StringComparison.OrdinalIgnoreCase)) < 0)
                    MessageBox.Show("操作失败：" + ex.GetBaseException().Message, "净窗安装程序", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                else
                    Console.Error.WriteLine(ex.GetBaseException().Message);
                return 1;
            }
        }
    }
}
