using System;
using System.Threading;
using System.Windows.Forms;
using System.Reflection;
using System.Runtime.InteropServices;

[assembly: AssemblyTitle("净窗")]
[assembly: AssemblyProduct("净窗 · 多路线防泄露隔离启动器")]
[assembly: AssemblyVersion("2.8.0.0")]
[assembly: AssemblyFileVersion("2.8.0.0")]
[assembly: AssemblyDescription("多组代理路线（住宅 SOCKS5 专线 / 通用 SOCKS5 / HTTP）、默认 Chrome、桌面端与自定义程序 WFP 防泄露隔离启动器")]
[assembly: ComVisible(false)]

namespace Jing {
    internal static class Program {
        [STAThread]
        static int Main(string[] args) {
            try {
                if (args.Length > 0) {
                    if (args[0] == "--guard") return Guard.Serve(args);
                    if (args[0] == "--probe" || args[0] == "--probe-ipc" || args[0] == "--probe-udp") return Probe.Run(args);
                    return 2;
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                if (Guard.Elevated) {
                    MessageBox.Show("请普通双击启动净窗。设置过滤规则时，程序会单独请求管理员权限。", "净窗", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 2;
                }
                bool fresh;
                using (var mutex = new Mutex(true, @"Local\JingChuang_Residential_2026_A1", out fresh)) {
                    if (!fresh) {
                        MessageBox.Show("净窗已打开，请回到原窗口操作。", "净窗", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return 0;
                    }
                    Application.Run(new MainForm());
                    mutex.ReleaseMutex();
                }
                return 0;
            } catch (Exception e) {
                if (args.Length == 0) MessageBox.Show("净窗未能启动。" + e.GetBaseException().Message, "净窗", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
        }
    }
}
