using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Jing {
    internal sealed class AppCardButton : Button {
        static Color Hex(string s) { return ColorTranslator.FromHtml("#" + s); }
        static readonly Color ink = Hex("162D3A"), muted = Hex("536A77"), line = Hex("D4E0E3"), accent = Hex("006B60"),
            selectedBg = Hex("EFF9F6"), hoverBg = Hex("F6FAFA"), runBg = Hex("DCF3EA"), runFg = Hex("00564E"),
            warnBg = Hex("FBF0EA"), warnFg = Hex("A14618"), idleBg = Hex("EDF2F4");

        internal string CardTitle = "";
        internal string CardSubtitle = "";
        internal string BadgeText = "";
        internal bool SelectedCard;
        internal bool RunningCard;
        internal bool WarningCard;
        internal float DpiScale = 1f;
        bool hovered;

        internal AppCardButton() {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            FlatStyle = FlatStyle.Flat;
            Cursor = Cursors.Hand;
            TabStop = true;
            MouseEnter += (s, e) => { hovered = true; Invalidate(); };
            MouseLeave += (s, e) => { hovered = false; Invalidate(); };
            GotFocus += (s, e) => Invalidate();
            LostFocus += (s, e) => Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e) {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
            var rect = new Rectangle(0, 0, Width - 1, Height - 1);
            Color bg = SelectedCard ? selectedBg : (hovered ? hoverBg : Color.White);
            Color border = SelectedCard ? accent : (Focused ? accent : line);
            float bw = SelectedCard ? 2f : 1f;
            using (var fill = new SolidBrush(bg))
            using (var pen = new Pen(border, bw)) {
                g.FillRectangle(fill, rect);
                g.DrawRectangle(pen, SelectedCard ? new Rectangle(1, 1, Width - 3, Height - 3) : rect);
            }
            int pad = (int)Math.Round(10 * DpiScale);
            using (var titleFont = new Font("Microsoft YaHei UI", 14f * DpiScale, FontStyle.Bold, GraphicsUnit.Pixel))
            using (var subFont = new Font("Microsoft YaHei UI", 11.5f * DpiScale, FontStyle.Regular, GraphicsUnit.Pixel))
            using (var badgeFont = new Font("Microsoft YaHei UI", 10.5f * DpiScale, FontStyle.Bold, GraphicsUnit.Pixel)) {
                var titleRect = new Rectangle(pad, (int)Math.Round(8 * DpiScale), Width - pad * 2, (int)Math.Round(21 * DpiScale));
                TextRenderer.DrawText(g, CardTitle, titleFont, titleRect, ink, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

                var subRect = new Rectangle(pad, (int)Math.Round(29 * DpiScale), Width - pad * 2, (int)Math.Round(18 * DpiScale));
                TextRenderer.DrawText(g, CardSubtitle, subFont, subRect, muted, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

                if (!String.IsNullOrEmpty(BadgeText)) {
                    Color bBg = RunningCard ? runBg : (WarningCard ? warnBg : idleBg);
                    Color bFg = RunningCard ? runFg : (WarningCard ? warnFg : muted);
                    var sz = TextRenderer.MeasureText(g, BadgeText, badgeFont, new Size(Width - pad * 2, 20), TextFormatFlags.NoPrefix);
                    int bh = (int)Math.Round(19 * DpiScale);
                    int bwPill = Math.Min(Width - pad * 2, sz.Width + (int)Math.Round(10 * DpiScale));
                    int by = Height - bh - (int)Math.Round(8 * DpiScale);
                    var pillRect = new Rectangle(pad, by, bwPill, bh);
                    using (var pb = new SolidBrush(bBg)) g.FillRectangle(pb, pillRect);
                    TextRenderer.DrawText(g, BadgeText, badgeFont, pillRect, bFg, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                }
            }
            if (Focused && ShowFocusCues) {
                ControlPaint.DrawFocusRectangle(g, new Rectangle(3, 3, Width - 6, Height - 6));
            }
        }
    }

    internal sealed class MainForm : Form {
        static Color Hex(string s) { return ColorTranslator.FromHtml("#" + s); }
        static readonly Color ink = Hex("162D3A"), muted = Hex("536A77"), line = Hex("D4E0E3"), accent = Hex("006B60"),
            mint = Hex("8CE6C9"), warning = Hex("A14618"), danger = Hex("9F381D"), softCard = Hex("F8FBFC");

        readonly Label brand = new Label(), brandSub = new Label(), endPoint = new Label(), online = new Label();
        readonly Label sectionTitle = new Label(), urlTitle = new Label(), hint = new Label();
        readonly Label desktopTitle = new Label(), desktopBody = new Label(), desktopWarn = new Label();
        readonly Button homeBtn = new Button(), otherBtn = new Button(), fillIp123Btn = new Button();
        readonly Button verify = new Button(), audit = new Button(), stopAllBtn = new Button(), go = new Button();
        readonly AppCardButton cardWeb = new AppCardButton(), cardCodex = new AppCardButton(), cardAntigravity = new AppCardButton(), cardClaude = new AppCardButton();
        readonly TextBox url = new TextBox();
        readonly Panel entry = new Panel();
        readonly System.Windows.Forms.Timer ticker = new System.Windows.Forms.Timer();
        readonly ToolTip tips = new ToolTip();
        readonly SessionHub hub = new SessionHub();

        float scale = 1;
        bool built, launching, checking, exiting, ready, initializing = true;
        Upstream detected;
        string lastFailure = "", localEndpoint = "等待网卡检测";
        bool stopping, auditing;
        AppKind selectedKind = AppKind.Chrome;
        bool webUseEdge;
        string customPath = "";
        List<CustomAppItem> customApps = new List<CustomAppItem>();
        AppDescriptor descEdge, descChrome, descCodex, descAntigravity, descClaude, descCurl, descWinScp;
        ObsidianPrismInfo prismInfo = new ObsidianPrismInfo();
        bool runOutsideCodex, runOutsideAntigravity, runOutsideClaude;
        CancellationTokenSource launchCancel;

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h, int message, IntPtr arg, string value);

        int U(int n) { return (int)Math.Round(n * scale); }
        Font Face(float size, bool bold = false) { return new Font("Microsoft YaHei UI", size * scale, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Pixel); }

        void L(Label l, string text, float size, Color color, bool bold = false) {
            l.Text = text; l.Font = Face(size, bold); l.ForeColor = color; l.BackColor = Color.Transparent;
            l.TextAlign = ContentAlignment.MiddleLeft; l.UseMnemonic = false; l.AutoEllipsis = true; Controls.Add(l);
        }

        void B(Button b, string text, int order, bool bold = false) {
            b.Text = text; b.TabIndex = order; b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0; b.BackColor = Color.White; b.ForeColor = ink;
            b.FlatAppearance.MouseOverBackColor = Hex("E8F4F2"); b.FlatAppearance.MouseDownBackColor = Hex("D8EEEA");
            b.Font = Face(13.5f, bold); b.Cursor = Cursors.Hand; b.UseVisualStyleBackColor = false; Controls.Add(b);
        }

        void Box(Control c, int x, int y, int w, int h) { c.SetBounds(U(x), U(y), U(w), U(h)); }

        internal MainForm() : this(0) { }

        internal MainForm(float fixtureScale) {
            using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) scale = fixtureScale > 0 ? fixtureScale : Math.Max(1, g.DpiX / 96f);
            if (fixtureScale <= 0) {
                var area = Screen.FromPoint(Cursor.Position).WorkingArea;
                scale = Math.Min(scale, Math.Max(0.82f, Math.Min((area.Height - 58) / 404f, (area.Width - 30) / 720f)));
            }
            AutoScaleMode = AutoScaleMode.None; StartPosition = FormStartPosition.CenterScreen;
            Text = "净窗 2.8  ·  防泄露代理隔离启动器"; BackColor = Color.White; DoubleBuffered = true; MaximizeBox = false;
            Font = Face(13.5f); Icon = Icon.ExtractAssociatedIcon(Paths.Self);
            FormBorderStyle = FormBorderStyle.Sizable;
            ClientSize = new Size(U(720), U(404));
            MinimumSize = SizeFromClientSize(new Size(U(660), U(380)));
            MaximumSize = SizeFromClientSize(new Size(U(980), U(520)));

            L(brand, "净窗", 22, Color.White, true);
            L(brandSub, "2.8 · 多路线隔离", 12, Hex("BDD2DA"));
            L(online, "正在检测物理网卡", 14, Color.White, true);
            L(endPoint, "仅检查本机", 12, Hex("BDD2DA"));
            online.TextAlign = endPoint.TextAlign = ContentAlignment.MiddleRight;

            L(sectionTitle, "选择应用", 13.5f, ink, true);

            B(homeBtn, "代理路线", 0);
            homeBtn.ForeColor = accent; homeBtn.Font = Face(12.5f, true);
            homeBtn.FlatAppearance.BorderSize = 1; homeBtn.FlatAppearance.BorderColor = line;
            homeBtn.Click += async (s, e) => await EditResidential();
            tips.SetToolTip(homeBtn, "管理多组代理路线（住宅 SOCKS5 专线 / 通用 SOCKS5 / HTTP CONNECT）。");
            B(otherBtn, "其他软件…", 1);
            otherBtn.ForeColor = accent; otherBtn.Font = Face(12.5f, true);
            otherBtn.FlatAppearance.BorderSize = 1; otherBtn.FlatAppearance.BorderColor = line;

            SetupCard(cardWeb, 2, "网页窗口");
            SetupCard(cardCodex, 3, "Codex");
            SetupCard(cardAntigravity, 4, "Antigravity");
            SetupCard(cardClaude, 5, "Claude");
            cardWeb.Click += (s, e) => SelectKind(webUseEdge ? AppKind.Edge : AppKind.Chrome);
            cardCodex.Click += (s, e) => SelectKind(AppKind.Codex);
            cardAntigravity.Click += (s, e) => SelectKind(AppKind.Antigravity);
            cardClaude.Click += (s, e) => SelectKind(AppKind.Claude);
            otherBtn.Click += (s, e) => ShowOtherMenu();

            L(urlTitle, "网址", 13.5f, ink, true);
            B(fillIp123Btn, "填入 IP123 检测页", 6); fillIp123Btn.Font = Face(12); fillIp123Btn.ForeColor = accent;
            fillIp123Btn.Click += (s, e) => { url.Text = "https://ip123.in/zh/claude-ai/"; url.Focus(); url.SelectionStart = url.Text.Length; };

            entry.BackColor = Color.White; entry.TabIndex = 7; entry.TabStop = false; Controls.Add(entry);
            url.BorderStyle = BorderStyle.None; url.Font = Face(15); url.MaxLength = 4096; url.TabIndex = 0; url.AccessibleName = "HTTPS 网址";
            entry.Controls.Add(url);
            url.GotFocus += (s, e) => Invalidate(); url.LostFocus += (s, e) => Invalidate();
            url.HandleCreated += (s, e) => SendMessage(url.Handle, 0x1501, new IntPtr(1), "例如 ip123.in/zh/claude-ai/ 或 claude.ai");
            L(hint, "", 12.5f, muted);

            L(desktopTitle, "", 14, ink, true);
            L(desktopBody, "", 12.5f, muted);
            desktopBody.TextAlign = ContentAlignment.TopLeft;
            L(desktopWarn, "", 12.5f, warning, true);

            B(verify, "本机自检", 8); verify.ForeColor = accent;
            B(audit, "出口核验", 9, true); audit.ForeColor = accent;
            audit.AccessibleDescription = "使用独立 Chrome 核对 Cloudflare、加密 DNS 与住宅公网 UDP，不打开输入框中的网址。";
            tips.SetToolTip(audit, "用独立 Chrome 核对 IP123、Cloudflare、加密 DNS 与住宅公网 UDP 出口。请先结束其他会话。");
            B(stopAllBtn, "全部结束", 10, true);
            stopAllBtn.ForeColor = danger; stopAllBtn.FlatAppearance.BorderSize = 1; stopAllBtn.FlatAppearance.BorderColor = Hex("E2B9AF");
            stopAllBtn.FlatAppearance.MouseOverBackColor = Hex("FDF1EE");
            B(go, "打开隔离窗口", 11, true);
            go.ForeColor = Color.White; go.FlatAppearance.MouseOverBackColor = Hex("00564E");
            go.FlatAppearance.MouseDownBackColor = Hex("004B44"); go.Font = Face(14.5f, true);

            url.TextChanged += (s, e) => ControlsState();
            audit.Click += async (s, e) => await RunAudit();
            verify.Click += async (s, e) => await RunSelfTest();
            stopAllBtn.Click += async (s, e) => await StopAllAsync();
            go.Click += async (s, e) => await PrimaryAction();
            AcceptButton = go;
            FormClosing += ClosingWindow;

            hub.Changed += () => { Post(RefreshHubView); };
            hub.Notice += (t, b, err) => {
                Post(() => {
                    RefreshHubView();
                    if (err && !exiting)
                        MessageBox.Show(this, b, String.IsNullOrEmpty(t) ? "会话已中断" : t, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                });
            };

            ticker.Interval = 4000;
            ticker.Tick += async (s, e) => await RefreshEnvironment();
            Shown += async (s, e) => {
                RefreshCatalog();
                await Task.Run(() => Paths.Cleanup());
                if (IsDisposed) return;
                initializing = false;
                RefreshCatalog();
                ControlsState();
                ticker.Start();
                await RefreshEnvironment();
            };

            RefreshCatalog();
            built = true;
            SelectKind(webUseEdge ? AppKind.Edge : AppKind.Chrome);
        }

        void Post(Action action) {
            try {
                if (!IsDisposed && !Disposing && IsHandleCreated)
                    BeginInvoke((Action)(() => { if (!IsDisposed && !Disposing) action(); }));
            } catch (InvalidOperationException) { }
        }

        void SetupCard(AppCardButton card, int tab, string accessible) {
            card.TabIndex = tab;
            card.DpiScale = scale;
            card.Text = accessible;
            card.AccessibleName = accessible;
            Controls.Add(card);
        }

        void RefreshCatalog() {
            descChrome = AppCatalog.Find(AppKind.Chrome);
            descEdge = AppCatalog.Find(AppKind.Edge);
            descCodex = AppCatalog.Find(AppKind.Codex);
            descAntigravity = AppCatalog.Find(AppKind.Antigravity);
            descClaude = AppCatalog.Find(AppKind.Claude);
            descCurl = AppCatalog.Find(AppKind.Curl);
            descWinScp = AppCatalog.Find(AppKind.WinScp);
            customApps = CustomAppStore.Load();
            if ((descChrome == null || !descChrome.Installed) && descEdge != null && descEdge.Installed) webUseEdge = true;
            RefreshOutsideRunning();
            UpdateCards();
        }

        void RefreshOutsideRunning() {
            prismInfo = ObsidianPrism.Detect();
            runOutsideCodex = descCodex != null && descCodex.Installed && !hub.IsRunning("codex") && AppCatalog.IsDesktopAppRunning(AppKind.Codex, descCodex.ExecutablePath);
            runOutsideAntigravity = descAntigravity != null && descAntigravity.Installed && !hub.IsRunning("antigravity") && AppCatalog.IsDesktopAppRunning(AppKind.Antigravity, descAntigravity.ExecutablePath);
            runOutsideClaude = descClaude != null && descClaude.Installed && !hub.IsRunning("claude") && AppCatalog.IsDesktopAppRunning(AppKind.Claude, descClaude.ExecutablePath);
        }

        AppDescriptor CurrentDescriptor() {
            switch (selectedKind) {
                case AppKind.Chrome: return descChrome;
                case AppKind.Edge: return descEdge;
                case AppKind.Codex: return descCodex;
                case AppKind.Antigravity: return descAntigravity;
                case AppKind.Claude: return descClaude;
                case AppKind.Curl: return descCurl;
                case AppKind.Custom: {
                    string p = customPath ?? "";
                    string name = String.IsNullOrEmpty(p) ? "自定义程序" : Path.GetFileNameWithoutExtension(p);
                    for (int i = 0; i < customApps.Count; i++) {
                        if (String.Equals(customApps[i].ExecutablePath, p, StringComparison.OrdinalIgnoreCase)) {
                            name = customApps[i].Name; break;
                        }
                    }
                    return new AppDescriptor {
                        Kind = AppKind.Custom,
                        SlotKey = String.IsNullOrEmpty(p) ? "custom" : AppCatalog.CustomSlotKey(p),
                        DisplayName = name,
                        Subtitle = "自定义程序隔离",
                        ExecutablePath = p,
                        InstallRoot = String.IsNullOrEmpty(p) ? "" : (Path.GetDirectoryName(p) ?? ""),
                        NeedsUrl = false,
                        IsInPlaceDesktop = true
                    };
                }
                default: return descWinScp;
            }
        }

        string CurrentSlotKey() {
            var d = CurrentDescriptor();
            return d != null ? d.SlotKey : "web";
        }

        bool IsCurrentDesktop() {
            return selectedKind == AppKind.Codex || selectedKind == AppKind.Antigravity ||
                   selectedKind == AppKind.Claude || selectedKind == AppKind.Custom;
        }

        bool IsCurrentOutsideRunning() {
            if (selectedKind == AppKind.Codex) return runOutsideCodex;
            if (selectedKind == AppKind.Antigravity) return runOutsideAntigravity;
            if (selectedKind == AppKind.Claude) return runOutsideClaude;
            if (selectedKind == AppKind.Custom && !String.IsNullOrEmpty(customPath))
                return !hub.IsRunning(CurrentSlotKey()) && AppCatalog.IsCustomAppRunning(customPath);
            return false;
        }

        bool MissingResidentialProfile() {
            return lastFailure == Residential.Missing || lastFailure == Residential.Invalid;
        }

        void UpdateCards() {
            var snap = hub.Snapshot();
            var map = new Dictionary<string, RunningSnapshot>(StringComparer.OrdinalIgnoreCase);
            foreach (var s in snap.Sessions) map[s.SlotKey] = s;

            var webDesc = webUseEdge ? descEdge : descChrome;
            ConfigureCard(cardWeb, "网页窗口", webUseEdge ? "Microsoft Edge" : "Google Chrome",
                selectedKind == AppKind.Chrome || selectedKind == AppKind.Edge,
                map.ContainsKey("web") ? map["web"] : null,
                webDesc != null && webDesc.Installed,
                false,
                webDesc != null ? webDesc.ExecutablePath : "");

            ConfigureCard(cardCodex, "Codex", "OpenAI 桌面端",
                selectedKind == AppKind.Codex,
                map.ContainsKey("codex") ? map["codex"] : null,
                descCodex != null && descCodex.Installed,
                runOutsideCodex,
                descCodex != null ? descCodex.ExecutablePath : "");

            ConfigureCard(cardAntigravity, "Antigravity", prismInfo != null ? prismInfo.CardSubtitle : "Google AI IDE",
                selectedKind == AppKind.Antigravity,
                map.ContainsKey("antigravity") ? map["antigravity"] : null,
                descAntigravity != null && descAntigravity.Installed,
                runOutsideAntigravity,
                descAntigravity != null ? descAntigravity.ExecutablePath : "");

            ConfigureCard(cardClaude, "Claude", "Anthropic 桌面端",
                selectedKind == AppKind.Claude,
                map.ContainsKey("claude") ? map["claude"] : null,
                descClaude != null && descClaude.Installed,
                runOutsideClaude,
                descClaude != null ? descClaude.ExecutablePath : "");

            UpdateDesktopDetails();
        }

        void ConfigureCard(AppCardButton card, string title, string sub, bool selected, RunningSnapshot run, bool installed, bool outside, string path) {
            bool missingProfile = !ready && MissingResidentialProfile();
            card.CardTitle = title;
            card.CardSubtitle = sub;
            card.SelectedCard = selected;
            card.RunningCard = run != null;
            card.WarningCard = run == null && (!installed || outside || missingProfile);
            if (run != null) card.BadgeText = run.Tunnels > 0 ? ("运行中 · " + run.Tunnels) : "运行中";
            else if (!installed) card.BadgeText = "未安装";
            else if (outside) card.BadgeText = "原实例运行中";
            else if (missingProfile) card.BadgeText = "未配置代理";
            else if (!ready) card.BadgeText = "等待网络";
            else card.BadgeText = "已就绪";
            card.AccessibleDescription = card.BadgeText;
            tips.SetToolTip(card, String.IsNullOrEmpty(path) ? "未检测到安装路径" : path);
            card.Invalidate();
        }

        void UpdateNonDesktopCopy() {
            bool isWeb = selectedKind == AppKind.Chrome || selectedKind == AppKind.Edge;
            string routeLabel = detected != null ? detected.Label : "代理专线";
            string udpText = (detected != null && detected.EffectiveUdpMode == UdpMode.BlockAll) ? "严格拦截 UDP" : "受控公网 UDP";
            if (isWeb) {
                urlTitle.Text = selectedKind == AppKind.Edge ? "网址（Microsoft Edge）" : "网址（Google Chrome）";
                hint.Text = "物理网卡  →  " + routeLabel + "  ·  加密 DNS  ·  " + udpText + "  ·  每 15 秒双核验";
            } else if (selectedKind == AppKind.Curl) {
                urlTitle.Text = "系统 curl · HTTPS 检查网址";
                hint.Text = "使用 Windows System32\\curl.exe，仅经所选代理路线发送 HTTPS HEAD 验证链路。";
            } else if (selectedKind == AppKind.WinScp) {
                urlTitle.Text = "WinSCP · WebDAV 地址";
                hint.Text = "仅支持 HTTPS WebDAV，登录信息请在隔离启动后的 WinSCP 窗口中填写。";
            }
        }

        void UpdateDesktopDetails() {
            if (!IsCurrentDesktop()) return;
            var d = CurrentDescriptor();
            string path = !String.IsNullOrEmpty(customPath) ? customPath : (d != null ? d.ExecutablePath : "");
            bool installed = !String.IsNullOrEmpty(path) && File.Exists(path);
            bool outside = IsCurrentOutsideRunning();
            bool running = hub.IsRunning(CurrentSlotKey());
            bool isAntigravity = selectedKind == AppKind.Antigravity;
            bool isCustom = selectedKind == AppKind.Custom;
            bool prismReady = isAntigravity && prismInfo != null && prismInfo.PluginReady;
            bool splashReady = isAntigravity && prismInfo != null && prismInfo.SplashReady;
            bool splashOutdated = isAntigravity && prismInfo != null && prismInfo.SplashOutdated;
            string routeLabel = detected != null ? detected.Label : "代理专线";
            string routePrefix = "仅经物理网卡走" + routeLabel + "（WFP 阻断外网直连/IPv6/UDP/DNS 53）。";
            desktopTitle.Text = d.DisplayName + (isCustom ? "  ·  自定义程序隔离" : ("  ·  " + routeLabel + "隔离")) + (prismReady ? "  ·  Obsidian Prism" : "");
            tips.SetToolTip(desktopTitle, path ?? "");
            if (isCustom) {
                bool signed = installed && Signature.Valid(path);
                string sigNote = signed ? ("已验证数字签名（" + Signature.SignerName(path) + "）") : "未签名程序（仅隔离主可执行文件）";
                desktopBody.Text = routePrefix + sigNote + "；" + (AppCatalog.IsElectronOrChromiumApp(path) ? "识别为 Chromium/Electron 应用，自动注入代理参数与环境变量。" : "自动注入 HTTP/SOCKS5 代理与时区环境变量。");
            } else if (isAntigravity && (prismReady || splashReady)) {
                if (prismReady && splashReady)
                    desktopBody.Text = routePrefix + "已联动 Obsidian Prism 光学注入与启动动画。";
                else if (prismReady && splashOutdated)
                    desktopBody.Text = routePrefix + "已联动 Obsidian Prism（旧版启动动画已跳过）。";
                else if (prismReady)
                    desktopBody.Text = routePrefix + "已联动 Obsidian Prism 光学注入（未找到启动动画）。";
                else
                    desktopBody.Text = routePrefix + "已联动启动动画，未检测到已启用的 Obsidian Prism 插件。";
            } else {
                desktopBody.Text = "仅允许主程序与核心子进程经物理网卡走" + routeLabel + "，WFP 阻断外网直连、IPv6、UDP 与 DNS 53。";
            }
            if (running) {
                desktopWarn.ForeColor = accent;
                desktopWarn.Text = "隔离运行中，可同时打开网页窗口或其他桌面客户端共享本轮出口。";
            } else if (!installed) {
                desktopWarn.ForeColor = warning;
                desktopWarn.Text = "未检测到安装路径，可在右上角“其他软件…”中手动浏览主程序。";
            } else if (outside) {
                desktopWarn.ForeColor = warning;
                desktopWarn.Text = "检测到已有普通窗口在运行，请先完全退出原窗口后再从净窗启动（净窗不会自动关闭原程序）。";
            } else if (isCustom) {
                desktopWarn.ForeColor = muted;
                desktopWarn.Text = "路径：" + path + "（若子进程脱离当前目录拉起其他未登记程序，需自行留意边界）";
            } else if (isAntigravity && prismInfo != null && prismInfo.PluginInstalled && !prismInfo.PluginEnabled) {
                desktopWarn.ForeColor = warning;
                desktopWarn.Text = "提示：检测到 Obsidian Prism 插件当前未启用，本次将按普通隔离模式启动。";
            } else if (isAntigravity && prismReady && !splashReady) {
                desktopWarn.ForeColor = muted;
                desktopWarn.Text = splashOutdated ?
                    "已就绪：将启用 Obsidian Prism 光学注入；启动动画版本不支持纯跟踪模式，已自动跳过。" :
                    "已就绪：将启用 Obsidian Prism 光学注入；未找到启动动画目录，已自动跳过动画。";
            } else {
                desktopWarn.ForeColor = muted;
                desktopWarn.Text = (isAntigravity && prismReady) ?
                    "已就绪：将自动开放 127.0.0.1 光学桥接端口并并发播放贴合启动动画（不放宽外网 WFP 拦截）。" :
                    "已就绪，点击右下角即可启动。若插件拉起外部命令行工具且忽略代理环境变量，需自行注意。";
            }
        }

        void SelectKind(AppKind kind, string overridePath = "") {
            selectedKind = kind;
            customPath = overridePath ?? "";
            bool desktop = IsCurrentDesktop();
            bool isWeb = kind == AppKind.Chrome || kind == AppKind.Edge;
            urlTitle.Visible = entry.Visible = hint.Visible = !desktop;
            fillIp123Btn.Visible = isWeb;
            desktopTitle.Visible = desktopBody.Visible = desktopWarn.Visible = desktop;

            UpdateNonDesktopCopy();
            UpdateCards();
            Arrange();
            ControlsState();
            Invalidate();
        }

        async Task EditResidential() {
            if (!homeBtn.Enabled || launching || stopping || exiting || hub.HasActive) return;
            using (var dialog = new ResidentialDialog(scale)) {
                dialog.ShowDialog(this);
            }
            detected = null; ready = false; lastFailure = "";
            online.Text = "正在检测物理网卡";
            endPoint.Text = localEndpoint = "仅检查本机";
            while (checking && !IsDisposed) await Task.Delay(50);
            if (IsDisposed) return;
            await RefreshEnvironment();
        }

        void ShowOtherMenu() {
            var menu = new ContextMenuStrip { Font = Face(13), ShowImageMargin = false };
            if (descChrome != null && descChrome.Installed) {
                var m = menu.Items.Add("Google Chrome  ·  默认网页窗口");
                m.ToolTipText = descChrome.ExecutablePath;
                m.Click += (s, e) => { webUseEdge = false; SelectKind(AppKind.Chrome); };
            }
            if (descEdge != null && descEdge.Installed) {
                var m = menu.Items.Add("Microsoft Edge  ·  备用网页窗口");
                m.ToolTipText = descEdge.ExecutablePath;
                m.Click += (s, e) => { webUseEdge = true; SelectKind(AppKind.Edge); };
            }
            if (descCurl != null && descCurl.Installed) {
                var m = menu.Items.Add("系统 curl  ·  检查 HTTPS 响应");
                m.ToolTipText = descCurl.ExecutablePath;
                m.Click += (s, e) => SelectKind(AppKind.Curl);
            }
            if (descWinScp != null && descWinScp.Installed) {
                var m = menu.Items.Add("WinSCP  ·  HTTPS WebDAV");
                m.ToolTipText = descWinScp.ExecutablePath;
                m.Click += (s, e) => SelectKind(AppKind.WinScp);
            }
            if (customApps.Count > 0) {
                if (menu.Items.Count > 0) menu.Items.Add(new ToolStripSeparator());
                for (int i = 0; i < customApps.Count; i++) {
                    var item = customApps[i];
                    var m = menu.Items.Add("自定义 · " + item.Name);
                    m.ToolTipText = item.ExecutablePath;
                    m.Click += (s, e) => SelectKind(AppKind.Custom, item.ExecutablePath);
                }
            }
            if (selectedKind == AppKind.Custom && !String.IsNullOrEmpty(customPath)) {
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add("从列表移除当前自定义程序").Click += (s, e) => {
                    CustomAppStore.Remove(customPath);
                    customApps = CustomAppStore.Load();
                    SelectKind(webUseEdge ? AppKind.Edge : AppKind.Chrome);
                };
            }
            if (menu.Items.Count > 0) menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("添加 / 浏览自定义 .exe 程序…").Click += (s, e) => PickCustomExe();
            menu.Closed += (s, e) => { if (!IsDisposed) BeginInvoke((Action)(() => menu.Dispose())); };
            menu.Show(otherBtn, new Point(0, otherBtn.Height), ToolStripDropDownDirection.BelowLeft);
        }

        void PickCustomExe() {
            using (var d = new OpenFileDialog { Title = "选择要隔离启动的本机 .exe 程序", Filter = "程序文件 (*.exe)|*.exe", CheckFileExists = true, Multiselect = false, RestoreDirectory = true, DereferenceLinks = false }) {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                try {
                    string full = Path.GetFullPath(d.FileName);
                    AppKind k;
                    try {
                        k = AppCatalog.IdentifyPath(full);
                        if (k == AppKind.Edge) webUseEdge = true;
                        else if (k == AppKind.Chrome) webUseEdge = false;
                        SelectKind(k, full);
                    } catch {
                        string safeCustom = AppCatalog.ValidateGuardCustomTarget(full);
                        CustomAppStore.AddOrUpdate(safeCustom);
                        customApps = CustomAppStore.Load();
                        SelectKind(AppKind.Custom, safeCustom);
                    }
                } catch (Exception ex) {
                    MessageBox.Show(this, ex.GetBaseException().Message, "无法添加程序", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
        }

        void SetHeaderProgress(string title, string detail) {
            online.Text = title;
            endPoint.Text = detail;
            tips.SetToolTip(endPoint, detail);
            Invalidate();
        }

        void RestoreHeaderState() {
            var snap = hub.Snapshot();
            if (ready) {
                online.Text = snap.Active ? "上次核验 " + snap.CheckedUtc.ToLocalTime().ToString("HH:mm:ss") : "已检测到物理网卡";
                endPoint.Text = snap.Active && snap.Region != null ?
                    localEndpoint + "  ·  " + snap.Region.Language + "  ·  " + snap.Region.Zone : localEndpoint;
                tips.SetToolTip(endPoint, snap.Active && snap.Region != null ? snap.Region.Summary : localEndpoint);
            } else {
                bool missing = MissingResidentialProfile();
                online.Text = missing ? "代理路线未就绪" : "物理网卡未就绪";
                endPoint.Text = missing ? "请点击“代理路线”新增并保存配置" : "无法确认物理出口";
                tips.SetToolTip(endPoint, String.IsNullOrEmpty(lastFailure) ? endPoint.Text : lastFailure);
            }
        }

        void RefreshHubView() {
            RefreshOutsideRunning();
            UpdateCards();
            if (!launching && !stopping) RestoreHeaderState();
            ControlsState();
            Invalidate();
        }

        void ControlsState() {
            if (!built) return;
            var d = CurrentDescriptor();
            string path = !String.IsNullOrEmpty(customPath) ? customPath : (d != null ? d.ExecutablePath : "");
            bool hasPath = !String.IsNullOrEmpty(path) && File.Exists(path);
            bool slotRunning = hub.IsRunning(CurrentSlotKey());
            bool anyActive = hub.HasActive;
            bool desktop = IsCurrentDesktop();
            bool outside = IsCurrentOutsideRunning();

            bool idle = !launching && !stopping && !exiting && !initializing;
            otherBtn.Enabled = idle;
            homeBtn.Enabled = idle && !anyActive;
            cardWeb.Enabled = cardCodex.Enabled = cardAntigravity.Enabled = cardClaude.Enabled = idle;
            url.Enabled = fillIp123Btn.Enabled = idle && !slotRunning;
            verify.Enabled = idle && !anyActive;
            audit.Enabled = idle && !anyActive && ready && descChrome != null && descChrome.Installed;
            stopAllBtn.Visible = anyActive && !auditing;
            stopAllBtn.Enabled = idle && anyActive;

            bool canStart = idle && ready && hasPath && (desktop ? !outside : !String.IsNullOrWhiteSpace(url.Text));
            if (launching) {
                go.Enabled = launchCancel != null && !launchCancel.IsCancellationRequested;
                go.Text = auditing ? "取消核验" : "取消";
                go.BackColor = danger;
                go.FlatAppearance.MouseOverBackColor = Hex("80290F");
            } else if (slotRunning) {
                go.Enabled = idle;
                go.Text = "停止 " + (d != null ? d.DisplayName.Split(' ')[0] : "当前会话");
                go.BackColor = danger;
                go.FlatAppearance.MouseOverBackColor = Hex("80290F");
            } else {
                go.Enabled = canStart;
                go.Text = desktop ? ("启动 " + (d != null ? d.DisplayName : "桌面端")) :
                    selectedKind == AppKind.Curl ? "检查 HTTPS" : "打开隔离窗口";
                go.BackColor = canStart ? accent : Hex("E2EAED");
                go.FlatAppearance.MouseOverBackColor = Hex("00564E");
            }
            AcceptButton = (launching || slotRunning) ? null : go;
        }

        void SetProxy(Upstream key, string endpointText, string failure) {
            bool valid = key != null;
            bool changed = valid != ready || (valid && (detected == null || detected.Key != key.Key)) || failure != lastFailure;
            if (!changed) return;
            ready = valid; detected = key; lastFailure = failure; localEndpoint = endpointText;
            if (!launching && !stopping) RestoreHeaderState();
            UpdateCards();
            ControlsState();
            Invalidate();
        }

        async Task RefreshEnvironment() {
            if (checking || IsDisposed) return;
            checking = true;
            try {
                var c = await Task.Run(() => Upstream.Inspect());
                if (!IsDisposed) {
                    RefreshOutsideRunning();
                    if (!c.ReadyForLaunch) SetProxy(null, "", Residential.Missing);
                    else SetProxy(c, c.Display, "");
                    UpdateCards();
                    ControlsState();
                }
            } catch (Exception e) {
                if (!IsDisposed) {
                    RefreshOutsideRunning();
                    SetProxy(null, "", Readable(e));
                    UpdateCards();
                    ControlsState();
                }
            } finally { checking = false; }
        }

        static string Readable(Exception e) {
            Exception x = e.GetBaseException();
            if (x is IOException) return "文件或本机通信不可用，请检查磁盘空间、权限和物理网络连接。";
            if (x is UnauthorizedAccessException) return "无法访问文件或系统服务，请检查权限。";
            if (x is System.Net.Sockets.SocketException) return "无法使用本机回环端口，请检查网络设置。";
            return x.Message;
        }

        async Task PrimaryAction() {
            if (launching) {
                if (launchCancel != null) {
                    launchCancel.Cancel();
                    go.Enabled = false;
                    SetHeaderProgress("正在取消", "若 Windows 授权窗口仍在等待，请在其中点击“否”。");
                }
                return;
            }
            if (initializing || exiting || stopping) return;
            string slot = CurrentSlotKey();
            if (hub.IsRunning(slot)) { await StopSelected(slot); return; }
            await LaunchSelected();
        }

        async Task StopSelected(string slot) {
            if (stopping || launching || !hub.HasActive) return;
            stopping = true;
            ControlsState();
            SetHeaderProgress("正在停止", "关闭受控进程并撤销网络限制");
            try {
                if (slot == null) await Task.Run(() => hub.StopAll());
                else await Task.Run(() => hub.StopSlot(slot));
            } finally {
                stopping = false;
                if (!IsDisposed) RefreshHubView();
            }
        }

        async Task RunAudit() {
            if (!audit.Enabled || initializing || launching || hub.HasActive) return;
            var key = detected;
            launching = auditing = true;
            var local = launchCancel = new CancellationTokenSource();
            ControlsState();
            try {
                var result = await Task.Run(() => hub.Audit(key, (a, b) =>
                    Post(() => { if (local == launchCancel) SetHeaderProgress(a, b); }), local.Token));
                if (!IsDisposed && !exiting) {
                    MessageBox.Show(this, result.Title + "\r\n\r\n" + result.Detail,
                        result.Warning ? "出口核验未通过" : "出口核验通过",
                        MessageBoxButtons.OK, result.Warning ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                }
            } catch (OperationCanceledException) {
            } catch (Exception ex) {
                if (!IsDisposed && !exiting)
                    MessageBox.Show(this, Readable(ex), "启动失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            } finally {
                launching = auditing = false; launchCancel = null; local.Dispose();
                if (!IsDisposed) RefreshHubView();
                if (exiting) Close();
            }
        }

        async Task LaunchSelected() {
            if (initializing || launching || stopping || !go.Enabled) return;
            var key = detected;
            var d = CurrentDescriptor();
            string path = !String.IsNullOrEmpty(customPath) ? customPath : (d != null ? d.ExecutablePath : "");
            Target target;
            try {
                target = new Target(selectedKind, path, IsCurrentDesktop() ? "" : url.Text);
            } catch (Exception ex) {
                MessageBox.Show(this, Readable(ex), "启动失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (target.IsCustomApp && !Signature.Valid(target.Source)) {
                var confirm = MessageBox.Show(this,
                    "自定义程序「" + target.DisplayName + "」未检测到有效数字签名。\r\n净窗仍会为其主进程下发 WFP 内核规则（阻断外网直连、IPv6、UDP 与 DNS 53）并注入代理环境变量。\r\n\r\n确认继续启动吗？",
                    "未签名自定义程序确认", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (confirm != DialogResult.Yes) return;
            }
            launching = true;
            launchCancel = new CancellationTokenSource();
            var local = launchCancel;
            ControlsState();
            try {
                string msg = await Task.Run(() => hub.Launch(target, key, (a, b) => {
                    try { if (!IsDisposed) BeginInvoke((Action)(() => { if (local == launchCancel) SetHeaderProgress(a, b); })); }
                    catch (InvalidOperationException) { local.Cancel(); }
                }, local.Token));
                if (target.Kind == AppKind.Curl && !IsDisposed && !exiting)
                    MessageBox.Show(this, msg, "HTTPS 检查完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
            } catch (OperationCanceledException) {
            } catch (Exception ex) {
                if (!IsDisposed && !exiting)
                    MessageBox.Show(this, Readable(ex), "启动失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            } finally {
                launching = false; launchCancel = null; local.Dispose();
                if (!IsDisposed) RefreshHubView();
                if (exiting) Close();
            }
        }

        async Task RunSelfTest() {
            if (initializing || launching || hub.HasActive) return;
            launching = true;
            launchCancel = new CancellationTokenSource();
            var local = launchCancel;
            ControlsState();
            try {
                string msg = await Task.Run(() => SessionHub.RunSelfTest((a, b) => {
                    try { if (!IsDisposed) BeginInvoke((Action)(() => { if (local == launchCancel) SetHeaderProgress(a, b); })); }
                    catch (InvalidOperationException) { local.Cancel(); }
                }, local.Token));
                if (!IsDisposed && !exiting)
                    MessageBox.Show(this, msg, "本机自检通过", MessageBoxButtons.OK, MessageBoxIcon.Information);
            } catch (OperationCanceledException) {
            } catch (Exception ex) {
                if (!IsDisposed && !exiting)
                    MessageBox.Show(this, Readable(ex), "本机自检未通过", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            } finally {
                launching = false; launchCancel = null; local.Dispose();
                if (!IsDisposed) RefreshHubView();
                if (exiting) Close();
            }
        }

        Task StopAllAsync() { return StopSelected(null); }

        void ClosingWindow(object sender, FormClosingEventArgs e) {
            if (launching || hub.HasActive) {
                e.Cancel = true;
                if (!exiting && MessageBox.Show(this, "关闭净窗将同时结束所有正在运行的隔离窗口并撤销网络限制，未保存的内容可能丢失。继续吗？", "结束全部会话", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes) {
                    exiting = true;
                    if (launchCancel != null) { try { launchCancel.Cancel(); } catch { } }
                    Task.Run(() => {
                        hub.StopAll();
                        Post(Close);
                    });
                }
            }
        }

        protected override void Dispose(bool disposing) {
            if (disposing) { ticker.Dispose(); tips.Dispose(); hub.Dispose(); }
            base.Dispose(disposing);
        }

        protected override void OnResize(EventArgs e) { base.OnResize(e); if (built) { Arrange(); Invalidate(); } }

        int WidthD { get { return (int)Math.Round(ClientSize.Width / scale); } }
        int HeightD { get { return (int)Math.Round(ClientSize.Height / scale); } }

        bool Compact { get { return HeightD < 388; } }
        int InputTop { get { return Compact ? 176 : 206; } }

        void Arrange() {
            int w = WidthD, h = HeightD;
            bool small = Compact;
            Box(brand, 76, small ? 3 : 15, 80, 32);
            Box(brandSub, 76, small ? 31 : 47, 160, 20);
            Box(online, w - 340, small ? 5 : 14, 312, 24);
            Box(endPoint, w - 420, small ? 29 : 40, 392, 22);
            Box(sectionTitle, 28, small ? 62 : 90, 82, 24);
            Box(homeBtn, w - 208, small ? 60 : 88, 84, 28);
            Box(otherBtn, w - 116, small ? 60 : 88, 88, 28);

            int gap = 10;
            int cardW = (w - 56 - gap * 3) / 4;
            int cx = 28, cy = small ? 94 : 122;
            Box(cardWeb, cx, cy, cardW, 74); cx += cardW + gap;
            Box(cardCodex, cx, cy, cardW, 74); cx += cardW + gap;
            Box(cardAntigravity, cx, cy, cardW, 74); cx += cardW + gap;
            Box(cardClaude, cx, cy, w - 28 - cx, 74);

            int input = InputTop;
            Box(urlTitle, 28, input + 2, 260, 24);
            Box(fillIp123Btn, w - 166, input, 138, 26);
            Box(entry, 30, input + 32, w - 60, small ? 34 : 42);
            url.Location = new Point(U(12), Math.Max(0, (entry.Height - url.PreferredHeight) / 2));
            url.Width = entry.ClientSize.Width - U(24);
            Box(hint, 28, input + (small ? 70 : 80), w - 56, 24);

            Box(desktopTitle, 42, input + (small ? 4 : 10), w - 84, 24);
            Box(desktopBody, 42, input + (small ? 28 : 36), w - 84, 38);
            Box(desktopWarn, 42, input + (small ? 67 : 78), w - 84, 22);

            int footY = h - (small ? 52 : 58);
            Box(verify, 18, footY, 88, 40);
            Box(audit, 108, footY, 90, 40);
            Box(stopAllBtn, 208, footY + 2, 98, 36);
            Box(go, w - 224, footY - 2, 196, 44);
        }

        protected override void OnPaint(PaintEventArgs e) {
            base.OnPaint(e);
            int w = WidthD, h = HeightD;
            bool small = Compact;
            var g = e.Graphics; g.ScaleTransform(scale, scale);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var dark = new SolidBrush(ink))
            using (var soft = new SolidBrush(softCard))
            using (var hair = new Pen(line, 1))
            using (var dot = new SolidBrush(ready ? mint : Hex("FFC999")))
            using (var focus = new Pen(url.Focused ? accent : line, url.Focused ? 2 : 1))
            using (var white = new Pen(Color.White, 2.4f))
            using (var green = new Pen(mint, 2.8f)) {
                g.FillRectangle(dark, 0, 0, w, small ? 56 : 78);
                int iconY = small ? 14 : 25;
                g.DrawRectangle(white, 30, iconY, 30, 27);
                g.DrawLine(white, 31, iconY + 8, 59, iconY + 8);
                g.DrawLines(green, new[] { new Point(39, iconY + 18), new Point(45, iconY + 23), new Point(54, iconY + 13) });
                int textWidth = (int)Math.Ceiling(TextRenderer.MeasureText(online.Text, online.Font).Width / scale);
                g.FillEllipse(dot, w - 40 - textWidth, small ? 13 : 22, 8, 8);

                if (IsCurrentDesktop()) {
                    g.FillRectangle(soft, 28, InputTop, w - 56, small ? 92 : 106);
                    g.DrawRectangle(hair, 28, InputTop, w - 56, small ? 92 : 106);
                } else {
                    g.DrawRectangle(focus, 28, InputTop + 30, w - 56, small ? 38 : 46);
                }

                int footLine = h - (small ? 62 : 72);
                g.DrawLine(hair, 28, footLine, w - 28, footLine);
            }
        }

#if CHECKS
        internal void Preview(string dir) {
            Directory.CreateDirectory(dir);
            initializing = false;
            var h = Handle;
            foreach (Control item in Controls) { var child = item.Handle; }
            var textbox = url.Handle;
            RefreshCatalog();
            SetProxy(null, "", Residential.Missing);
            if (go.Enabled || audit.Enabled || !homeBtn.Enabled) throw new Exception("未配置住宅网关时错误授权。");
            Save(dir, "missing-home");
            using (var dialog = new ResidentialDialog(scale, true)) {
                EnsureHandles(dialog);
                using (var bitmap = new Bitmap(dialog.Width, dialog.Height)) {
                    dialog.DrawToBitmap(bitmap, new Rectangle(0, 0, bitmap.Width, bitmap.Height));
                    bitmap.Save(Path.Combine(dir, "home.png"), System.Drawing.Imaging.ImageFormat.Png);
                }
            }
            if (selectedKind != AppKind.Chrome) throw new Exception("默认浏览器应为 Chrome。");
            SetProxy(Upstream.MockChoice(), "有线网卡 #14  →  住宅 SOCKS5", "");
            url.Text = "https://ip123.in/zh/claude-ai/";
            SelectKind(AppKind.Chrome);
            Save(dir, "web");
            if (!go.Enabled || !audit.Enabled) throw new Exception("网页和核验入口未就绪。");
            SetProxy(null, "", PhysicalPath.Ambiguous);
            Save(dir, "ambiguous");
            SetProxy(Upstream.MockChoice(), "有线网卡 #14  →  住宅 SOCKS5", "");
            url.Text = "";
            if (go.Enabled || !audit.Enabled) throw new Exception("空网址应只允许核验。");
            url.Text = "https://ip123.in/zh/claude-ai/";
            SelectKind(AppKind.Codex);
            if (!go.Text.StartsWith("启动 ", StringComparison.Ordinal)) throw new Exception("桌面端启动按钮未就绪。");
            Save(dir, "codex");
            SelectKind(AppKind.Antigravity);
            Save(dir, "antigravity");
            SelectKind(AppKind.Claude);
            Save(dir, "claude");
            Size = MinimumSize;
            SelectKind(AppKind.Chrome);
            Save(dir, "min-web");
            SelectKind(AppKind.Antigravity);
            Save(dir, "min-antigravity");
            SelectKind(AppKind.Claude);
            Save(dir, "min-claude");
            Size = SizeFromClientSize(new Size(U(720), U(404)));
            SelectKind(AppKind.Chrome);
            stopAllBtn.Visible = true; stopAllBtn.Enabled = true;
            go.Text = "停止网页窗口"; go.BackColor = danger;
            homeBtn.Enabled = audit.Enabled = verify.Enabled = false;
            online.Text = "上次核验 15:32:08";
            endPoint.Text = "有线网卡 #14  →  住宅 SOCKS5  ·  en-US  ·  America/New_York";
            Save(dir, "running");
            stopAllBtn.Visible = false;
        }
        internal void PreviewDocs(string dir) {
            Directory.CreateDirectory(dir);
            initializing = false;
            EnsureHandles(this);
            // 使用中性无本机状态夹具，避免把开发者本机运行中的软件或插件状态带入公开文档截图。
            prismInfo = new ObsidianPrismInfo();
            runOutsideCodex = runOutsideAntigravity = runOutsideClaude = false;
            descChrome = new AppDescriptor { Kind = AppKind.Chrome, SlotKey = "web", DisplayName = "Google Chrome", ExecutablePath = Paths.Self };
            descEdge = new AppDescriptor { Kind = AppKind.Edge, SlotKey = "web", DisplayName = "Microsoft Edge", ExecutablePath = Paths.Self };
            descCodex = new AppDescriptor { Kind = AppKind.Codex, SlotKey = "codex", DisplayName = "Codex", ExecutablePath = Paths.Self };
            descAntigravity = new AppDescriptor { Kind = AppKind.Antigravity, SlotKey = "antigravity", DisplayName = "Antigravity", ExecutablePath = Paths.Self };
            descClaude = new AppDescriptor { Kind = AppKind.Claude, SlotKey = "claude", DisplayName = "Claude", ExecutablePath = Paths.Self };
            webUseEdge = false;
            SetProxy(null, "", Residential.Missing);
            url.Text = "";
            SelectKind(AppKind.Chrome);
            Save(dir, "screenshot-empty");

            SetProxy(Upstream.MockChoice(), "有线网卡 #14  →  住宅 SOCKS5", "");
            url.Text = "https://ip123.in/zh/claude-ai/";
            SelectKind(AppKind.Chrome);
            Save(dir, "screenshot-main");

            using (var dialog = new ResidentialDialog(scale, true)) {
                EnsureHandles(dialog);
                using (var bitmap = new Bitmap(dialog.Width, dialog.Height)) {
                    dialog.DrawToBitmap(bitmap, new Rectangle(0, 0, bitmap.Width, bitmap.Height));
                    bitmap.Save(Path.Combine(dir, "screenshot-proxy.png"), System.Drawing.Imaging.ImageFormat.Png);
                }
            }
        }
        static void EnsureHandles(Control parent) {
            var h = parent.Handle;
            if (h == IntPtr.Zero) return;
            foreach (Control c in parent.Controls) EnsureHandles(c);
        }
        void Save(string dir, string fileName) {
            EnsureHandles(this);
            PerformLayout();
            if (sectionTitle.Right >= homeBtn.Left || homeBtn.Right >= otherBtn.Left || otherBtn.Bottom > cardWeb.Top ||
                hint.Bottom > go.Top || desktopWarn.Bottom > go.Top ||
                verify.Right >= audit.Left || audit.Right >= stopAllBtn.Left ||
                stopAllBtn.Right >= go.Left || go.Bottom > ClientSize.Height)
                throw new Exception("窗口控件发生重叠或裁切 " + fileName + " " + WidthD + "x" + HeightD);
            using (var b = new Bitmap(Width, Height)) {
                DrawToBitmap(b, new Rectangle(0, 0, Width, Height));
                b.Save(Path.Combine(dir, fileName + ".png"), System.Drawing.Imaging.ImageFormat.Png);
            }
        }
#endif
    }
}
