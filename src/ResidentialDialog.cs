using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace Jing {
    // 多路线加密配置窗口。编辑时不联网，旧账号与密码不回填到输入框。
    internal sealed class ResidentialDialog : Form {
        readonly ListBox routeList = new ListBox();
        readonly Button addBtn = new Button(), deleteBtn = new Button();
        readonly Label editorTitle = new Label(), hostLabel = new Label(), accLabel = new Label(), passLabel = new Label();
        readonly TextBox nameBox = new TextBox(), hostBox = new TextBox(), portBox = new TextBox();
        readonly TextBox accountBox = new TextBox(), passwordBox = new TextBox();
        readonly ComboBox kindBox = new ComboBox();
        readonly CheckBox stunCheck = new CheckBox();
        readonly Label notice = new Label();
        readonly Button saveOnlyBtn = new Button(), saveActivateBtn = new Button();

        readonly float scale;
        readonly bool previewMode;
        static readonly Color Ink = Color.FromArgb(22, 45, 58), Muted = Color.FromArgb(76, 99, 111),
            Line = Color.FromArgb(212, 224, 227), Soft = Color.FromArgb(248, 251, 252),
            Accent = Color.FromArgb(0, 107, 96), Alert = Color.FromArgb(153, 57, 26),
            SelectBg = Color.FromArgb(234, 246, 243);

        ProxyWorkspace workspace;
        string originalStamp;
        string editingId;
        bool suppressEvents;

        int U(int v) { return (int)Math.Round(scale * v); }

        T Add<T>(T c, int x, int y, int w, int h) where T : Control {
            c.SetBounds(U(x), U(y), U(w), U(h));
            Controls.Add(c);
            return c;
        }

        Label Caption(string title, int x, int y, int w, int h, bool bold = false) {
            return Add(new Label {
                Text = title, UseMnemonic = false, ForeColor = Ink, BackColor = Color.Transparent,
                Font = bold ? new Font(Font, FontStyle.Bold) : Font, TextAlign = ContentAlignment.MiddleLeft
            }, x, y, w, h);
        }

        void StyleInput(TextBox c, string accessible, int x, int y, int w, int order, bool secret) {
            c.AccessibleName = accessible;
            c.TabIndex = order;
            c.UseSystemPasswordChar = secret;
            c.MaxLength = 255;
            c.BorderStyle = BorderStyle.FixedSingle;
            Add(c, x, y, w, 28);
        }

        internal ResidentialDialog(float uiScale, bool preview = false) {
            scale = uiScale;
            previewMode = preview;
            AutoScaleMode = AutoScaleMode.None;
            Text = "代理路线管理  ·  净窗";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ShowInTaskbar = false;
            Font = new Font("Microsoft YaHei UI", 13f * scale, FontStyle.Regular, GraphicsUnit.Pixel);
            ClientSize = new Size(U(724), U(498));
            BackColor = Color.White;

            // 左侧：多路线列表
            var listTitle = Caption("已保存路线", 20, 16, 224, 26, true);
            listTitle.Font = new Font("Microsoft YaHei UI", 15f * scale, FontStyle.Bold, GraphicsUnit.Pixel);

            routeList.DrawMode = DrawMode.OwnerDrawFixed;
            routeList.ItemHeight = U(48);
            routeList.IntegralHeight = false;
            routeList.BorderStyle = BorderStyle.FixedSingle;
            routeList.BackColor = Soft;
            routeList.TabIndex = 0;
            routeList.DrawItem += DrawRouteItem;
            routeList.SelectedIndexChanged += (s, e) => { if (!suppressEvents) SelectFromList(); };
            Add(routeList, 20, 48, 228, 384);

            addBtn.Text = "+ 新增路线";
            addBtn.TabIndex = 1;
            addBtn.FlatStyle = FlatStyle.Flat;
            addBtn.FlatAppearance.BorderColor = Accent;
            addBtn.BackColor = Color.White;
            addBtn.ForeColor = Accent;
            addBtn.Click += (s, e) => StartNewRoute();
            Add(addBtn, 20, 444, 110, 34);

            deleteBtn.Text = "删除选中";
            deleteBtn.TabIndex = 2;
            deleteBtn.FlatStyle = FlatStyle.Flat;
            deleteBtn.FlatAppearance.BorderColor = Color.FromArgb(226, 185, 175);
            deleteBtn.BackColor = Color.White;
            deleteBtn.ForeColor = Alert;
            deleteBtn.Click += (s, e) => DeleteSelectedRoute();
            Add(deleteBtn, 138, 444, 110, 34);

            // 右侧：编辑表单
            editorTitle.Text = "新增代理路线";
            editorTitle.UseMnemonic = false;
            editorTitle.ForeColor = Ink;
            editorTitle.Font = new Font("Microsoft YaHei UI", 16.5f * scale, FontStyle.Bold, GraphicsUnit.Pixel);
            Add(editorTitle, 272, 16, 430, 28);

            Caption("经唯一物理网卡直连所选代理，域名统一通过 Cloudflare DoH 加密解析。", 272, 46, 430, 22).ForeColor = Muted;

            Caption("路线名称", 272, 78, 208, 22, true);
            StyleInput(nameBox, "路线名称", 272, 102, 208, 3, false);
            nameBox.MaxLength = 48;

            Caption("协议类型", 494, 78, 208, 22, true);
            kindBox.DropDownStyle = ComboBoxStyle.DropDownList;
            kindBox.TabIndex = 4;
            kindBox.Items.AddRange(new object[] {
                "住宅 SOCKS5 专线（推荐）",
                "通用 SOCKS5 代理",
                "通用 HTTP CONNECT 代理"
            });
            kindBox.SelectedIndex = 0;
            kindBox.SelectedIndexChanged += (s, e) => UpdateKindControls();
            Add(kindBox, 494, 102, 208, 28);

            hostLabel = Caption("网关公网 IPv4", 272, 142, 312, 22, true);
            StyleInput(hostBox, "网关地址", 272, 166, 312, 5, false);

            Caption("端口", 596, 142, 106, 22, true);
            StyleInput(portBox, "端口", 596, 166, 106, 6, false);

            accLabel = Caption("账号（必填）", 272, 206, 208, 22, true);
            StyleInput(accountBox, "账号", 272, 230, 208, 7, true);

            passLabel = Caption("密码（必填）", 494, 206, 208, 22, true);
            StyleInput(passwordBox, "密码", 494, 230, 208, 8, true);

            stunCheck.Text = "浏览器启用受控公网 STUN UDP（12 组白名单并实时核验与 TCP 一致）";
            stunCheck.Checked = true;
            stunCheck.ForeColor = Ink;
            stunCheck.TabIndex = 9;
            stunCheck.UseMnemonic = false;
            Add(stunCheck, 272, 270, 430, 26);

            var info = Caption("全部路线使用当前 Windows 账户 DPAPI 加密保存；修改协议、网关或端口时需重填凭据，绝不将旧密码误发到新地址。", 272, 302, 430, 42);
            info.ForeColor = Muted;

            notice.ForeColor = Accent;
            notice.UseMnemonic = false;
            notice.TextAlign = ContentAlignment.MiddleLeft;
            Add(notice, 272, 350, 430, 74);

            var cancel = Add(new Button {
                Text = "关闭", TabIndex = 12, DialogResult = DialogResult.Cancel,
                BackColor = Color.White, ForeColor = Ink, FlatStyle = FlatStyle.Flat
            }, 346, 444, 84, 36);
            cancel.FlatAppearance.BorderColor = Line;

            saveOnlyBtn.Text = "保存路线";
            saveOnlyBtn.TabIndex = 11;
            saveOnlyBtn.FlatStyle = FlatStyle.Flat;
            saveOnlyBtn.FlatAppearance.BorderColor = Accent;
            saveOnlyBtn.BackColor = Color.White;
            saveOnlyBtn.ForeColor = Accent;
            saveOnlyBtn.Click += (s, e) => SaveCurrent(false);
            Add(saveOnlyBtn, 440, 444, 100, 36);

            saveActivateBtn.Text = "设为当前并保存";
            saveActivateBtn.TabIndex = 10;
            saveActivateBtn.FlatStyle = FlatStyle.Flat;
            saveActivateBtn.FlatAppearance.BorderSize = 0;
            saveActivateBtn.BackColor = Accent;
            saveActivateBtn.ForeColor = Color.White;
            saveActivateBtn.Click += (s, e) => SaveCurrent(true);
            Add(saveActivateBtn, 550, 444, 152, 36);

            AcceptButton = saveActivateBtn;
            CancelButton = cancel;

            LoadInitialWorkspace();
            Shown += (s, e) => {
                if (editingId != null) passwordBox.Focus();
                else nameBox.Focus();
            };
        }

        void LoadInitialWorkspace() {
#if CHECKS
            if (previewMode) {
                var sample1 = new Residential("sample-1", "美国住宅 01", ProxyKind.ResidentialSocks5, "1.1.1.1", 1080, "demo-user", "demo-pass", UdpMode.ResidentialStun);
                var sample2 = new Residential("sample-2", "日本通用节点", ProxyKind.HttpConnect, "8.8.8.8", 8080, "", "", UdpMode.BlockAll);
                workspace = new ProxyWorkspace(new List<Residential> { sample1, sample2 }, sample1.Id, "preview");
                originalStamp = "preview";
                saveOnlyBtn.Enabled = saveActivateBtn.Enabled = deleteBtn.Enabled = false;
                BindList(sample1.Id);
                return;
            }
#endif
            try {
                originalStamp = Residential.CurrentStamp(true);
                workspace = ProxyStore.LoadWorkspace(true);
            } catch {
                workspace = new ProxyWorkspace(new List<Residential>(), "", "");
                notice.ForeColor = Alert;
                if (originalStamp == null) {
                    saveOnlyBtn.Enabled = saveActivateBtn.Enabled = deleteBtn.Enabled = addBtn.Enabled = false;
                    notice.Text = "无法安全读取配置文件。请检查文件权限或移走损坏的配置，再重新打开。";
                } else {
                    notice.Text = "原配置无法解密，请重新新增路线并保存。";
                }
            }
            if (workspace.Profiles.Count > 0) {
                BindList(workspace.Active != null ? workspace.Active.Id : workspace.Profiles[0].Id);
            } else {
                BindList(null);
                StartNewRoute();
            }
        }

        void BindList(string selectId) {
            suppressEvents = true;
            try {
                routeList.Items.Clear();
                int targetIndex = -1;
                for (int i = 0; i < workspace.Profiles.Count; i++) {
                    var p = workspace.Profiles[i];
                    routeList.Items.Add(p);
                    if (selectId != null && String.Equals(p.Id, selectId, StringComparison.Ordinal))
                        targetIndex = i;
                }
                if (targetIndex >= 0) {
                    routeList.SelectedIndex = targetIndex;
                    PopulateEditor(workspace.Profiles[targetIndex]);
                } else if (workspace.Profiles.Count > 0 && editingId != null) {
                    routeList.SelectedIndex = 0;
                    PopulateEditor(workspace.Profiles[0]);
                } else {
                    routeList.ClearSelected();
                }
                deleteBtn.Enabled = !previewMode && routeList.SelectedItem is Residential;
            } finally {
                suppressEvents = false;
            }
            routeList.Invalidate();
        }

        void DrawRouteItem(object sender, DrawItemEventArgs e) {
            if (e.Index < 0 || e.Index >= routeList.Items.Count) return;
            var item = routeList.Items[e.Index] as Residential;
            if (item == null) return;
            bool selected = (e.State & DrawItemState.Selected) != 0;
            bool isActive = workspace != null && String.Equals(workspace.SelectedId, item.Id, StringComparison.Ordinal);
            Color bg = selected ? SelectBg : Soft;
            using (var b = new SolidBrush(bg)) e.Graphics.FillRectangle(b, e.Bounds);
            using (var p = new Pen(Line)) e.Graphics.DrawLine(p, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);

            int pad = U(8);
            string title = (isActive ? "● " : "") + item.Name;
            string sub = item.KindBadge + " · " + item.EndpointSummary;
            using (var tf = new Font("Microsoft YaHei UI", 12.5f * scale, FontStyle.Bold, GraphicsUnit.Pixel))
            using (var sf = new Font("Microsoft YaHei UI", 11f * scale, FontStyle.Regular, GraphicsUnit.Pixel)) {
                var r1 = new Rectangle(e.Bounds.Left + pad, e.Bounds.Top + U(6), e.Bounds.Width - pad * 2, U(18));
                var r2 = new Rectangle(e.Bounds.Left + pad, e.Bounds.Top + U(25), e.Bounds.Width - pad * 2, U(16));
                TextRenderer.DrawText(e.Graphics, title, tf, r1, isActive ? Accent : Ink, TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                TextRenderer.DrawText(e.Graphics, sub, sf, r2, Muted, TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            }
        }

        void SelectFromList() {
            var item = routeList.SelectedItem as Residential;
            deleteBtn.Enabled = !previewMode && item != null;
            if (item != null) PopulateEditor(item);
        }

        void StartNewRoute() {
            suppressEvents = true;
            routeList.ClearSelected();
            suppressEvents = false;
            editingId = null;
            deleteBtn.Enabled = false;
            editorTitle.Text = "新增代理路线";
            nameBox.Text = "住宅专线 " + (workspace.Profiles.Count + 1).ToString(CultureInfo.InvariantCulture);
            kindBox.SelectedIndex = 0;
            hostBox.Text = "";
            portBox.Text = "";
            accountBox.Clear();
            passwordBox.Clear();
            stunCheck.Checked = true;
            UpdateKindControls();
            notice.ForeColor = Accent;
            notice.Text = "填写路线信息后点击“设为当前并保存”。支持管理最多 32 条路线并随时切换。";
            nameBox.Focus();
        }

        void PopulateEditor(Residential item) {
            editingId = item.Id;
            editorTitle.Text = "编辑路线：" + item.Name;
            nameBox.Text = item.Name;
            kindBox.SelectedIndex = (int)item.Kind;
            hostBox.Text = item.Host;
            portBox.Text = item.Port.ToString(CultureInfo.InvariantCulture);
            accountBox.Clear();
            passwordBox.Clear();
            stunCheck.Checked = item.EffectiveUdpMode == UdpMode.ResidentialStun;
            UpdateKindControls();
            notice.ForeColor = Accent;
            notice.Text = item.HasCredentials ?
                "此路线已加密保存账号与密码，留空可沿用；若修改协议、地址或端口请重新填写。" :
                "此路线当前未启用认证（无账号密码）。可直接点击“设为当前并保存”切换使用。";
        }

        ProxyKind SelectedKind() {
            if (kindBox.SelectedIndex == 1) return ProxyKind.Socks5;
            if (kindBox.SelectedIndex == 2) return ProxyKind.HttpConnect;
            return ProxyKind.ResidentialSocks5;
        }

        void UpdateKindControls() {
            ProxyKind k = SelectedKind();
            if (k == ProxyKind.ResidentialSocks5) {
                hostLabel.Text = "网关公网 IPv4（禁止域名）";
                accLabel.Text = "账号（必填）";
                passLabel.Text = "密码（必填）";
                stunCheck.Enabled = true;
            } else if (k == ProxyKind.Socks5) {
                hostLabel.Text = "网关公网 IPv4 或域名";
                accLabel.Text = "账号（可选）";
                passLabel.Text = "密码（可选）";
                stunCheck.Enabled = true;
            } else {
                hostLabel.Text = "HTTP 代理公网 IPv4 或域名";
                accLabel.Text = "账号（可选）";
                passLabel.Text = "密码（可选）";
                stunCheck.Checked = false;
                stunCheck.Enabled = false;
            }
        }

        Residential FindById(string id) {
            if (String.IsNullOrEmpty(id) || workspace == null) return null;
            for (int i = 0; i < workspace.Profiles.Count; i++) {
                if (String.Equals(workspace.Profiles[i].Id, id, StringComparison.Ordinal))
                    return workspace.Profiles[i];
            }
            return null;
        }

        void SaveCurrent(bool activateAndClose) {
            int port;
            if (!Int32.TryParse(portBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out port) || port < 1 || port > 65535) {
                notice.Text = "端口须为 1 到 65535 之间的整数。";
                notice.ForeColor = Alert;
                portBox.Focus();
                return;
            }
            ProxyKind kind = SelectedKind();
            UdpMode udp = (kind != ProxyKind.HttpConnect && stunCheck.Checked) ? UdpMode.ResidentialStun : UdpMode.BlockAll;
            try {
                Residential existing = FindById(editingId);
                Residential candidate = existing == null
                    ? new Residential(Guid.NewGuid().ToString("N"), nameBox.Text, kind, hostBox.Text, port, accountBox.Text, passwordBox.Text, udp)
                    : existing.Updated(nameBox.Text, kind, hostBox.Text, port, accountBox.Text, passwordBox.Text, udp);

                var nextList = new List<Residential>(workspace.Profiles);
                int idx = nextList.FindIndex(p => String.Equals(p.Id, candidate.Id, StringComparison.Ordinal));
                if (idx >= 0) nextList[idx] = candidate;
                else nextList.Add(candidate);

                string nextSelected = activateAndClose || String.IsNullOrEmpty(workspace.SelectedId) || nextList.Count == 1
                    ? candidate.Id : workspace.SelectedId;

                var nextWs = new ProxyWorkspace(nextList, nextSelected, originalStamp);
                ProxyStore.SaveWorkspace(nextWs, originalStamp ?? "");
                workspace = nextWs;
                originalStamp = nextWs.Stamp;
                editingId = candidate.Id;
                accountBox.Clear();
                passwordBox.Clear();
                BindList(candidate.Id);

                if (activateAndClose) {
                    DialogResult = DialogResult.OK;
                    Close();
                } else {
                    notice.ForeColor = Accent;
                    notice.Text = "已加密保存路线「" + candidate.Name + "」。";
                }
            } catch (GatewayException error) {
                notice.Text = error.Message;
                notice.ForeColor = Alert;
            } catch {
                notice.Text = "请检查地址和凭据格式，勿粘贴带协议前缀的完整链接。";
                notice.ForeColor = Alert;
            }
        }

        void DeleteSelectedRoute() {
            var item = routeList.SelectedItem as Residential;
            if (item == null) return;
            if (MessageBox.Show(this, "确认删除代理路线「" + item.Name + "」？此操作不可撤销。", "删除代理路线", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            try {
                var nextList = new List<Residential>(workspace.Profiles);
                nextList.RemoveAll(p => String.Equals(p.Id, item.Id, StringComparison.Ordinal));
                string nextSelected = workspace.SelectedId;
                if (String.Equals(nextSelected, item.Id, StringComparison.Ordinal))
                    nextSelected = nextList.Count > 0 ? nextList[0].Id : "";
                var nextWs = new ProxyWorkspace(nextList, nextSelected, originalStamp);
                ProxyStore.SaveWorkspace(nextWs, originalStamp ?? "");
                workspace = nextWs;
                originalStamp = nextWs.Stamp;
                if (workspace.Profiles.Count > 0) BindList(workspace.SelectedId);
                else { BindList(null); StartNewRoute(); }
                notice.ForeColor = Accent;
                notice.Text = "已删除路线「" + item.Name + "」。";
                DialogResult = DialogResult.None;
            } catch (Exception ex) {
                notice.ForeColor = Alert;
                notice.Text = ex.GetBaseException().Message;
            }
        }

        protected override void OnFormClosed(FormClosedEventArgs e) {
            accountBox.Clear();
            passwordBox.Clear();
            base.OnFormClosed(e);
        }
    }
}
