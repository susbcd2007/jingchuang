using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace Jing {
    // 只编辑本机加密配置。编辑时不联网，旧账号与密码不回填到输入框。
    internal sealed class ResidentialDialog : Form {
        readonly TextBox host = new TextBox(), port = new TextBox(), account = new TextBox(), password = new TextBox();
        readonly Label notice = new Label();
        readonly Button save = new Button();
        readonly float scale;
        static readonly Color Ink = Color.FromArgb(22,45,58), Muted = Color.FromArgb(76,99,111),
            Accent = Color.FromArgb(0,107,96), Alert = Color.FromArgb(153,57,26);
        Residential previous;
        string original;
        int U(int v) { return (int)Math.Round(scale*v); }

        T Add<T>(T c, int x, int y, int w, int h) where T : Control {
            c.SetBounds(U(x),U(y),U(w),U(h));
            Controls.Add(c);
            return c;
        }
        Label Caption(string title, int x, int y, int w, int h, bool bold=false) {
            return Add(new Label { Text=title, UseMnemonic=false, ForeColor=Ink,
                Font=bold ? new Font(Font, FontStyle.Bold) : Font, TextAlign=ContentAlignment.MiddleLeft },x,y,w,h);
        }
        void Field(TextBox c,string label,int x,int y,int width,int order,bool secret) {
            Caption(label,x,y,width,22,true);
            c.AccessibleName=label;
            c.TabIndex=order;
            c.UseSystemPasswordChar=secret;
            c.MaxLength=255;
            c.BorderStyle=BorderStyle.FixedSingle;
            Add(c,x,y+26,width,30);
        }
        internal ResidentialDialog(float uiScale, bool preview = false) {
            scale=uiScale;
            AutoScaleMode=AutoScaleMode.None;
            Text="住宅代理  ·  净窗";
            FormBorderStyle=FormBorderStyle.FixedDialog; MaximizeBox=false; MinimizeBox=false;
            StartPosition=FormStartPosition.CenterParent; ShowInTaskbar=false;
            Font=new Font("Microsoft YaHei UI",13f*scale,FontStyle.Regular,GraphicsUnit.Pixel);
            ClientSize=new Size(U(504),U(442));
            BackColor=Color.White;
            var title=Caption("住宅 SOCKS5 网关",24,16,456,31,true);
            title.Font=new Font("Microsoft YaHei UI",17f*scale,FontStyle.Bold,GraphicsUnit.Pixel);
            Caption("经唯一物理网卡直连此网关，域名统一经 Cloudflare DoH 加密解析。",24,49,456,25).ForeColor=Muted;
            Field(host,"网关公网 IPv4",24,88,330,0,false);
            Field(port,"端口",370,88,110,1,false);
            Field(account,"账号",24,152,456,2,true);
            Field(password,"密码",24,214,456,3,true);
            var info=Caption("使用当前 Windows 账户加密保存。普通 SOCKS5 采用明文认证。住宅直连时，网关可以看到你的宽带公网 IP。",24,277,456,44);
            info.ForeColor=Muted;
            notice.ForeColor=Accent;notice.UseMnemonic=false;
            notice.TextAlign=ContentAlignment.MiddleLeft;
            Add(notice,24,324,456,46);
            var cancel=Add(new Button { Text="取消", TabIndex=5, DialogResult=DialogResult.Cancel,
                BackColor=Color.White, ForeColor=Ink, FlatStyle=FlatStyle.Flat },244,382,98,38);
            cancel.FlatAppearance.BorderColor=Color.FromArgb(188,204,211);
            save.Text="加密保存";save.TabIndex=4;
            save.FlatStyle=FlatStyle.Flat;save.FlatAppearance.BorderSize=0;
            save.BackColor=Accent;save.ForeColor=Color.White;
            Add(save,354,382,126,38);
            save.Click+=(s,e)=>SaveProfile();
            AcceptButton=save;CancelButton=cancel;
#if CHECKS
            if (preview) {
                save.Enabled=false;
            } else
#endif
            {
                try {
                    original=Residential.CurrentStamp(true);
                    if (!String.IsNullOrEmpty(original)) previous=Residential.Load();
                } catch {
                    notice.ForeColor=Alert;
                    if (original==null) {
                        save.Enabled=false;
                        notice.Text="无法安全读取配置文件。请检查文件权限或移走损坏的配置，再重新打开设置。";
                    } else notice.Text="原配置不可用。请重新输入网关、端口、账号及密码。";
                }
            }
            if (previous!=null) {
                host.Text=previous.Host;
                port.Text=previous.Port.ToString(CultureInfo.InvariantCulture);
                notice.Text="已保存账号和密码，留空可沿用。修改网关或端口时请重新填写两项。";
            } else if (notice.Text.Length==0) {
                notice.Text="请填写全部四项。保存后，点主窗口的“出口核验”检查实际线路。";
            }
            Shown+=(s,e)=>{ if(previous!=null) password.Focus(); else host.Focus(); };
        }
        void SaveProfile() {
            int value;
            if (!Int32.TryParse(port.Text.Trim(),NumberStyles.None,CultureInfo.InvariantCulture,out value) || value<1 || value>65535) {
                notice.Text="端口须为 1 到 65535 之间的整数。";
                notice.ForeColor=Alert;
                port.Focus();return;
            }
            try {
                Residential candidate=previous==null ? new Residential(host.Text,value,account.Text,password.Text) :
                    previous.Updated(host.Text,value,account.Text,password.Text);
                candidate.Save(original ?? "");
                DialogResult=DialogResult.OK;
                Close();
            } catch (GatewayException error) {
                notice.Text=error.Message;notice.ForeColor=Alert;
            } catch {
                notice.Text="检查地址和凭据。地址只填公网 IPv4，不要粘贴完整代理链接。";
                notice.ForeColor=Alert;
            }
        }
        protected override void OnFormClosed(FormClosedEventArgs e) {
            account.Clear();password.Clear();previous=null;
            base.OnFormClosed(e);
        }
    }
}
