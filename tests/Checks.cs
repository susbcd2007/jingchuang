using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Jing {
    internal class Checks {
        static int count;
        static UdpMode selectedUdp = UdpMode.ResidentialStun;
        static void CheckPath(Upstream route) {
            Test(route != null, "confirmed residential direct route");
            int direct = Volatile.Read(ref route.DirectConnections);
            Test(direct >= route.DnsQueries + 1, "physical socket checks=" + direct);
        }
        static void Test(bool ok, string label) {
            if (!ok) throw new Exception("FAIL: " + label);
            Console.WriteLine("OK " + (++count) + " " + label);
        }
        static void Denied(Action action, string label) {
            bool denied = false; try { action(); } catch { denied = true; } Test(denied, label);
        }

        [STAThread]
        internal static int Main(string[] args) {
            try {
                if (args.Length > 0 && args[0] == "--guard") return Guard.Serve(args);
                if (args.Length > 0 && (args[0] == "--probe" || args[0] == "--probe-ipc" || args[0] == "--probe-udp")) return Probe.Run(args);
                if (args.Length > 0 && args[0] == "--wait") { Thread.Sleep(30000); return 0; }
                while (args.Length > 1 && (args[args.Length - 1] == "--udp" || args[args.Length - 1] == "--strict")) {
                    string tail = args[args.Length - 1];
                    if (tail == "--strict") selectedUdp = UdpMode.BlockAll;
                    else selectedUdp = UdpMode.ResidentialStun;
                    args = args.Take(args.Length - 1).ToArray();
                }
                if (args.Length>0 && args[0]=="--physical") {
                    var c=Upstream.Detect();
                    Test(c.HasHome,"physical route to configured gateway verified locally");
                    Test(c.DirectConnections==0,"no traffic when idle");
                    Console.WriteLine(c.Display);
                    return 0;
                }
                if (args.Length > 0 && args[0] == "--admin-test") {
                    Console.WriteLine(SessionHub.RunSelfTest((a,b)=>Console.WriteLine(a+" "+b),CancellationToken.None));
                    return 0;
                }
                if (args.Length > 0 && args[0] == "--curl-live") {
                    using (var hub = new SessionHub()) {
                        var c=Upstream.Inspect();
                        var t=new Target(Path.Combine(Environment.SystemDirectory,"curl.exe"),
                            args.Length > 1 && args[1]=="api" ? ExitAudit.IpUrl : "https://ip123.in/zh/claude-ai/");
                        Console.WriteLine(hub.Launch(t,c,(a,b)=>Console.WriteLine(a),CancellationToken.None));
                        Test(!hub.HasActive && !hub.Dirty && !hub.RulesLeft,"curl release");
                    }
                    return 0;
                }
                if (args.Length>0 && args[0]=="--pipe-test") {
                    foreach(int failures in new[]{1,2}) using(var hub=new SessionHub()) {
                        hub.TestEarlyExits=failures;
                        bool refused=false;
                        try {
                            hub.Launch(new Target(Paths.DefaultBrowser(),"https://ip123.in/zh/claude-ai/"),Upstream.Inspect(),
                                (a,b)=>Console.WriteLine(a),CancellationToken.None,null,selectedUdp);
                        } catch(Exception e) {
                            if(!e.Message.Contains("两次在首条控制消息前断开"))throw;
                            Console.WriteLine(e.Message);
                            refused=true;
                        }
                        Test(hub.TestBrowserStarts==2 && refused==(failures==2) && hub.HasActive==!refused,"bounded startup recovery");
                        hub.StopAll();
                        Test(!hub.HasActive && !hub.Dirty && !hub.RulesLeft,"cleanup after pipe failure");
                    }
                    return 0;
                }
                if (args.Length > 0 && args[0] == "--faults") { Faults(); return 0; }
                if (args.Length > 0 && args[0] == "--route-live") { LiveRoute(); return 0; }
                if (args.Length > 0 && args[0] == "--audit-site") { CheckSite("chrome",true); return 0; }
                if (args.Length > 0 && args[0] == "--desktop-live") { DesktopLiveTest(args.Length > 1 ? args[1] : "claude"); return 0; }
                if (args.Length > 0 && args[0] == "--stage") { Stage(); return 0; }
                if (args.Length > 0 && args[0] == "--ip123") { CheckSite(args.Length > 1 ? args[1] : "chrome"); return 0; }
                if (args.Length > 0 && args[0] == "--hub-test") { HubBrowserTest(args.Length > 1 ? args[1] : "edge"); return 0; }
                if (args.Length > 0 && args[0] == "--browser-test") { BrowserTest(args.Length > 1 ? args[1] : "chrome"); return 0; }
                if (args.Length > 0 && args[0] == "--relay") { Bridge(); return 0; }
                if (args.Length > 0 && args[0] == "--udp-relay") { UdpBridge(); return 0; }
                if (args.Length > 0 && args[0] == "--job") { JobCheck(); return 0; }
                if (args.Length > 0 && args[0] == "--ui") {
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    using (var ui = new MainForm(args.Length > 2 ? float.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture) : 1)) ui.Preview(args[1]);
                    return 0;
                }
                if (args.Length > 0 && args[0] == "--docs-ui") {
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    using (var ui = new MainForm(args.Length > 2 ? float.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture) : 1.25f)) ui.PreviewDocs(args[1]);
                    return 0;
                }

                // 1. WFP ABI & 基础路径
                Test(Filters.Layout(), "WFP ABI");
                string browserExe = Paths.InstalledBrowser(false) ?? Paths.InstalledBrowser(true);
                Test(!String.IsNullOrEmpty(browserExe), "detected browser " + Path.GetFileName(browserExe));
                if (Paths.InstalledBrowser(false) != null) Test(Path.GetFileName(Paths.DefaultBrowser()) == "chrome.exe", "default Chrome");
                Test(Filters.AppIdValid(Paths.Self), "FwpmGetAppIdFromFileName0 self");

                // 2. 地区与语言映射
                foreach (string sample in new[] { "US|California|en-US", "JP|Tokyo|ja-JP", "GB|England|en-GB", "CA|Quebec|fr-CA", "CA|Ontario|en-CA", "CH|Vaud|fr-CH", "CH|Ticino|it-CH", "DE|Berlin|de-DE", "SG|Singapore|en-SG", "CN|Shanghai|zh-CN", "TW|Taipei|zh-TW", "HK|Hong Kong|zh-HK", "KR|Seoul|ko-KR", "ES|Madrid|es-ES" }) {
                    var fields = sample.Split('|');
                    var r = Fixture(fields[0], fields[1]);
                    Test(r.Language == fields[2], "region " + sample);
                }
                Test(Fixture("US", "California").PosixLocale == "en_US.UTF-8", "posix locale");
                foreach (string bad in new[] { "", "ZZ", "XX", "US--lang", "１２", "US,en" }) Denied(() => Fixture(bad, ""), "invalid country " + bad);

                // 3. IP123 与备用多源 JSON & HTTP 分帧
                string record = "{\"ip\":\"192.0.2.3\",\"time_zone\":\"America/Los_Angeles\"}";
                Test(ExitZone.Parse(record) == "America/Los_Angeles", "IP123 zone");
                Test(ExitZone.Parse(record.Replace("America/Los_Angeles", "Asia/Shanghai")) == "Asia/Shanghai", "another zone");
                string ipsbRecord = "{\"ip\":\"192.0.2.3\",\"country_code\":\"US\",\"region\":\"California\",\"city\":\"Los Angeles\",\"timezone\":\"America/Los_Angeles\"}";
                Test(new BrowserRegion(ipsbRecord).Zone == "America/Los_Angeles" && new BrowserRegion(ipsbRecord).Language == "en-US", "ip.sb fallback schema");
                string ipwhoisRecord = "{\"ip\":\"192.0.2.3\",\"country_code\":\"JP\",\"region\":\"Tokyo\",\"city\":\"Tokyo\",\"timezone\":{\"id\":\"Asia/Tokyo\"}}";
                Test(new BrowserRegion(ipwhoisRecord).Zone == "Asia/Tokyo" && new BrowserRegion(ipwhoisRecord).Language == "ja-JP", "ipwho.is fallback schema");
                Denied(() => ExitZone.Parse("{}"), "missing time zone");
                Denied(() => ExitZone.Parse(record.Replace("America/Los_Angeles", "America/Los_Angeles\\\"")), "malformed zone");
                Denied(() => ExitZone.Parse(record.Replace("192.0.2.3", "127.0.0.1")), "loopback response");
                foreach (var content in new[] {
                    "Content-Length: " + record.Length + "\r\n\r\n" + record,
                    "Transfer-Encoding: chunked\r\n\r\n" + record.Length.ToString("X") + "\r\n" + record + "\r\n0\r\n\r\n" }) {
                    using (var reply = new MemoryStream(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n" + content)))
                        Test(ExitZone.Body(reply) == record, "valid HTTP framing");
                }
                foreach (var failure in new[] { "HTTP/1.1 302 Found\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 80000\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{}" })
                    Denied(() => ExitZone.Body(new MemoryStream(Encoding.ASCII.GetBytes(failure))), "HTTP failure");

                // 4. 公网 IPv4 白名单与私网/Fake-IP/回环拦截（保障 1.1.1.1 Cloudflare 检测同时零内网泄露）
                IPAddress ipOut;
                foreach (string pub in new[] { "1.1.1.1", "1.0.0.1", "8.8.8.8", "23.172.10.20" })
                    Test(Policy.IsCanonicalPublicIPv4(pub, out ipOut), "public IPv4 allowed " + pub);
                foreach (string priv in new[] { "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "127.1", "01.1.1.1", "169.254.1.1", "172.16.0.1", "172.31.255.1", "192.0.0.1", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.19.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::1" })
                    Test(!Policy.IsCanonicalPublicIPv4(priv, out ipOut), "non-public IP denied " + priv);

                // 5. URL 与 CONNECT / HTTP 代理策略
                Test(Policy.Url(" example.com ") == "https://example.com/", "HTTPS default");
                Test(Policy.Url("https://中文网站.com/你好?x=1").StartsWith("https://xn--"), "IDN");
                Test(Policy.Url("HTTPS://Example.COM/a?q=3#bar") == "https://example.com/a?q=3#bar", "path");
                foreach (string s in new[] { "", "http://example.com", "ftp://example.com", "file:///c:/ok", "https://u:p@example.com", "https://localhost", "127.0.0.1", "127.1", "0x7f000001", "2130706433", "https://[::1]/", "https://a.local", "example.com:8443", "https://x.internal", "example.com\r\nbad", "example.com\" --foo", "https://@example.com", "//localhost", "example.com\\a", "example.com/" + new string('a', 2048), "http:foo" })
                    Denied(() => Policy.Url(s), "URL blocked");
                foreach (string s in new[] { "GET / HTTP/1.1\r\n\r\n", "CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n", "CONNECT hello.local:443 HTTP/1.1\r\n\r\n", "CONNECT example.com:80 HTTP/1.1\r\n\r\n", "CONNECT example.com:443 HTTP/1.1\n\n" })
                    Denied(() => Policy.Target(s), "strict CONNECT rejected");
                Test(Policy.Target("CONNECT ExAmple.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n") == "example.com", "CONNECT domain");
                var cf = Policy.ParseConnect("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n", false, true);
                Test(cf.Host == "1.1.1.1" && cf.Port == 443 && cf.IsIp, "CONNECT public IPv4 1.1.1.1");
                Denied(() => Policy.ParseConnect("CONNECT 198.18.0.1:443 HTTP/1.1\r\n\r\n", true, true), "CONNECT fake-ip blocked");
                Denied(() => Policy.ParseConnect("CONNECT 192.168.1.1:443 HTTP/1.1\r\n\r\n", true, true), "CONNECT LAN IP blocked");
                var deskPort = Policy.ParseConnect("CONNECT api.openai.com:8443 HTTP/1.1\r\n\r\n", true, true);
                Test(deskPort.Host == "api.openai.com" && deskPort.Port == 8443 && !deskPort.IsIp, "DesktopApp non-443 CONNECT");
                string rewritten;
                var httpReq = Policy.ParseHttpProxyRequest("GET http://example.com/test?a=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n", out rewritten);
                Test(httpReq.Host == "example.com" && httpReq.Port == 80 && rewritten.StartsWith("GET /test?a=1 HTTP/1.1\r\n") && !rewritten.Contains("Proxy-Connection"), "DesktopApp plain HTTP rewrite");
                Denied(() => Policy.ParseHttpProxyRequest("GET http://127.0.0.1:7877/ HTTP/1.1\r\n\r\n", out rewritten), "DesktopApp loopback HTTP blocked");

                // 6. 路径、配置隔离与签名校验
                Test(Residential.FileName.Contains("JingChuang-Residential"), "isolated residential profile path");
                Test(Paths.Root.Contains("JingChuang-Residential"), "isolated session root path");
                Denied(() => Paths.Dir(".."), "traversal");
                Denied(() => new Target(@"\\server\test\chrome.exe", "example.com"), "UNC");
                Denied(() => new Target(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "example.com"), "unsupported");
                using (var token = new CancellationTokenSource()) { token.Cancel(); Denied(() => SessionHub.RunSelfTest((a, b) => { }, token.Token), "early cancellation"); }
                Test(Signature.Valid(browserExe), "browser trust");
                Test(!Signature.Valid(Paths.Self), "unsigned blocked");

                // 7. 出口校验、断流、受控 UDP、多路线、自定义应用与守护路径验证。
                PathTests();
                RouteChecks();
                UdpUnitTests();
                ProfileTests();
                DnsTests();
                CheckDesktopApps();
                V28FeatureTests();

                Console.WriteLine("PASS " + count);
                return 0;
            } catch (Exception e) { Console.Error.WriteLine(e); return 1; }
        }

        const string SimulatedRegion = "{\"ip\":\"1.1.1.1\",\"time_zone\":\"America/Los_Angeles\",\"country_code\":\"US\"}";
        static void PathTests() {
            Test(PhysicalPath.IsHardware(6,0,5,1,1,1),"hardware Ethernet");
            Test(PhysicalPath.IsHardware(71,0,5,1,1,1),"hardware Wi-Fi");
            foreach(byte flags in new byte[]{0,2,4,7,9,17,33,65,129})
                Test(!PhysicalPath.IsHardware(6,0,flags,1,1,1),"reject virtual, filtered, offline or unauthenticated NIC");
            Test(!PhysicalPath.IsHardware(131,0,5,1,1,1) && !PhysicalPath.IsHardware(6,1,5,1,1,1),"reject tunnel");
            Test(!PhysicalPath.IsHardware(6,0,5,2,1,1) && !PhysicalPath.IsHardware(6,0,5,1,2,1) &&
                 !PhysicalPath.IsHardware(6,0,5,1,1,2),"disconnected NIC denied");
            foreach(var value in new[]{"127.0.0.1","0.0.0.0","169.254.1.2","198.18.0.1","198.19.0.3","::1","239.0.0.1"})
                Test(!PhysicalPath.LocalAddress(IPAddress.Parse(value)),"invalid local source");
            Test(PhysicalPath.LocalAddress(IPAddress.Parse("192.168.1.2")),"local NIC can use private source");
            PhysicalPath.RequireSingle(1);
            Denied(()=>PhysicalPath.RequireSingle(0),"missing physical interface");
            Denied(()=>PhysicalPath.RequireSingle(2),"ambiguous physical interfaces");
            var a=Upstream.MockChoice();
            a.RequireSame(Upstream.MockChoice());
            Denied(()=>a.RequireSame(new Upstream()),"mismatched approval blocked");
            Denied(()=>a.RequireSame(null),"missing approval blocked");
        }

        static void RouteChecks() {
            var ip = IPAddress.Parse("1.1.1.1");
            var other = IPAddress.Parse("8.8.8.8");
            string place;
            const string trace = "h=www.cloudflare.com\nip=1.1.1.1\ncolo=LAX\n";
            Test(ExitAudit.ParseCloud(trace, out place).Equals(ip) && place=="LAX","Cloudflare trace");
            Test(SiteIp("本机出口 IP\n1.1.1.1\n", "本机出口 IP").Equals(ip),"read site exit");
            Denied(()=>SiteIp("本机出口 IP\n--\n","本机出口 IP"),"missing site exit blocked");
            Denied(()=>SiteIp("本机出口 IP\n1.1.1.1\n本机出口 IP\n1.1.1.1\n","本机出口 IP"),"duplicate site exit blocked");
            foreach (string bad in new[] { "", "html", trace+trace, trace+"colo=ABC\n", trace+"ip=8.8.8.8\n", trace.Replace("www.", ""), trace.Replace("1.1.1.1","127.0.0.1") })
                Denied(() => ExitAudit.ParseCloud(bad, out place), "invalid Cloudflare trace blocked");
            foreach (string addr in new[]{"127.0.0.1","1","10.1.1.1","198.18.0.1","192.0.2.3","::ffff:127.0.0.1","::1","0.0.0.0","203.0.113.25","1.1.1.01"})
                Denied(()=>ExitZone.Address(SimulatedRegion.Replace("1.1.1.1",addr)),"invalid baseline blocked");
            Denied(()=>ExitRoute.Simulated(SimulatedRegion, c=>other, CancellationToken.None),"initial exits disagree");
            var result = ip;
            int calls = 0;
            using (var cancel = new CancellationTokenSource()) {
                var route = ExitRoute.Simulated(SimulatedRegion,c=>{calls++;return result;},cancel.Token);
                Test(route.Valid() && route.Matches(ip) && calls==1,"matching baseline");
                route.Refresh(cancel.Token,false,2000);
                Test(calls==1,"recent duplicate skipped");
                result = other;
                Denied(()=>route.Refresh(cancel.Token),"changed exit trips");
                Test(!route.Valid() && route.Matches(ip),"baseline cannot move");
                result = ip;
                Denied(()=>route.Refresh(cancel.Token),"no restart after failure");
                var stale = ExitRoute.Simulated(SimulatedRegion, c=>ip,cancel.Token);
                stale.ExpireForTest();
                Test(!stale.Valid(),"expired lease");
                Denied(()=>stale.Refresh(cancel.Token),"expired cannot forward");
                int reads=0;
                var lost=ExitRoute.Simulated(SimulatedRegion,c=>{if(++reads>1)throw new IOException();return ip;},cancel.Token);
                Denied(()=>lost.Refresh(cancel.Token),"endpoint failure stops");
                Test(!lost.Valid(),"failed check stays closed");
                var fresh=ExitRoute.Simulated(SimulatedRegion,c=>ip,cancel.Token);
                cancel.Cancel();
                Test(!fresh.Valid(),"cancel session closes gate");
                Denied(()=>fresh.Refresh(CancellationToken.None),"no probe after cancellation");
            }
            bool exposed;
            Test(ExitAudit.IceResult("1,0,0,0,0,0",out exposed) && !exposed,"complete ICE");
            Test(!ExitAudit.IceResult("1,1,1,0,0,1",out exposed) && exposed,"ICE raw candidate warning");
            Test(!ExitAudit.IceResult("0,0,0,0,0,0",out exposed),"ICE incomplete not passed");
            Test(!ExitAudit.IceResult("unavailable",out exposed),"ICE unavailable not passed");
            Denied(()=>new Target(AppKind.Curl,Paths.DefaultBrowser(),"example.com"),"mismatched kind");
        }
        static void Faults() {
            var baseAddress = IPAddress.Parse("1.1.1.1");
            var wrongAddress = IPAddress.Parse("8.8.8.8");
            int step = 0;
            using (var hub = new SessionHub()) {
                using (var done = new ManualResetEventSlim(false)) {
                    int faults = 0;
                    hub.Notice += (a,b,error) => {
                        Console.WriteLine(a + " " + b);
                        if (error) { Interlocked.Increment(ref faults); done.Set(); }
                    };
                    hub.Simulation = ExitRoute.Simulated(SimulatedRegion, t => Volatile.Read(ref step)==1 ? wrongAddress : baseAddress, CancellationToken.None);
                    hub.StartDummy("testA");
                    hub.StartDummy("testB");
                    Test(hub.Snapshot().Sessions.Count==2 && hub.Snapshot().Active, "two probes one protected run");
                    hub.StopSlot("testA");
                    Test(hub.IsRunning("testB") && !hub.IsRunning("testA"), "one probe stopped without stopping other");
                    Interlocked.Exchange(ref step,1);
                    Denied(()=>hub.VerifyNow(),"remote change blocks further operation");
                    Test(done.Wait(6000) && !hub.HasActive && !hub.Snapshot().Active && !hub.Dirty && !hub.RulesLeft,"change stops run and clears all rules");
                    done.Reset();
                    hub.Simulation = ExitRoute.Simulated(SimulatedRegion,t=>{if(Volatile.Read(ref step)==2)throw new IOException();return baseAddress;},CancellationToken.None);
                    hub.StartDummy("testB");
                    Test(hub.IsRunning("testB"),"same slot safely restarted");
                    Interlocked.Exchange(ref step,2);
                    Test(done.Wait(22000) && !hub.HasActive && !hub.Snapshot().Active && !hub.Dirty && !hub.RulesLeft,"scheduled outage kills test program and cleans up");
                    done.Reset();
                    hub.Simulation=ExitRoute.Simulated(SimulatedRegion,t=>baseAddress,CancellationToken.None);
                    hub.StartDummy("testC");
                    var original=hub.TestRoute;
                    original.SimulateAdapterLoss();
                    Test(done.Wait(5500) && !hub.HasActive && !hub.Snapshot().Active && !hub.Dirty && !hub.RulesLeft,
                        "lost physical interface stops the job and clears rules");
                    Test(original.DirectConnections==0,"no alternative connection on physical route loss");
                    Test(faults==3,"one failure notice per generation");
                }
            }
        }

        static void LiveRoute() {
            var core = Upstream.Inspect();
            using (var stop = new CancellationTokenSource()) {
                StunUdpRelay udp = selectedUdp == UdpMode.ResidentialStun ? StunUdpRelay.StartDirect(core, CancellationToken.None) : null;
                try {
                    Func<CancellationToken, IPAddress> udpProbe = udp != null ? (Func<CancellationToken, IPAddress>)(t => udp.VerifyLive(t)) : null;
                    var route = ExitRoute.Open(core, stop.Token, CancellationToken.None, udpProbe);
                    Test(route.Valid(), "IP123 and Cloudflare baseline · " + route.Region.Summary);
                    if (udp != null) Test(route.UdpEnabled && route.UdpVerified, "residential UDP exit matches TCP baseline");
                    Test(core.DnsQueries >= 2, "DoH on selected residential route, queries=" + core.DnsQueries);
                    CheckPath(core);
                    route.Refresh(CancellationToken.None);
                    Test(route.Valid(), udp != null ? "Cloudflare and STUN UDP repeat match" : "Cloudflare repeat matches");
                    stop.Cancel();
                    Test(!route.Valid(), "closed after stop");
                } finally {
                    if (udp != null) udp.Dispose();
                }
            }
        }

        static byte[] BuildMockStunReply(byte[] request, IPAddress mappedIp, int mappedPort, bool xorAttr) {
            byte[] reply = new byte[32];
            reply[0] = 0x01; reply[1] = 0x01; // Binding Success Response
            reply[2] = 0x00; reply[3] = 0x0C; // Length = 12 (4 hdr + 8 val)
            reply[4] = 0x21; reply[5] = 0x12; reply[6] = 0xA4; reply[7] = 0x42;
            Buffer.BlockCopy(request, 8, reply, 8, 12);
            reply[20] = 0x00; reply[21] = (byte)(xorAttr ? 0x20 : 0x01);
            reply[22] = 0x00; reply[23] = 0x08;
            reply[24] = 0x00; reply[25] = 0x01; // IPv4
            byte[] ip = mappedIp.GetAddressBytes();
            if (xorAttr) {
                int xp = mappedPort ^ 0x2112;
                reply[26] = (byte)(xp >> 8); reply[27] = (byte)(xp & 0xFF);
                reply[28] = (byte)(ip[0] ^ 0x21); reply[29] = (byte)(ip[1] ^ 0x12);
                reply[30] = (byte)(ip[2] ^ 0xA4); reply[31] = (byte)(ip[3] ^ 0x42);
            } else {
                reply[26] = (byte)(mappedPort >> 8); reply[27] = (byte)(mappedPort & 0xFF);
                Buffer.BlockCopy(ip, 0, reply, 28, 4);
            }
            return reply;
        }

        static void UdpUnitTests() {
            string tx;
            byte[] req = StunCodec.BuildBindingRequest(out tx);
            string parsedTx;
            Test(req.Length == 20 && StunCodec.IsValidBindingRequest(req, 0, req.Length, out parsedTx) && parsedTx == tx, "STUN Binding Request roundtrip");
            byte[] badReq = (byte[])req.Clone(); badReq[1] = 2;
            Test(!StunCodec.IsValidBindingRequest(badReq, 0, badReq.Length, out parsedTx), "STUN non-Binding rejected");
            byte[] badCookie = (byte[])req.Clone(); badCookie[4] = 0;
            Test(!StunCodec.IsValidBindingRequest(badCookie, 0, badCookie.Length, out parsedTx), "STUN bad cookie rejected");
            Test(!StunCodec.IsValidBindingRequest(new byte[19], 0, 19, out parsedTx), "STUN short request rejected");
            Test(!StunCodec.IsValidBindingRequest(new byte[1284], 0, 1284, out parsedTx), "STUN oversized request rejected");

            var pubIp = IPAddress.Parse("1.1.1.1");
            byte[] xorReply = BuildMockStunReply(req, pubIp, 41234, true);
            IPAddress mapped; int mappedPort;
            Test(StunCodec.TryParseBindingSuccess(xorReply, 0, xorReply.Length, out parsedTx, out mapped, out mappedPort) &&
                parsedTx == tx && mapped.Equals(pubIp) && mappedPort == 41234, "STUN XOR-MAPPED-ADDRESS parsed");
            byte[] plainReply = BuildMockStunReply(req, IPAddress.Parse("8.8.8.8"), 51234, false);
            Test(StunCodec.TryParseBindingSuccess(plainReply, 0, plainReply.Length, out parsedTx, out mapped, out mappedPort) &&
                parsedTx == tx && mapped.Equals(IPAddress.Parse("8.8.8.8")) && mappedPort == 51234, "STUN MAPPED-ADDRESS fallback parsed");
            byte[] privReply = BuildMockStunReply(req, IPAddress.Parse("192.168.1.5"), 41234, true);
            Test(!StunCodec.TryParseBindingSuccess(privReply, 0, privReply.Length, out parsedTx, out mapped, out mappedPort), "STUN private mapped IP rejected");
            byte[] fakeReply = BuildMockStunReply(req, IPAddress.Parse("198.18.0.1"), 41234, true);
            Test(!StunCodec.TryParseBindingSuccess(fakeReply, 0, fakeReply.Length, out parsedTx, out mapped, out mappedPort), "STUN fake-ip mapped IP rejected");
            Test(!StunCodec.TryParseBindingSuccess(xorReply, 0, 24, out parsedTx, out mapped, out mappedPort), "STUN truncated reply rejected");

            byte[] wrapped = Socks5Udp.Wrap(pubIp, 3478, req, 0, req.Length);
            IPAddress srcIp; int srcPort, off, len;
            Test(Socks5Udp.TryUnwrap(wrapped, wrapped.Length, out srcIp, out srcPort, out off, out len) &&
                srcIp.Equals(pubIp) && srcPort == 3478 && off == 10 && len == 20, "SOCKS5 UDP wrap/unwrap");
            byte[] fragged = (byte[])wrapped.Clone(); fragged[2] = 1;
            Test(!Socks5Udp.TryUnwrap(fragged, fragged.Length, out srcIp, out srcPort, out off, out len), "SOCKS5 UDP fragmented rejected");
            byte[] ipv6Hdr = (byte[])wrapped.Clone(); ipv6Hdr[3] = 4;
            Test(!Socks5Udp.TryUnwrap(ipv6Hdr, ipv6Hdr.Length, out srcIp, out srcPort, out off, out len), "SOCKS5 UDP IPv6 rejected");
            Test(!Socks5Udp.TryUnwrap(new byte[10], 10, out srcIp, out srcPort, out off, out len), "SOCKS5 UDP empty payload rejected");

            string rules = StunCatalog.HostResolverRules();
            Test(rules.Contains("MAP stun.l.google.com. 127.18.0.1,") && rules.Contains("MAP stun.l.google.com 127.18.0.1,") &&
                rules.Contains("MAP stun.cloudflare.com. 127.18.0.2,") && rules.EndsWith("MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", StringComparison.Ordinal),
                "STUN host resolver rules exact with trailing dot");
            Test(StunCatalog.SlotCount >= 10 && StunCatalog.SlotCount <= 32, "STUN catalog slot bounds");

            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                int lp = ((IPEndPoint)s.LocalEndPoint).Port;
                Test(UdpOwner.Find(IPAddress.Loopback, lp) == Process.GetCurrentProcess().Id, "UdpOwner identifies self PID");
            }

            bool localExp; int matched;
            Test(ExitAudit.IceControlledResult("1|1|0|0|1|1.1.1.1", ip => ip.Equals(pubIp), out localExp, out matched) && !localExp && matched == 1, "controlled ICE matches TCP baseline");
            Test(!ExitAudit.IceControlledResult("1|1|0|0|1|8.8.8.8", ip => ip.Equals(pubIp), out localExp, out matched) && !localExp, "controlled ICE mismatch rejected");
            Test(!ExitAudit.IceControlledResult("1|2|1|0|1|1.1.1.1", ip => ip.Equals(pubIp), out localExp, out matched) && localExp, "controlled ICE local raw IP rejected");
            Test(!ExitAudit.IceControlledResult("0|1|0|0|1|1.1.1.1", ip => ip.Equals(pubIp), out localExp, out matched), "controlled ICE incomplete rejected");
            bool expStrict;
            Test(!ExitAudit.IceResult("1,1,0,1,0,1", out expStrict, false) && ExitAudit.IceResult("1,1,0,1,0,1", out expStrict, true) && !expStrict, "ICE masked mDNS allowed only in UDP mode");
            bool expBlocked;
            Test(ExitAudit.IceBlockedProbeResult("0,0,0,0,0,0", out expBlocked) && !expBlocked, "ICE blocked sink drop without raw IP passes");
            Test(!ExitAudit.IceBlockedProbeResult("0,1,1,0,0,1", out expBlocked) && expBlocked, "ICE blocked sink raw IP fails");
            Test(!ExitAudit.IceBlockedProbeResult("unavailable", out expBlocked), "ICE blocked sink unavailable fails");

            var otherIp = IPAddress.Parse("8.8.8.8");
            Denied(() => ExitRoute.Simulated(SimulatedRegion, c => pubIp, CancellationToken.None, c => otherIp), "initial TCP/UDP mismatch denied");
            var udpState = pubIp;
            using (var cts = new CancellationTokenSource()) {
                var r = ExitRoute.Simulated(SimulatedRegion, c => pubIp, cts.Token, c => udpState);
                Test(r.Valid() && r.UdpEnabled && r.UdpVerified, "initial TCP/UDP match passes");
                udpState = otherIp;
                Denied(() => r.Refresh(cts.Token), "changed UDP exit trips route");
                Test(!r.Valid(), "route stays closed after UDP mismatch");
            }
            int udpCalls = 0;
            using (var cts = new CancellationTokenSource()) {
                var r = ExitRoute.Simulated(SimulatedRegion, c => pubIp, cts.Token, c => { if (++udpCalls > 1) throw new IOException(); return pubIp; });
                Denied(() => r.Refresh(cts.Token), "UDP probe outage trips route");
                Test(!r.Valid(), "route stays closed after UDP outage");
            }
        }

        static void UdpBridge() {
            int pid = Process.GetCurrentProcess().Id;
            var baseline = IPAddress.Parse("1.1.1.1");
            var mismatch = IPAddress.Parse("8.8.8.8");
            var mockDns = new Upstream { MockPid = pid };
            mockDns.UseLoopbackFixture(SampleHome(), DnsAnswer);
            var catalog = new[] { new StunEndpoint("stun.l.google.com", 19302, 20) }; // 127.18.0.20:19302

            using (var mockRelayUdp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                Socks5Udp.DisableConnReset(mockRelayUdp);
                mockRelayUdp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                int mockPort = ((IPEndPoint)mockRelayUdp.LocalEndPoint).Port;
                IPAddress replyMapped = baseline;
                var stopMock = new CancellationTokenSource();
                int mockSeen = 0;
                Task.Run(() => {
                    byte[] b = new byte[2048];
                    while (!stopMock.IsCancellationRequested) {
                        try {
                            EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                            int n = mockRelayUdp.ReceiveFrom(b, ref from);
                            IPAddress dstIp; int dstPort, off, len;
                            if (!Socks5Udp.TryUnwrap(b, n, out dstIp, out dstPort, out off, out len)) continue;
                            byte[] reqBytes = new byte[len];
                            Buffer.BlockCopy(b, off, reqBytes, 0, len);
                            string tx;
                            if (!StunCodec.IsValidBindingRequest(reqBytes, 0, len, out tx)) continue;
                            Interlocked.Increment(ref mockSeen);
                            byte[] stunRep = BuildMockStunReply(reqBytes, replyMapped, 44321, true);
                            byte[] wrapped = Socks5Udp.Wrap(dstIp, dstPort, stunRep, 0, stunRep.Length);
                            mockRelayUdp.SendTo(wrapped, from);
                        } catch { break; }
                    }
                });

                try {
                    // 1. 合法 PID + 合法 STUN + TCP/UDP 一致 -> 成功往返；非 STUN 与越权 PID 均被丢弃；出口不一致触发断流。
                    string faultReason = null;
                    using (var faulted = new ManualResetEventSlim(false))
                    using (var relay = StunUdpRelay.StartMock(mockDns, IPAddress.Loopback, mockPort, catalog, CancellationToken.None)) {
                        bool allowPid = true;
                        relay.Access = p => allowPid && p == pid ? RelayAccess.BrowserStrict : RelayAccess.Denied;
                        relay.RouteValid = () => true;
                        relay.VerifyUdpExit = ip => ip.Equals(baseline);
                        relay.OnFault = reason => { faultReason = reason; faulted.Set(); };

                        // 合法 STUN 探测（VerifyLive）
                        var probed = relay.ProbeOnce("stun.l.google.com", 19302, CancellationToken.None);
                        Test(probed.Equals(baseline), "UDP mock VerifyLive matches baseline");

                        var targetEp = new IPEndPoint(catalog[0].LoopbackIp, catalog[0].Port);
                        using (var client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)) {
                            client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                            client.ReceiveTimeout = 2500;
                            // 1a. 合法浏览器 STUN 请求
                            string tx; byte[] req = StunCodec.BuildBindingRequest(out tx);
                            client.SendTo(req, targetEp);
                            byte[] rx = new byte[256]; EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                            int n = client.ReceiveFrom(rx, ref from);
                            string rtx; IPAddress mip; int mport;
                            Test(StunCodec.TryParseBindingSuccess(rx, 0, n, out rtx, out mip, out mport) && rtx == tx && mip.Equals(baseline) && relay.VerifiedReplies == 1,
                                "authorized browser STUN roundtrip verified");

                            // 1b. 非 STUN 垃圾 UDP 被静默丢弃
                            int beforeMock = Volatile.Read(ref mockSeen);
                            client.SendTo(new byte[] { 1, 2, 3, 4, 5 }, targetEp);
                            Thread.Sleep(250);
                            Test(Volatile.Read(ref mockSeen) == beforeMock, "non-STUN UDP dropped");

                            // 1c. 未授权进程 PID 被静默丢弃
                            allowPid = false;
                            string tx2; byte[] req2 = StunCodec.BuildBindingRequest(out tx2);
                            client.SendTo(req2, targetEp);
                            Thread.Sleep(250);
                            Test(Volatile.Read(ref mockSeen) == beforeMock, "foreign PID STUN dropped");

                            // 1d. 公网 UDP 出口与 TCP 不一致 -> 丢弃响应并触发断流保护
                            allowPid = true;
                            replyMapped = mismatch;
                            string tx3; byte[] req3 = StunCodec.BuildBindingRequest(out tx3);
                            client.SendTo(req3, targetEp);
                            Test(faulted.Wait(3000) && relay.Fault && faultReason == StunUdpRelay.Mismatch, "mismatched UDP exit trips kill switch");
                            Test(relay.VerifiedReplies == 1, "mismatched UDP reply never forwarded to browser");
                        }
                    }

                    // 2. SOCKS5 TCP 控制连接关闭 -> 立即触发 UDP 断流停机
                    var ctrlListener = new TcpListener(IPAddress.Loopback, 0);
                    ctrlListener.Start();
                    try {
                        string ctrlFault = null;
                        using (var faulted = new ManualResetEventSlim(false))
                        using (var relay = StunUdpRelay.StartMock(mockDns, IPAddress.Loopback, mockPort, catalog, CancellationToken.None)) {
                            relay.OnFault = reason => { ctrlFault = reason; faulted.Set(); };
                            var clientTcp = new TcpClient(AddressFamily.InterNetwork);
                            clientTcp.Connect(IPAddress.Loopback, ((IPEndPoint)ctrlListener.LocalEndpoint).Port);
                            using (var serverTcp = ctrlListener.AcceptTcpClient()) {
                                relay.AttachMockControl(clientTcp);
                                Thread.Sleep(150);
                                serverTcp.Close();
                                Test(faulted.Wait(3000) && relay.Fault && ctrlFault == StunUdpRelay.ControlClosed, "TCP control close stops UDP relay");
                            }
                        }
                    } finally { ctrlListener.Stop(); }
                } finally {
                    stopMock.Cancel();
                    mockRelayUdp.Close();
                }
            }
        }

        static void CheckObsidianPrism() {
            // 1. 本机真实环境检测（若本机已安装 obsidian-prism 与新版启动动画则确认完整联动）
            var live = ObsidianPrism.Detect();
            Test(live != null, "ObsidianPrism.Detect returns object");
            if (live.PluginInstalled) {
                Test(Directory.Exists(live.PluginDir), "live obsidian-prism plugin dir exists");
            }
            if (live.SplashReady) {
                Test(ObsidianPrism.SupportsWatchOnly(live.SplashExe), "live AntigravitySplash supports --watch-only");
            }
            Test(!ObsidianPrism.SupportsWatchOnly(Path.Combine(Environment.SystemDirectory, "cmd.exe")), "unrelated system exe rejected by SupportsWatchOnly");
            Test(!ObsidianPrism.SupportsWatchOnly(Paths.Self), "self exe rejected by SupportsWatchOnly");

            // 2. 合成目录隔离测试：缺失、禁用、旧版动画、sidecar.json --repo 回退、完整可用
            string tmp = Path.Combine(Path.GetTempPath(), "jing-prism-test-" + Guid.NewGuid().ToString("N"));
            try {
                string prof = Path.Combine(tmp, "user");
                string desk = Path.Combine(tmp, "desktop");
                Directory.CreateDirectory(prof);
                Directory.CreateDirectory(desk);

                // 2a. 完全未安装 -> 优雅降级
                var empty = ObsidianPrism.Detect(prof, desk);
                Test(!empty.PluginInstalled && !empty.PluginReady && !empty.SplashReady && !empty.SplashOutdated,
                    "missing obsidian-prism degrades cleanly");

                // 2b. 安装插件但 config.json 显式禁用
                string cfgDir = Path.Combine(prof, @".gemini\config");
                string pluginDir = Path.Combine(cfgDir, @"plugins\obsidian-prism");
                Directory.CreateDirectory(Path.Combine(pluginDir, @"sidecars\daemon"));
                File.WriteAllText(Path.Combine(pluginDir, "plugin.json"), "{\"name\":\"obsidian-prism\"}", Encoding.UTF8);
                File.WriteAllText(Path.Combine(pluginDir, @"sidecars\daemon\main.mjs"), "// stub", Encoding.UTF8);
                File.WriteAllText(Path.Combine(cfgDir, "config.json"), "{\"plugins\":{\"obsidian-prism\":{\"enabled\":false}}}", Encoding.UTF8);
                var disabled = ObsidianPrism.Detect(prof, desk);
                Test(disabled.PluginInstalled && !disabled.PluginEnabled && !disabled.PluginReady,
                    "disabled obsidian-prism plugin respected");

                // 2c. 启用插件但无启动动画
                File.WriteAllText(Path.Combine(cfgDir, "config.json"), "{\"plugins\":{\"obsidian-prism\":{\"enabled\":true}}}", Encoding.UTF8);
                var noSplash = ObsidianPrism.Detect(prof, desk);
                Test(noSplash.PluginReady && !noSplash.SplashReady && !noSplash.SplashOutdated,
                    "enabled plugin without splash degrades cleanly");

                // 2d. sidecar.json 指向含旧版/非 watch-only 启动动画的 repo -> 识别为过旧并跳过
                string repoDir = Path.Combine(tmp, "custom-repo");
                string splashDir = Path.Combine(repoDir, "Antigravity-Splash");
                Directory.CreateDirectory(splashDir);
                File.WriteAllText(Path.Combine(repoDir, "plugin.json"), "{\"name\":\"obsidian-prism\"}", Encoding.UTF8);
                File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), Path.Combine(splashDir, "AntigravitySplash.exe"));
                File.WriteAllText(Path.Combine(pluginDir, @"sidecars\daemon\sidecar.json"),
                    "{\"args\":[\"main.mjs\",\"--repo\",\"" + repoDir.Replace("\\", "\\\\") + "\"]}", Encoding.UTF8);
                var outdated = ObsidianPrism.Detect(prof, desk);
                Test(outdated.PluginReady && !outdated.SplashReady && outdated.SplashOutdated &&
                    String.Equals(outdated.RepoDir, repoDir, StringComparison.OrdinalIgnoreCase),
                    "outdated splash rejected without launching");

                // 2e. 若本机有新版支持 watch-only 的 AntigravitySplash.exe，复制到合成 repo 验证完整就绪
                if (live.SplashReady && File.Exists(live.SplashExe)) {
                    File.Copy(live.SplashExe, Path.Combine(splashDir, "AntigravitySplash.exe"), true);
                    var fullReady = ObsidianPrism.Detect(prof, desk);
                    Test(fullReady.PluginReady && fullReady.SplashReady && !fullReady.SplashOutdated,
                        "synthetic watch-only splash detected via sidecar.json --repo");
                }
            } finally {
                try { if (Directory.Exists(tmp)) Directory.Delete(tmp, true); } catch { }
            }

            // 3. Antigravity 启动参数与环境变量：Prism 就绪时带 --remote-debugging-port=0；未就绪时不带；且始终设置 PRISM_NO_RELAUNCH_PROMPT=1
            var agDesc = AppCatalog.Find(AppKind.Antigravity);
            if (agDesc != null && agDesc.Installed) {
                var readyTarget = Target.CreateTestDesktopTarget(AppKind.Antigravity, agDesc.ExecutablePath,
                    new ObsidianPrismInfo { PluginInstalled = true, PluginEnabled = true, SplashSupported = true, SplashExe = live.SplashExe });
                readyTarget.Region = Fixture("US", "New York");
                string argsOn = readyTarget.Arguments(47890);
                Test(argsOn.Contains("--remote-debugging-port=0 ") && argsOn.Contains("--proxy-server=http://127.0.0.1:47890"),
                    "Antigravity with Prism adds --remote-debugging-port=0 and keeps proxy");
                var envOn = readyTarget.BuildEnvironment(47890);
                Test(envOn["PRISM_NO_RELAUNCH_PROMPT"] == "1" && envOn["NO_PROXY"] == "127.0.0.1,localhost,::1" &&
                    envOn["HTTP_PROXY"] == "http://127.0.0.1:47890",
                    "Antigravity env sets PRISM_NO_RELAUNCH_PROMPT=1 and loopback NO_PROXY");

                var degradedTarget = Target.CreateTestDesktopTarget(AppKind.Antigravity, agDesc.ExecutablePath, new ObsidianPrismInfo());
                degradedTarget.Region = Fixture("US", "New York");
                string argsOff = degradedTarget.Arguments(47890);
                Test(!argsOff.Contains("--remote-debugging-port"),
                    "Antigravity without Prism omits --remote-debugging-port");
            }
            var claudeDesc = AppCatalog.Find(AppKind.Claude);
            if (claudeDesc != null && claudeDesc.Installed) {
                var ct = Target.CreateTestDesktopTarget(AppKind.Claude, claudeDesc.ExecutablePath, null);
                ct.Region = Fixture("US", "New York");
                Test(!ct.Arguments(47890).Contains("--remote-debugging-port") && !ct.BuildEnvironment(47890).ContainsKey("PRISM_NO_RELAUNCH_PROMPT"),
                    "non-Antigravity desktop app untouched by Prism flags");
            }
        }

        static void CheckDesktopApps() {
            CheckObsidianPrism();
            Denied(() => AppCatalog.ValidateGuardDesktopTarget(Paths.Self), "unsigned self rejected as desktop guard target");
            Denied(() => AppCatalog.ValidateGuardDesktopTarget(Path.Combine(Environment.SystemDirectory, "cmd.exe")), "system cmd rejected as desktop guard target");
            foreach (var kind in new[] { AppKind.Codex, AppKind.Antigravity, AppKind.Claude }) {
                Target.RequireIsolation(kind);
                var d = AppCatalog.Find(kind);
                if (d == null || !d.Installed) continue;
                var exes = AppCatalog.CollectDesktopExes(kind, d.ExecutablePath, CancellationToken.None);
                Test(exes.Length >= 1, kind + " collected signed binaries=" + exes.Length);
                for (int i = 0; i < exes.Length; i++) AppCatalog.ValidateGuardDesktopTarget(exes[i]);
                Test(true, kind + " guard target validation passed");
                if (AppCatalog.IsDesktopAppRunning(kind, d.ExecutablePath)) {
                    Denied(() => new Target(kind, d.ExecutablePath, ""), kind + " running outside instance safely rejected");
                } else {
                    var t = new Target(kind, d.ExecutablePath, "");
                    Test(t.IsInPlaceDesktop && t.Url == "", kind + " desktop target ready");
                }
            }
        }

        static void DesktopLiveTest(string name) {
            AppKind kind = name.Equals("codex", StringComparison.OrdinalIgnoreCase) ? AppKind.Codex :
                name.Equals("antigravity", StringComparison.OrdinalIgnoreCase) ? AppKind.Antigravity : AppKind.Claude;
            var d = AppCatalog.Find(kind);
            if (d == null || !d.Installed) throw new Exception(kind + " 未安装。");
            var c = Upstream.Detect();
            using (var hub = new SessionHub()) {
                hub.Notice += (t, b, err) => Console.WriteLine("[Notice] " + (err ? "ERR " : "OK ") + t + " | " + b);
                var target = new Target(kind, d.ExecutablePath, "");
                string msg = hub.Launch(target, c, (a, b) => Console.WriteLine(a + " " + b), CancellationToken.None, null, selectedUdp);
                Console.WriteLine("Launched: " + msg);
                int maxTunnels = 0;
                for (int i = 0; i < 12; i++) {
                    Thread.Sleep(1000);
                    var snap = hub.Snapshot();
                    int tCount = snap.TotalTunnels;
                    if (tCount > maxTunnels) maxTunnels = tCount;
                    Console.WriteLine("t=" + (i + 1) + " active=" + hub.IsRunning(target.SlotKey) + " tunnels=" + tCount + " doh=" + hub.DnsQueries);
                    Test(hub.IsRunning(target.SlotKey), kind + " stays running t=" + (i + 1));
                    if (maxTunnels > 0 && i >= 5) break;
                }
                CheckPath(hub.TestRoute);
                Console.WriteLine(kind + " observed relay tunnels=" + maxTunnels + " DoH=" + hub.DnsQueries);
                Test(maxTunnels > 0, kind + " actually routed traffic through residential relay");
                hub.StopAll();
                Test(!hub.HasActive && !hub.Dirty && !hub.RulesLeft, kind + " stopped and rules cleared");
            }
        }

        static BrowserRegion Fixture(string region, string area) {
            return new BrowserRegion(new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(new { ip = "192.0.2.3", time_zone = "America/Los_Angeles", country_code = region, region = area }));
        }

        static IPAddress SiteIp(string body, string label) {
            var matches = System.Text.RegularExpressions.Regex.Matches(body, @"(?m)^" +
                System.Text.RegularExpressions.Regex.Escape(label) + @"[ \t]*\r?\n([^\r\n]+)");
            if (matches.Count != 1) throw new InvalidDataException(label+" 缺失或重复。");
            return ExitAudit.ParseAddress(matches[0].Groups[1].Value.Trim());
        }

        static void CheckSite(string mode, bool withAudit = false) {
            string exe = mode == "edge" ? Paths.InstalledBrowser(true) : Paths.DefaultBrowser();
            Console.WriteLine("Selected " + Path.GetFileName(exe));
            var c = Upstream.Detect();
            using (var session = new SessionHub()) {
            var audit = withAudit ? new ExitAudit() : null;
            session.InspectPage = browser => {
                var main = browser.MainPage;
                string current = browser.Evaluate(main, "Intl.DateTimeFormat().resolvedOptions().timeZone");
                Console.WriteLine("Actual site tab " + current);
                string text = "";
                for (int i = 0; i < 16; i++) {
                    Thread.Sleep(2000);
                    text = browser.Evaluate(main, "document.body ? document.body.innerText.split('更多免费工具')[0].slice(0,3800) : ''");
                    if (i >= 7 && (text.Contains("未发现 DNS 泄漏") || text.Contains("可能存在 DNS 泄漏")) &&
                        text.Contains("WebRTC") && !text.Contains("检测中") && !text.Contains("Cloudflare 出口 IP\n--")) break;
                }
                // 只比较，不打印实际 IP、原始网页内容或设备指纹。空白、缺项和重复项不能算通过。
                Console.WriteLine("IP123 region fields " + session.Snapshot().Region.RegionName + " " + session.Snapshot().Region.Summary);
                Console.WriteLine("Site page flags " + browser.Evaluate(main,
                    "JSON.stringify({doc:document.readyState,size:(document.body?.innerText||'').length,origin:location.origin==='https://ip123.in',step:/just a moment|稍候|verification|验证您/.test(document.title.toLowerCase()),status:performance.getEntriesByType('navigation')[0]?.responseStatus,hasDNS:(document.body?.innerText||'').includes('DNS'),error:location.protocol==='chrome-error:'})"));
                Test(session.DnsQueries>=2, "browser session valid DoH answers=" + session.DnsQueries);
                CheckPath(session.TestRoute);
                var mainIp = SiteIp(text, "本机出口 IP");
                Test(mainIp.Equals(SiteIp(text,"Cloudflare 出口 IP")), "Cloudflare and main IP match");
                Test(mainIp.Equals(SiteIp(text,"Claude AI 出口 IP")), "Claude and main IP match");
                if (audit != null) Test(mainIp.Equals(audit.Sample),"site matches isolated audit");
                var score = System.Text.RegularExpressions.Regex.Match(text, @"(?m)^信任评分\s+([0-9]{1,3})\s*/\s*100");
                if (score.Success) Console.WriteLine("IP123 score " + score.Groups[1].Value + "/100");
                foreach (var kind in new[] {"IP 属性","网络提供商（ISP）","地区","城市"}) {
                    var match = System.Text.RegularExpressions.Regex.Match(text, @"(?m)^" +
                        System.Text.RegularExpressions.Regex.Escape(kind) + @"[ \t]*\r?\n([^\r\n]{1,68})");
                    if (match.Success && !System.Text.RegularExpressions.Regex.IsMatch(match.Groups[1].Value, @"\d+\.\d+\.\d+"))
                        Console.WriteLine("IP123 " + kind + " " + match.Groups[1].Value);
                }
                Console.WriteLine("Public exit equals configured gateway = " + (mainIp.ToString() == c.Home().Host));
                Test(current == session.Snapshot().Region.Zone, "browser configured from residential region");
                if (selectedUdp == UdpMode.ResidentialStun) {
                    var udpIp = SiteIp(text, "UDP 出口 IP");
                    Test(mainIp.Equals(udpIp), "UDP public exit and main IP match");
                    Test(session.UdpReplies >= 1, "controlled STUN UDP verified replies=" + session.UdpReplies);
                } else if (text.Contains("UDP 出口 IP\n--")) {
                    Console.WriteLine("UDP exit unavailable, comparison not performed");
                }
                Test(text.Contains("DNS") && text.Contains("WebRTC"), "site visible");
                int start=text.IndexOf("DNS 泄漏检测",StringComparison.Ordinal);
                int end=text.IndexOf("操作系统 / 浏览器",StringComparison.Ordinal);
                if (start >= 0 && end>start && end-start<2000) {
                    string summary=System.Text.RegularExpressions.Regex.Replace(text.Substring(start,end-start),
                        @"(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[a-fA-F0-9]{0,4}:){3,}[a-fA-F0-9:]+","[address]");
                    Console.WriteLine("Site report " + summary.Replace('\n',' '));
                }
                // 仅记录网站给出的风险词，避免将地址、设备信息和会话内容写入测试输出。
                var flags=new[]{"可能存在 DNS 泄漏","可能存在 WebRTC 泄漏","语言设置不一致","不推荐使用中国大陆时区",
                    "时区不一致","时区异常","出口不一致","高风险","中风险","低风险","风险较低","数据中心","家庭宽带 IP"};
                Console.WriteLine("IP123 matched indicators: "+String.Join(" / ",flags.Where(flag=>text.Contains(flag))));
                bool dnsOk=text.Contains("未发现 DNS 泄漏");
                bool rtcOk=text.Contains("未发现 WebRTC 泄漏");
                Console.WriteLine("Site DNS verified="+dnsOk+" WebRTC verified="+rtcOk);

                Test(!text.Contains("语言设置不一致") && !text.Contains("不推荐使用中国大陆时区"), "no language/timezone warning");
                Test(current == browser.Evaluate(main, "Intl.DateTimeFormat().resolvedOptions().timeZone"), "stable timezone");
                browser.CheckRegion(main);
                Console.WriteLine("Locale details: " + browser.Evaluate(main, "JSON.stringify([navigator.languages,Intl.DateTimeFormat().resolvedOptions().locale,Intl.NumberFormat().resolvedOptions().locale])"));

                // 验证真实同源 Web Worker 时区与语言无泄露
                string workerCheck = browser.Evaluate(main,
                    "new Promise((resolve,reject)=>{try{const b=new Blob([\"postMessage([Intl.DateTimeFormat().resolvedOptions().timeZone,navigator.language].join('|'))\"],{type:'text/javascript'});" +
                    "const w=new Worker(URL.createObjectURL(b));w.onmessage=e=>{w.terminate();resolve(e.data);};w.onerror=e=>reject(e.message);}catch(e){resolve('ERR:'+e.message);}})");
                Console.WriteLine("Web Worker reported: " + workerCheck);
                Test(workerCheck.Equals(current + "|" + browser.Evaluate(main,"navigator.language"), StringComparison.OrdinalIgnoreCase), "Web Worker timezone and language match");

                browser.VerifyAdditional(false, current);
                browser.VerifyAdditional(true, current);
                Test(rtcOk && !text.Contains("可能存在 WebRTC 泄漏"), "WebRTC status");
                Test(dnsOk && !text.Contains("可能存在 DNS 泄漏"), "DNS status");
            };
            Console.WriteLine(session.Launch(new Target(exe, "https://ip123.in/zh/claude-ai/"), c, (a, b) => Console.WriteLine(a + " " + b), CancellationToken.None, audit, selectedUdp));
            if (audit != null) {
                Console.WriteLine(audit.Title+" · "+audit.Detail);
                string expectTag = selectedUdp == UdpMode.ResidentialStun ? (c.Label + " · 住宅 UDP 与加密 DNS 均已验证") : (c.Label + " · 加密 DNS 解析成功");
                Test(!audit.Warning && audit.Detail.Contains(expectTag), "independent browser audit including DNS" + (selectedUdp == UdpMode.ResidentialStun ? " and UDP" : ""));
            }
            Test(!session.HasActive && !session.Dirty && !session.RulesLeft, "cleanup");
            }
        }

        static void HubBrowserTest(string mode) {
            var c = Upstream.Detect();
            using (var hub = new SessionHub()) {
                hub.Notice += (t, b, err) => Console.WriteLine("[Notice] " + (err ? "ERR " : "OK ") + t + " | " + b);
                string[] modes = mode == "both" ? new[] { "edge", "chrome" } : new[] { mode };
                foreach (string m in modes) {
                    bool isChrome = m == "chrome";
                    string exe = isChrome ? Paths.InstalledBrowser(false) : Paths.DefaultBrowser();
                    Console.WriteLine("=== Hub Launch " + m + " ===");
                    var target = new Target(isChrome ? AppKind.Chrome : AppKind.Edge, exe, "https://ip123.in/zh/claude-ai/");
                    string msg = hub.Launch(target, c, (a, b) => Console.WriteLine("  " + a + ": " + b), CancellationToken.None);
                    Console.WriteLine("  Launched: " + msg);
                    for (int i = 0; i < 6; i++) {
                        Thread.Sleep(1000);
                        var snap = hub.Snapshot();
                        Console.WriteLine("  t=" + i + " active=" + snap.Sessions.Count + " tunnels=" + snap.TotalTunnels);
                        Test(snap.Sessions.Count == 1, "session alive " + m + " t=" + i);
                    }
                    Test(hub.Snapshot().TotalTunnels > 0, "tunnels opened " + m);
                    hub.StopSlot("web");
                    Test(!hub.HasActive, "hub stopped cleanly after " + m);
                }
            }
            Console.WriteLine("HUB TEST PASS");
        }

        // 仅回环集成测试。模拟 SOCKS 端读到 TLS 握手首字节后即断开，不连接外网。
        static void BrowserTest(string mode) {
            string id = Guid.NewGuid().ToString("N");
            var gate = new Guard();
            WindowJob job = null;
            Relay relay = null;
            var listener = new TcpListener(IPAddress.Loopback, 0);
            var seen = new ManualResetEventSlim(false);
            Paths.CreateSession(id);
            try {
                string exe = mode == "edge" ? Paths.DefaultBrowser() :
                    mode == "curl" ? Path.Combine(Environment.SystemDirectory, "curl.exe") : Paths.InstalledBrowser(false);
                var t = new Target(exe, "https://example.com/");
                t.Stage(id, CancellationToken.None);
                if (t.Browser) t.ApplyRegion(Fixture("US", ""));
                listener.Start();
                var fake = new Upstream { MockPort = ((IPEndPoint)listener.LocalEndpoint).Port, MockPid = Process.GetCurrentProcess().Id };
                fake.UseLoopbackFixture(SampleHome(), DnsAnswer);
                relay = new Relay(fake);
                gate.Start();
                Probe.VerifyStrict(gate, t.Folder, relay.Port);
                gate.AddGroup("btest-" + id, FilterMode.StrictSinglePort, relay.Port, 0, t.StagedGuardPaths());
                Test(true, "WFP probe passed");
                Task.Run((Action)(() => {
                    while (!seen.IsSet) {
                        TcpClient m;
                        try { m = listener.AcceptTcpClient(); } catch { return; }
                        Task.Run((Action)(() => {
                            try {
                                using (m) {
                                    var s = m.GetStream(); s.ReadTimeout = 5000;
                                    SimulatedGateway(s);
                                    if (!ReceiveBytes(s,10).SequenceEqual(new byte[]{5,1,0,1,93,184,216,34,1,187})) return;
                                    s.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 1, 187 }, 0, 10);
                                    if (s.ReadByte() == 22) seen.Set();
                                }
                            } catch { }
                        }));
                    }
                }));
                job = new WindowJob(t.SingleProcess);
                relay.InJob = job.Contains;
                job.Start(t.Program, (t.Browser ? "--headless=new --disable-gpu " : "") + t.Arguments(relay.Port).Replace("about:blank", t.Url), null, t.BuildEnvironment(relay.Port), t.WorkingDirectory);
                bool passed = seen.Wait(18000);
                Console.WriteLine("Tunnels=" + relay.Opened + " state=" + job.Code + " fault=" + relay.Fault);
                Test(passed, t.Name + " TLS via local mock only");
                gate.Check();
            } finally {
                if (relay != null) relay.Dispose();
                listener.Stop();
                bool stopped = job == null || job.Shut();
                if (job != null) job.Dispose();
                bool ready = gate.Ready;
                gate.Close(stopped);
                bool clean = Paths.DeleteSession(id);
                Test(stopped && clean && (!ready || gate.Cleared), "guard, job and profile cleaned");
            }
        }

        static void Stage() {
            foreach (string app in new[] { Paths.DefaultBrowser(), Paths.InstalledBrowser(false), Path.Combine(Environment.SystemDirectory, "curl.exe") }) {
                if (!File.Exists(app)) continue;
                string id = Guid.NewGuid().ToString("N"); Paths.CreateSession(id);
                try {
                    Target t = new Target(app, "example.com"); t.Stage(id, CancellationToken.None);
                    if (t.Browser) {
                        Denied(() => t.Arguments(47800), "reject unset language");
                        t.ApplyRegion(Fixture("JP", "Tokyo"));
                        Test(t.Arguments(47800).Contains("--accept-lang=ja-JP,ja "), "Japanese preference");
                        var pref = JsonMap.Read(File.ReadAllText(Path.Combine(t.Folder, "Profile", "Default", "Preferences")));
                        Test(pref.Obj("intl").Str("accept_languages") == "ja-JP,ja", "profile preference");
                        var state = JsonMap.Read(File.ReadAllText(Path.Combine(t.Folder, "Profile", "Local State")));
                        Test(state.Obj("intl").Str("app_locale") == "ja-JP", "Local State locale");
                        Test(state.Obj("dns_over_https").Str("mode") == "off", "DoH off in fresh profile");
                    }
                    Test(File.Exists(t.Program), "stage " + t.Name);
                    Test(t.Arguments(47800).Contains("127.0.0.1:47800"), "proxy flag");
                    if (t.Browser) {
                        Test(File.Exists(Path.Combine(t.Folder, "Profile", "Default", "Preferences")), "fresh profile");
                        var copies = Directory.GetFiles(Path.Combine(t.Folder, "App"), "*.exe", SearchOption.AllDirectories);
                        Test(copies.Length == (t.Name == "msedge.exe" ? 2 : 1) && Array.TrueForAll(copies, f => Path.GetFileName(f) == t.Name), "only protected images");
                        Test(!File.Exists(Path.Combine(t.Folder, "Profile", "Default", "Network", "Cookies")), "no inherited cookies");
                    }
                } finally { Test(Paths.DeleteSession(id), "cleanup"); }
            }
        }

        internal static void JobCheck() {
            using (var j = new WindowJob(true)) {
                j.Start(Paths.Self, "--wait");
                Test(!j.Finished(350), "job active");
                Test(!j.Contains(Process.GetCurrentProcess().Id), "unrelated parent excluded");
                Test(j.Shut() && j.Finished(2000), "job only closed");
            }
        }

        static string ReadReply(NetworkStream s) {
            string reply = "";
            while (reply.Length < 1000 && !reply.EndsWith("\r\n\r\n")) { int b = s.ReadByte(); if (b < 0) break; reply += (char)b; }
            return reply;
        }
        static TcpClient Client(int port) {
            var c = new TcpClient(AddressFamily.InterNetwork); c.ReceiveTimeout = 4000; c.Connect(IPAddress.Loopback, port); return c;
        }
        static void Send(NetworkStream s, string text) { var b = Encoding.ASCII.GetBytes(text); s.Write(b, 0, b.Length); }

        // 模拟网关只收发回环数据，不连接示例地址。测试账号与本机真实配置相互独立。
        static Residential SampleHome() { return new Residential("9.9.9.9", 7801, "test-qa", "样例@!"); }
        static void ProfileTests() {
            string mismatch = "{\"ip\":\"1.1.1.1\",\"time_zone\":\"America/Phoenix\",\"country_code\":\"US\",\"region\":\"Virginia\",\"city\":\"Leesburg\"}";
            var va=new BrowserRegion(mismatch);
            Test(va.ZoneCorrected && va.Zone=="America/New_York" && va.Language=="en-US","Virginia geography mismatch corrected");
            var az=new BrowserRegion(mismatch.Replace("Virginia","Arizona").Replace("Leesburg","Phoenix"));
            Test(!az.ZoneCorrected && az.Zone=="America/Phoenix","Arizona zone retained");
            Test(!new BrowserRegion(mismatch.Replace("Virginia","West Virginia")).ZoneCorrected,"no partial state match");
            var p = SampleHome();
            var sealedData = p.Encode();
            var decoded = Residential.Decode(sealedData);
            Test(decoded.Host == p.Host && decoded.Port == 7801, "DPAPI user profile roundtrip");
            Test(!Encoding.UTF8.GetString(sealedData).Contains("test-qa"),"no plaintext sample in profile");
            sealedData[sealedData.Length-5]^=1;
            Denied(()=>Residential.Decode(sealedData),"tampered profile rejected");
            Denied(()=>Residential.Decode(new byte[0]),"empty profile rejected");
            foreach (var host in new[] { "", "10.0.0.2", "127.0.0.1", "198.18.0.2", "192.168.0.1", "proxy.local", "host/path", "::1", "socks5://a:b@a.com", "x\n.bad" })
                Denied(()=>new Residential(host,1234,"user","pass"),"bad endpoint refused");
            foreach(int port in new[]{0,-1,65536})
                Denied(()=>new Residential(p.Host,port,"user","pass"),"bad port refused");
            foreach (var item in new[] {"",null," ", "a\nb","a\0b", new string('a',256),new string('用',86)}) {
                Denied(()=>new Residential(p.Host,p.Port,item,"sample"),"invalid username refused");
                Denied(()=>new Residential(p.Host,p.Port,"sample",item),"invalid password refused");
            }
            Denied(()=>new Residential("socks.example.com",1080,"test","test"),"no gateway bootstrap DNS");
            Test(new Residential("9.9.9.9",65535,new string('a',255),new string('用',85)).Port==65535,"255 byte fields and max port");
            Denied(()=>decoded.Updated("8.8.8.8",decoded.Port,"",""),"old credentials cannot follow new host");
            Denied(()=>decoded.Updated(decoded.Host,1,"",""),"old credentials cannot follow new port");
            Denied(()=>decoded.Updated(decoded.Host,decoded.Port,"other",""),"old password cannot follow new username");
            Test(decoded.Updated(decoded.Host,decoded.Port,"","updated").Host==p.Host,"local password rotation");
            Denied(()=>new Upstream().Home(),"no profile has no single-hop mode");
        }

        static void V28FeatureTests() {
            // 1. 守护进程 JingProbe 路径匹配修复核验（确保与 Paths.Root 同源目录 JingChuang-Residential 一致）
            string sid = Guid.NewGuid().ToString("N");
            Paths.CreateSession(sid);
            try {
                string probe = Path.Combine(Paths.Dir(sid), "JingProbe.exe");
                Test(Guard.IsProbeInsideSessions(probe), "Guard recognizes JingProbe inside JingChuang-Residential");
                Test(!Guard.IsProbeInsideSessions(Paths.Self), "Guard rejects non-session exe as JingProbe");
            } finally {
                Test(Paths.DeleteSession(sid), "probe session cleaned");
            }

            // 2. 多路线 ProxyWorkspace DPAPI 加解密与协议边界验证
            var r1 = new Residential("id-1", "美国住宅 01", ProxyKind.ResidentialSocks5, "9.9.9.9", 7801, "user1", "pass1", UdpMode.ResidentialStun);
            var r2 = new Residential("id-2", "东京通用 SOCKS5", ProxyKind.Socks5, "socks.example.com", 1080, "", "", UdpMode.BlockAll);
            var r3 = new Residential("id-3", "新加坡 HTTP 代理", ProxyKind.HttpConnect, "proxy.example.com", 8080, "huser", "hpass", UdpMode.ResidentialStun);
            Test(r1.EffectiveUdpMode == UdpMode.ResidentialStun, "residential keeps STUN UDP");
            Test(!r2.HasCredentials && r2.EffectiveUdpMode == UdpMode.BlockAll, "generic SOCKS5 no-auth allowed");
            Test(r3.HasCredentials && r3.EffectiveUdpMode == UdpMode.BlockAll, "HTTP CONNECT forces UDP BlockAll");
            Denied(() => new Residential("id-x", "坏路线", ProxyKind.Socks5, "127.0.0.1", 1080, "", "", UdpMode.BlockAll), "generic SOCKS5 blocks loopback host");
            Denied(() => new Residential("id-x", "坏路线", ProxyKind.HttpConnect, "192.168.1.1", 8080, "", "", UdpMode.BlockAll), "HTTP CONNECT blocks private IP");
            Denied(() => r1.Updated(r1.Name, ProxyKind.Socks5, r1.Host, r1.Port, "", "", UdpMode.BlockAll), "changing protocol without re-entering auth clears or blocks");
            var r1Renamed = r1.Updated("美国住宅新名称", ProxyKind.ResidentialSocks5, r1.Host, r1.Port, "", "", UdpMode.BlockAll);
            Test(r1Renamed.Name == "美国住宅新名称" && r1Renamed.HasCredentials && r1Renamed.EffectiveUdpMode == UdpMode.BlockAll, "rename retains credentials");

            var ws = new ProxyWorkspace(new List<Residential> { r1, r2, r3 }, "id-3", "");
            byte[] encWs = ProxyStore.EncodeWorkspace(ws);
            Test(!Encoding.UTF8.GetString(encWs).Contains("hpass"), "DPAPI multi-profile hides secret");
            var decWs = ProxyStore.DecodeWorkspace(encWs);
            Test(decWs.Profiles.Count == 3 && decWs.Active != null && decWs.Active.Id == "id-3" && decWs.Active.Kind == ProxyKind.HttpConnect, "DPAPI multi-profile roundtrip");

            // 3. 自定义 .exe 校验（拒绝系统目录与净窗自身，接受普通本地固定盘 .exe）
            Denied(() => AppCatalog.ValidateGuardCustomTarget(Path.Combine(Environment.SystemDirectory, "cmd.exe")), "custom rejects Windows system exe");
            Denied(() => AppCatalog.ValidateGuardCustomTarget(Paths.Self), "custom rejects JingChuang self");
            string tmpDir = Path.Combine(Path.GetTempPath(), "JingCustomTest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try {
                string fakeExe = Path.Combine(tmpDir, "MyTool.exe");
                File.WriteAllBytes(fakeExe, new byte[] { 0x4D, 0x5A, 0x90, 0x00 });
                string safe = AppCatalog.ValidateGuardCustomTarget(fakeExe);
                Test(String.Equals(safe, fakeExe, StringComparison.OrdinalIgnoreCase), "custom accepts local fixed-drive exe");
                var customTarget = Target.CreateTestDesktopTarget(AppKind.Custom, fakeExe, null);
                customTarget.Region = Fixture("US", "California");
                Test(customTarget.IsInPlaceDesktop && customTarget.IsCustomApp && !customTarget.IsElectronCustom, "custom target non-electron detected");
                Test(customTarget.Arguments(47800) == "", "non-electron custom app gets clean args");
                var env = customTarget.BuildEnvironment(47800);
                Test(env["HTTP_PROXY"] == "http://127.0.0.1:47800" && env["ALL_PROXY"] == "socks5h://127.0.0.1:47800", "custom app gets proxy env vars");
                File.WriteAllBytes(Path.Combine(tmpDir, "resources.pak"), new byte[] { 1, 2, 3, 4 });
                Test(customTarget.IsElectronCustom && customTarget.Arguments(47800).Contains("--proxy-server=http://127.0.0.1:47800"), "electron custom app gets chromium proxy flags");
            } finally {
                try { Directory.Delete(tmpDir, true); } catch { }
            }
        }
        // 全部为内存样本。假地址只在回环协议对端比对，不访问示例站点。
        static byte[] DnsAnswer(byte[] request) {
            byte[] response=request.Concat(new byte[]{192,12,0,1,0,1,0,0,0,60,0,4,93,184,216,34}).ToArray();
            response[2]=129;response[3]=128;response[7]=1;
            return response;
        }
        static void DnsTests() {
            const string name="example.com";
            byte[] query=SecureDns.Query(name);
            Test(query.SequenceEqual(new byte[]{0,0,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1}),
                "DoH wire query A only, id zero, no ECS");
            var response=DnsAnswer(query);
            var parsed=SecureDns.Parse(response,name);
            Test(parsed.Address=="93.184.216.34" && parsed.Ttl==60 && parsed.Fresh,"A record and TTL");
            parsed.Created=unchecked(Environment.TickCount-60001);
            Test(!parsed.Fresh,"expired address cannot be reused");
            Denied(()=>SecureDns.Parse(response,"another.com"),"unrelated DNS response");
            for(int n=0;n<response.Length;n++) {
                try { SecureDns.Parse(response.Take(n).ToArray(),name);throw new Exception("Short DNS reply accepted"); }
                catch (InvalidDataException) { }
            }
            Test(true,"all truncation boundaries rejected");
            foreach(var pos in new[]{1,2,3,5,7,13,query.Length-3,query.Length+1,query.Length+3,query.Length+11}) {
                var bad=response.ToArray();
                bad[pos]^=(byte)(pos==2?2:1);
                Denied(()=>SecureDns.Parse(bad,name),"invalid DoH data byte "+pos);
            }
            foreach(string ip in new[]{"127.0.0.1","192.168.0.1","10.0.0.1","198.18.0.1","169.254.169.254","0.0.0.0","224.0.0.1"}) {
                var bad=response.ToArray();
                IPAddress.Parse(ip).GetAddressBytes().CopyTo(bad,bad.Length-4);
                Denied(()=>SecureDns.Parse(bad,name),"non-public DNS address rejected");
            }
            var alias=query.Concat(new byte[]{192,12,0,5,0,1,0,0,0,7,0,6,3,119,119,119,192,12,
                192,(byte)(query.Length+12),0,1,0,1,0,0,1,0,0,4,93,184,216,34}).ToArray();
            alias[2]=129;alias[3]=128;alias[7]=2;
            var canonical=SecureDns.Parse(alias,name);
            Test(canonical.Address==parsed.Address && canonical.Ttl==7,"compressed CNAME and shortest TTL");
            alias[query.Length+1]=(byte)query.Length;
            Denied(()=>SecureDns.Parse(alias,name),"compression pointer loop rejected");
            string media="application/dns-message";
            string status="HTTP/1.1 200 OK\r\nContent-Type: "+media+"\r\n";
            Func<string,byte[]> body=h=>ExitZone.ReadBody(new MemoryStream(Encoding.ASCII.GetBytes(h)),media);
            Test(body(status+"Transfer-Encoding: chunked\r\n\r\n3\r\nABC\r\n0\r\n\r\n").SequenceEqual(Encoding.ASCII.GetBytes("ABC")),"DoH chunked body");
            foreach (var bad in new[]{status.Replace("200","302"),status.Replace(media,"text/html"),status+"Content-Length: 2\r\nContent-Length: 2\r\n",
                status+"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",status+"Content-Encoding: gzip\r\n",status+"Content-Length: 80000\r\n"}) {
                Denied(()=>body(bad+"\r\nOK"),"invalid DoH HTTP envelope rejected");
            }
            int reads=0;
            Func<CancellationToken,TcpClient> noNetwork=t=>{throw new Exception("Unexpected network operation");};
            var dns=new SecureDns { Fixture=q=>{Interlocked.Increment(ref reads);return DnsAnswer(q);} };
            Parallel.For(0,12,i=>{
                if(dns.Resolve(i%2==0?"Example.com":name,noNetwork,CancellationToken.None)!=parsed.Address)throw new Exception();
            });
            Test(reads==1 && dns.RealQueries==0,"one concurrent lookup for same name, no system path");
            Denied(()=>dns.Resolve(name,noNetwork,new CancellationToken(true)),"even cached lookup respects cancellation");
            var zero=new SecureDns { Fixture=q=>{Interlocked.Increment(ref reads);var b=DnsAnswer(q);b[q.Length+9]=0;return b;} };
            zero.Resolve(name,noNetwork,CancellationToken.None);
            zero.Resolve(name,noNetwork,CancellationToken.None);
            Test(reads==3,"TTL zero not cached");
            var fail=new SecureDns { Fixture=q=>new byte[]{1} };
            try { fail.Resolve(name,noNetwork,CancellationToken.None);throw new Exception("Bad DNS accepted"); }
            catch (ResolutionDenied) { Test(fail.RealQueries==0,"malformed reply blocks without fallback"); }
            bool gateway=false;
            try { new SecureDns().Resolve(name,t=>{throw new GatewayException(Residential.AuthError);},CancellationToken.None); }
            catch(GatewayException){gateway=true;}
            Test(gateway,"gateway failure during DNS stays fatal");
        }
        static byte[] ReceiveBytes(Stream s,int count) {
            if(count<0 || count>4096) throw new IOException();
            byte[] buffer=new byte[count]; Upstream.Read(s,buffer); return buffer;
        }
        static bool ClosedOnly(NetworkStream s) {
            try {return s.ReadByte()==-1;} catch(IOException err){return Reset(err);}
        }
        static void SimulatedGateway(NetworkStream s,string variant="ok") {
            if(!ReceiveBytes(s,3).SequenceEqual(new byte[]{5,1,2}))throw new Exception("SOCKS5 method not strict");
            if(variant=="disconnect")return;
            byte method=(byte)(variant=="noauth"?0:variant=="unsupported"?255:2);
            s.Write(new byte[]{5,method},0,2);
            if(method!=2){if(!ClosedOnly(s))throw new Exception("Auth downgrade");return;}
            if(s.ReadByte()!=1 || Encoding.UTF8.GetString(ReceiveBytes(s,s.ReadByte()))!="test-qa" ||
               Encoding.UTF8.GetString(ReceiveBytes(s,s.ReadByte()))!="样例@!")throw new Exception("Unexpected fixture");
            s.Write(new byte[]{1,(byte)(variant=="reject"?1:0)},0,2);
            if(variant=="reject" && !ClosedOnly(s))throw new Exception("Unexpected target before auth");
        }
        static void FaultGateway(TcpListener mock, Upstream core, int pid, string variant) {
            using(var relay=new Relay(core)) {
                relay.InJob=i=>i==pid;
                var peer=Task.Run(()=>{
                    using(var m=mock.AcceptTcpClient()) {
                        var s=m.GetStream();s.ReadTimeout=5000;
                        SimulatedGateway(s,variant);
                    }
                });
                using(var c=Client(relay.Port)) {
                    Send(c.GetStream(),"CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                    Test(ReadReply(c.GetStream()).Contains("502"),"gateway denied "+variant);
                }
                Test(peer.Wait(6000) && relay.Fault && !mock.Pending(),"no retry or downgrade "+variant);
            }
        }

        // 不替换 DoH 实现。模拟住宅网关接收解析器 IPv4 后返回无效 TLS，验证不再发送域名或目标连接。
        static void DnsTunnelFailure(TcpListener mock,int pid) {
            var core=new Upstream {MockPort=((IPEndPoint)mock.LocalEndpoint).Port,MockPid=pid};
            core.UseLoopbackFixture(SampleHome(),null);
            using(var relay=new Relay(core)) {
                relay.InJob=i=>i==pid;
                var peer=Task.Run(()=>{
                    using(var m=mock.AcceptTcpClient()) {
                        var s=m.GetStream();s.ReadTimeout=4000;
                        SimulatedGateway(s);
                        if(!ReceiveBytes(s,10).SequenceEqual(new byte[]{5,1,0,1,1,1,1,1,1,187}))
                            throw new IOException("DNS did not use numeric endpoint on residential gateway");
                        s.Write(new byte[]{5,0,0,1,127,0,0,1,1,187},0,10);
                        byte[] header=ReceiveBytes(s,5);
                        if(header[0]!=22 || header[1]!=3)throw new IOException("Expected TLS");
                        var data=ReceiveBytes(s,header[3]*256+header[4]);
                        if(!Encoding.ASCII.GetString(data).Contains("cloudflare-dns.com"))throw new IOException("Wrong resolver SNI");
                        s.Write(new byte[]{21,3,3,0,2,2,40},0,7);
                    }
                });
                using(var c=Client(relay.Port)) {
                    c.ReceiveTimeout=8000;
                    Send(c.GetStream(),"CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                    Test(ReadReply(c.GetStream()).Contains("502"),"DoH TLS failure blocks CONNECT");
                }
                Test(peer.Wait(5000),"only resolver IPv4 and TLS on authenticated residential gateway");
                Test(!relay.Fault && core.DnsQueries==0 && !mock.Pending(),"failed DNS cannot count as success or open website");
            }
            var bad=new Upstream {MockPort=core.MockPort,MockPid=pid};
            bad.UseLoopbackFixture(SampleHome(),q=>new byte[1]);
            using(var relay=new Relay(bad)) {
                relay.InJob=i=>i==pid;
                using(var c=Client(relay.Port)) {
                    var s=c.GetStream();
                    s.Write(new byte[]{5,1,0},0,3);
                    ReceiveBytes(s,2);
                    var name=Encoding.ASCII.GetBytes("example.com");
                    byte[] request=new byte[]{5,1,0,3,(byte)name.Length}.Concat(name).Concat(new byte[]{1,187}).ToArray();
                    s.Write(request,0,request.Length);
                    Test(ReceiveBytes(s,10)[1]==4 && !mock.Pending(),"invalid DoH response blocks SOCKS without gateway fallback");
                }
            }
        }

        static Task ExpectMockSocks(TcpListener mock, byte expectedAtyp, string expectedTarget, int expectedPort, string echoPayload) {
            return Task.Run(() => {
                using (var m = mock.AcceptTcpClient()) {
                    var s = m.GetStream(); s.ReadTimeout = 5000;
                    SimulatedGateway(s);
                    var head = new byte[4]; Upstream.Read(s, head);
                    Test(head[0] == 5 && head[1] == 1 && head[3] == expectedAtyp, "SOCKS atyp=" + expectedAtyp);
                    string actualTarget;
                    if (expectedAtyp == 1) {
                        var addr = new byte[4]; Upstream.Read(s, addr);
                        actualTarget = new IPAddress(addr).ToString();
                    } else {
                        int len = s.ReadByte();
                        var name = new byte[len]; Upstream.Read(s, name);
                        actualTarget = Encoding.ASCII.GetString(name);
                    }
                    var pb = new byte[2]; Upstream.Read(s, pb);
                    int actualPort = (pb[0] << 8) | pb[1];
                    Test(actualTarget == expectedTarget && actualPort == expectedPort, "target " + expectedTarget + ":" + expectedPort);
                    s.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, pb[0], pb[1] }, 0, 10);
                    if (echoPayload != null) {
                        var data = new byte[echoPayload.Length]; Upstream.Read(s, data);
                        Test(Encoding.ASCII.GetString(data) == echoPayload, "payload match");
                        s.Write(data, 0, data.Length);
                    }
                }
            });
        }

        // 保持已经建立的回环隧道，再让出口校验过期。既有双向流和新入口都应关闭。
        static void EstablishedTunnel(TcpListener mock, Upstream core, int pid) {
            using (var relay = new Relay(core)) {
                var pinned = ExitRoute.Simulated(SimulatedRegion,t=>IPAddress.Parse("1.1.1.1"),CancellationToken.None);
                relay.InJob = p=>p==pid;
                relay.RouteValid = pinned.Valid;
                var peer = Task.Run(()=>{
                    using(var m=mock.AcceptTcpClient()) {
                        var s=m.GetStream();s.ReadTimeout=6000;
                        SimulatedGateway(s);
                        if(!ReceiveBytes(s,10).SequenceEqual(new byte[]{5,1,0,1,93,184,216,34,1,187}))throw new IOException();
                        s.Write(new byte[]{5,0,0,1,127,0,0,1,1,187},0,10);
                        try {return s.ReadByte()==-1;} catch(IOException ex){return Reset(ex);}
                    }
                });
                using(var client=Client(relay.Port)) {
                    var stream=client.GetStream();
                    Send(stream,"CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                    Test(ReadReply(stream).Contains("200"),"established stream before expiry");
                    pinned.ExpireForTest();
                    using(var next=Client(relay.Port)) {
                        Send(next.GetStream(),"CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                        bool denied=false;
                        try {denied=next.GetStream().ReadByte()==-1;}catch(IOException ex){denied=Reset(ex);}
                        Test(denied && relay.Fault,"expired route denies new connection");
                    }
                    bool closed=false;
                    try {closed=stream.ReadByte()==-1;}catch(IOException ex){closed=Reset(ex);}
                    Test(closed && peer.Wait(5000) && peer.Result,"all existing sockets closed on both sides");
                    Denied(()=>{using(var c=Client(relay.Port)){}}, "relay no longer listening");
                }
            }
        }

        static bool Reset(IOException ex) {
            var se=ex.InnerException as SocketException;
            return se!=null && (se.SocketErrorCode==SocketError.ConnectionReset || se.SocketErrorCode==SocketError.ConnectionAborted);
        }

        internal static void Bridge() {
            int pid = Process.GetCurrentProcess().Id;
            var mock = new TcpListener(IPAddress.Loopback, 0); mock.Start();
            var core = new Upstream { MockPort = ((IPEndPoint)mock.LocalEndpoint).Port, MockPid = pid };
            try {
                Test(TcpOwner.Find(core.MockPort, 0) == pid, "local listener owner");
                core.UseLoopbackFixture(SampleHome(), DnsAnswer);

                // 缺少物理网卡时直连必须立即 fail-closed，不能偷偷走任何回环端口。
                var missing=new Upstream { MockPid = pid };
                missing.UseLoopbackFixture(SampleHome(),DnsAnswer);
                using(var relay=new Relay(missing)) {
                    relay.InJob=i=>i==pid;
                    using(var c=Client(relay.Port)) {
                        Send(c.GetStream(),"CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                        Test(ReadReply(c.GetStream()).Contains("502") && relay.Fault,"direct fail closed on missing physical NIC");
                    }
                    Test(!mock.Pending() && missing.DirectConnections==0,"no fallback on missing physical NIC");
                    Denied(()=>{using(var c=Client(relay.Port)){}}, "direct relay listener stopped");
                }
                DnsTunnelFailure(mock,pid);
                foreach(string mode in new[]{"noauth","unsupported","disconnect","reject"}) FaultGateway(mock,core,pid,mode);
                EstablishedTunnel(mock, core, pid);
                using (var relay = new Relay(core)) {
                    // 1. 拒绝未授权进程
                    using (var denied = Client(relay.Port)) Test(ReadReply(denied.GetStream()).StartsWith("HTTP/1.1 403"), "foreign process refused");

                    // 2. 浏览器严格模式：允许域名:443 与公网 IPv4 (1.1.1.1:443)，拒绝非 443 与私网/本地
                    relay.Access = i => i == pid ? RelayAccess.BrowserStrict : RelayAccess.Denied;
                    using (var c = Client(relay.Port)) { Send(c.GetStream(), "CONNECT localhost:443 HTTP/1.1\r\n\r\n"); Test(ReadReply(c.GetStream()).Contains("403"), "local destination denied"); }
                    using (var c = Client(relay.Port)) { Send(c.GetStream(), "CONNECT 198.18.0.1:443 HTTP/1.1\r\n\r\n"); Test(ReadReply(c.GetStream()).Contains("403"), "fake-ip denied"); }
                    using (var c = Client(relay.Port)) { Send(c.GetStream(), "CONNECT example.com:80 HTTP/1.1\r\n\r\n"); Test(ReadReply(c.GetStream()).Contains("403"), "browser port 80 denied"); }

                    var w1 = ExpectMockSocks(mock, 1, "93.184.216.34", 443, "ping");
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); Send(s, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n");
                        Test(ReadReply(s).Contains("200"), "CONNECT domain tunnel");
                        Send(s, "ping"); byte[] data = new byte[4]; Upstream.Read(s, data); Test(Encoding.ASCII.GetString(data) == "ping", "domain round trip");
                    }
                    Test(w1.Wait(7000), "domain proxy ended");

                    var w2 = ExpectMockSocks(mock, 1, "1.1.1.1", 443, "cfok");
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); Send(s, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n");
                        Test(ReadReply(s).Contains("200"), "CONNECT 1.1.1.1 tunnel");
                        Send(s, "cfok"); byte[] data = new byte[4]; Upstream.Read(s, data); Test(Encoding.ASCII.GetString(data) == "cfok", "1.1.1.1 round trip");
                    }
                    Test(w2.Wait(7000), "1.1.1.1 proxy ended");

                    // 3. 协议兼容测试，模拟受控软件提交域名，验证上游只收到公网 IPv4
                    relay.Access = i => i == pid ? RelayAccess.DesktopApp : RelayAccess.Denied;
                    var w3 = ExpectMockSocks(mock, 1, "93.184.216.34", 8443, "hi");
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); Send(s, "CONNECT api.anthropic.com:8443 HTTP/1.1\r\n\r\n");
                        Test(ReadReply(s).Contains("200"), "DesktopApp CONNECT 8443");
                        Send(s, "hi"); byte[] data = new byte[2]; Upstream.Read(s, data); Test(Encoding.ASCII.GetString(data) == "hi", "DesktopApp 8443 round trip");
                    }
                    Test(w3.Wait(7000), "DesktopApp 8443 proxy ended");

                    var w4 = ExpectMockSocks(mock, 1, "93.184.216.34", 443, "s5");
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream();
                        s.Write(new byte[] { 5, 1, 0 }, 0, 3);
                        var g = new byte[2]; Upstream.Read(s, g); Test(g[0] == 5 && g[1] == 0, "relay SOCKS5 hello");
                        byte[] host = Encoding.ASCII.GetBytes("api.openai.com");
                        var req = new byte[7 + host.Length];
                        req[0] = 5; req[1] = 1; req[3] = 3; req[4] = (byte)host.Length; host.CopyTo(req, 5); req[req.Length - 2] = 1; req[req.Length - 1] = 187;
                        s.Write(req, 0, req.Length);
                        var rep = new byte[10]; Upstream.Read(s, rep); Test(rep[0] == 5 && rep[1] == 0, "relay SOCKS5 domain ok");
                        Send(s, "s5"); byte[] data = new byte[2]; Upstream.Read(s, data); Test(Encoding.ASCII.GetString(data) == "s5", "relay SOCKS5 round trip");
                    }
                    Test(w4.Wait(7000), "relay SOCKS5 proxy ended");

                    // SOCKS5 拒绝 UDP ASSOCIATE (CMD=3) 与私网 IPv4 (192.168.1.1) 与 IPv6 (ATYP=4)
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); s.Write(new byte[] { 5, 1, 0 }, 0, 3); Upstream.Read(s, new byte[2]);
                        s.Write(new byte[] { 5, 3, 0, 1, 1, 1, 1, 1, 0, 53 }, 0, 10);
                        var rep = new byte[10]; Upstream.Read(s, rep); Test(rep[1] == 7, "SOCKS5 UDP ASSOCIATE rejected");
                    }
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); s.Write(new byte[] { 5, 1, 0 }, 0, 3); Upstream.Read(s, new byte[2]);
                        s.Write(new byte[] { 5, 1, 0, 1, 192, 168, 1, 1, 1, 187 }, 0, 10);
                        var rep = new byte[10]; Upstream.Read(s, rep); Test(rep[1] == 2, "SOCKS5 private IPv4 rejected");
                    }
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); s.Write(new byte[] { 5, 1, 0 }, 0, 3); Upstream.Read(s, new byte[2]);
                        s.Write(new byte[] { 5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187 }, 0, 22);
                        var rep = new byte[10]; Upstream.Read(s, rep); Test(rep[1] == 8, "SOCKS5 IPv6 rejected");
                    }

                    // 4. 通用无认证 SOCKS5 与通用 HTTP CONNECT（含 Basic 认证）回环联调
                    TestGenericUpstreams(pid);

                    // 5. 上游断开时绝不降级直连
                    mock.Stop();
                    using (var c = Client(relay.Port)) {
                        Send(c.GetStream(), "CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                        Test(ReadReply(c.GetStream()).Contains("502") && relay.Fault, "no fallback when mock proxy stops");
                    }
                }
            } finally { mock.Stop(); }
        }

        static void TestGenericUpstreams(int pid) {
            // A. 通用无认证 SOCKS5 回环验证
            var s5Listener = new TcpListener(IPAddress.Loopback, 0); s5Listener.Start();
            try {
                var s5Core = new Upstream { MockPort = ((IPEndPoint)s5Listener.LocalEndpoint).Port, MockPid = pid };
                s5Core.UseLoopbackFixture(new Residential("g-s5", "无认证 SOCKS5", ProxyKind.Socks5, "9.9.9.9", 1080, "", "", UdpMode.BlockAll), DnsAnswer);
                using (var relay = new Relay(s5Core)) {
                    relay.Access = i => i == pid ? RelayAccess.BrowserStrict : RelayAccess.Denied;
                    var peer = Task.Run(() => {
                        using (var m = s5Listener.AcceptTcpClient()) {
                            var s = m.GetStream(); s.ReadTimeout = 5000;
                            if (!ReceiveBytes(s, 3).SequenceEqual(new byte[] { 5, 1, 0 })) throw new Exception("expected no-auth SOCKS5");
                            s.Write(new byte[] { 5, 0 }, 0, 2);
                            if (!ReceiveBytes(s, 10).SequenceEqual(new byte[] { 5, 1, 0, 1, 93, 184, 216, 34, 1, 187 })) throw new Exception("expected ATYP=1 IPv4");
                            s.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 1, 187 }, 0, 10);
                            var buf = ReceiveBytes(s, 4); s.Write(buf, 0, 4);
                        }
                    });
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); Send(s, "CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                        Test(ReadReply(s).Contains("200"), "generic no-auth SOCKS5 CONNECT");
                        Send(s, "gs5!"); Test(Encoding.ASCII.GetString(ReceiveBytes(s, 4)) == "gs5!", "generic no-auth SOCKS5 echo");
                    }
                    Test(peer.Wait(5000), "generic no-auth SOCKS5 peer done");
                }
            } finally { s5Listener.Stop(); }

            // B. 通用 HTTP CONNECT（含 Basic 认证 + DoH 解析后仅发公网 IPv4）回环验证
            var httpListener = new TcpListener(IPAddress.Loopback, 0); httpListener.Start();
            try {
                var httpCore = new Upstream { MockPort = ((IPEndPoint)httpListener.LocalEndpoint).Port, MockPid = pid };
                httpCore.UseLoopbackFixture(new Residential("g-http", "HTTP 代理", ProxyKind.HttpConnect, "9.9.9.9", 8080, "u1", "p1", UdpMode.BlockAll), DnsAnswer);
                using (var relay = new Relay(httpCore)) {
                    relay.Access = i => i == pid ? RelayAccess.BrowserStrict : RelayAccess.Denied;
                    string expectedAuth = "Proxy-Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("u1:p1"));
                    var peer = Task.Run(() => {
                        using (var m = httpListener.AcceptTcpClient()) {
                            var s = m.GetStream(); s.ReadTimeout = 5000;
                            string req = ReadReply(s);
                            if (!req.StartsWith("CONNECT 93.184.216.34:443 HTTP/1.1\r\n", StringComparison.Ordinal)) throw new Exception("HTTP CONNECT did not send resolved IPv4: " + req);
                            if (!req.Contains(expectedAuth)) throw new Exception("HTTP CONNECT missing Basic auth");
                            Send(s, "HTTP/1.1 200 Connection Established\r\n\r\n");
                            var buf = ReceiveBytes(s, 4); s.Write(buf, 0, 4);
                        }
                    });
                    using (var c = Client(relay.Port)) {
                        var s = c.GetStream(); Send(s, "CONNECT example.com:443 HTTP/1.1\r\n\r\n");
                        Test(ReadReply(s).Contains("200"), "generic HTTP CONNECT tunnel");
                        Send(s, "htp!"); Test(Encoding.ASCII.GetString(ReceiveBytes(s, 4)) == "htp!", "generic HTTP CONNECT echo");
                    }
                    Test(peer.Wait(5000), "generic HTTP CONNECT peer done");
                }
            } finally { httpListener.Stop(); }
        }
    }
}
