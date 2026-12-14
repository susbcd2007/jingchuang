using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;

namespace Jing {
    // 仅由用户主动启动。在同一隔离窗口中取样，不保存完整 IP 或 ICE 候选内容。
    internal sealed class ExitAudit {
        internal const string IpUrl="https://ip123.in/ip.json";
        const string CloudUrl="https://www.cloudflare.com/cdn-cgi/trace";
        internal string Cloud="Cloudflare 未取得有效结果";
        internal string Rtc="WebRTC 未完成采集";
        internal bool Warning=true;
        internal string Title {get{return Cloud;}}
        internal string Detail {get{return Rtc;}}
#if CHECKS
        internal IPAddress Sample;
#endif
        // 仅采集数量和类型。不访问摄像头、麦克风，不交换远端会话描述。
        internal const string IceCode=@"(async()=>{
           if(location.href!=='about:blank'||typeof RTCPeerConnection!=='function')return 'unavailable';
           const pc=new RTCPeerConnection({iceServers:SERVERS,iceCandidatePoolSize:0});
           let stop,timer,done=false,raw=0,masked=0,count=0,server=0,udp=0;
           const end=new Promise(r=>{stop=r;timer=setTimeout(r,3600)});
           pc.onicecandidate=e=>{
             const c=e.candidate;
             if(!c){done=true;stop();return;}
             if(!c.candidate)return;
             count++;
             if(c.protocol==='udp')udp++;
             if(c.type==='srflx'||c.type==='prflx'||c.type==='relay')server++;
             const a=c.address||'';
             if(a.endsWith('.local'))masked++;
             if(a && !a.endsWith('.local'))raw++;
             if(c.relatedAddress && !['0.0.0.0','::'].includes(c.relatedAddress) && !c.relatedAddress.endsWith('.local'))raw++;
           };
           try {
             pc.createDataChannel('local-audit');
             await pc.setLocalDescription(await pc.createOffer());
             await end;
             const state=pc.iceGatheringState;
             return [done&&state==='complete'?1:0,count,raw,masked,server,udp].join(',');
           } finally {clearTimeout(timer);pc.close();}
        })()";
        internal static bool IceResult(string record,out bool exposed,bool allowMaskedUdp=false) {
            exposed=false;
            if(record==null || !Regex.IsMatch(record,@"\A[01](?:,[0-9]{1,6}){5}\z"))return false;
            string[] f=record.Split(',');
            exposed=int.Parse(f[2])>0 || int.Parse(f[4])>0;
            return f[0]=="1" && int.Parse(f[1])==int.Parse(f[3]) && (allowMaskedUdp || int.Parse(f[5])==0) && !exposed;
        }
        // 受控 STUN 模式采集：同时检查是否暴露本机/私网地址，并回传公网 UDP srflx IP 供与本轮 TCP 基准比对（不落盘、不打印）。
        internal const string IceControlledCode=@"(async()=>{
           if(location.href!=='about:blank'||typeof RTCPeerConnection!=='function')return 'unavailable';
           const pc=new RTCPeerConnection({iceServers:SERVERS,iceCandidatePoolSize:0});
           let stop,timer,done=false,count=0,localRaw=0,masked=0,srflxUdp=0;
           const srflx=[];
           const end=new Promise(r=>{stop=r;timer=setTimeout(r,4500)});
           pc.onicecandidate=e=>{
             const c=e.candidate;
             if(!c){done=true;stop();return;}
             if(!c.candidate)return;
             count++;
             const a=c.address||'';
             if(c.relatedAddress && !['0.0.0.0','::'].includes(c.relatedAddress) && !c.relatedAddress.endsWith('.local'))localRaw++;
             if(a.endsWith('.local')){masked++;return;}
             if(c.type==='srflx' && c.protocol==='udp' && a){
               srflxUdp++;
               if(!srflx.includes(a))srflx.push(a);
             } else if(a){
               localRaw++;
             }
           };
           try {
             pc.createDataChannel('local-audit');
             await pc.setLocalDescription(await pc.createOffer());
             await end;
             const state=pc.iceGatheringState;
             return [done&&state==='complete'?1:0,count,localRaw,masked,srflxUdp,srflx.join(';')].join('|');
           } finally {clearTimeout(timer);pc.close();}
        })()";
        internal static bool IceControlledResult(string record, Func<IPAddress, bool> matchesBaseline, out bool localExposed, out int matchedCount) {
            localExposed = false; matchedCount = 0;
            if (String.IsNullOrEmpty(record)) return false;
            string[] f = record.Split('|');
            if (f.Length != 6) return false;
            int done, count, localRaw, masked, srflxUdp;
            if (!int.TryParse(f[0], out done) || !int.TryParse(f[1], out count) || !int.TryParse(f[2], out localRaw) ||
                !int.TryParse(f[3], out masked) || !int.TryParse(f[4], out srflxUdp)) return false;
            localExposed = localRaw > 0;
            if (done != 1 || localExposed || srflxUdp < 1 || String.IsNullOrEmpty(f[5])) return false;
            string[] ips = f[5].Split(';');
            for (int i = 0; i < ips.Length; i++) {
                IPAddress ip;
                if (!Policy.IsCanonicalPublicIPv4(ips[i], out ip)) return false;
                if (matchesBaseline == null || !matchesBaseline(ip)) return false;
                matchedCount++;
            }
            return matchedCount >= 1;
        }
        internal static bool IceBlockedProbeResult(string record, out bool exposed) {
            exposed = false;
            if (record == null || !Regex.IsMatch(record, @"\A[01](?:,[0-9]{1,6}){5}\z")) return false;
            string[] f = record.Split(',');
            exposed = int.Parse(f[2]) > 0 || int.Parse(f[4]) > 0;
            return int.Parse(f[1]) == int.Parse(f[3]) && !exposed;
        }
        bool CheckRtc(BrowserControl browser, ExitRoute route, StunUdpRelay udpRelay, Action check) {
            using(var sink=new UdpClient(new IPEndPoint(IPAddress.Loopback,0))) {
                var endpoint=(IPEndPoint)sink.Client.LocalEndPoint;
                // 同一监听器先接收本机对照包，避免把监听器故障判成浏览器拦截成功。
                using(var sender=new UdpClient(new IPEndPoint(IPAddress.Loopback,0))) {
                    sender.Send(new byte[]{42},1,endpoint);sink.Client.ReceiveTimeout=1200;
                    IPEndPoint src=null;var bytes=sink.Receive(ref src);
                    if(bytes.Length!=1 || bytes[0]!=42 || !src.Equals(sender.Client.LocalEndPoint)) return false;
                }
                if(!route.UdpEnabled || udpRelay==null) {
                    bool completed=true,exposed=false;
                    foreach(string servers in new[]{"[]","[{urls:'stun:127.0.0.1:"+endpoint.Port+"'}]"}) {
                        check();
                        string record=browser.Evaluate(browser.MainPage,IceCode.Replace("SERVERS",servers));
                        bool found;
                        completed=IceResult(record,out found) && completed;
                        exposed=exposed || found;
#if CHECKS
                        Console.WriteLine("ICE strict complete,count,raw,mdns,server,udp="+record+" loopback bytes="+sink.Available);
#endif
                    }
                    if(sink.Available>0) {Rtc="WebRTC 核验期间本机收到额外 UDP 数据，请检查网络限制。";return false;}
                    if(exposed){Rtc="WebRTC 返回了地址候选，请核实来源。此结果不代表真实 IP 已泄漏。";return false;}
                    if(!completed){Rtc="UDP 绑定已被系统拒绝，WebRTC 采集未完成，无法判定地址暴露情况。";return false;}
                    Rtc="WebRTC 两轮采集未见明文 IP。IPv4 和 IPv6 UDP 绑定均已拦截，无法比对公网 UDP 出口。";
                    return true;
                }
                // 受控住宅 UDP 模式：先验证非白名单回环 STUN 被 WFP 静默丢弃且零明文暴露，再验证经住宅 SOCKS5 的真实公网 STUN 出口一致。
                check();
                string blockedRecord=browser.Evaluate(browser.MainPage,
                    IceCode.Replace("SERVERS","[{urls:'stun:127.0.0.1:"+endpoint.Port+"'}]").Replace("3600","2200"));
                bool blockedExposed;
                bool blockedOk=IceBlockedProbeResult(blockedRecord,out blockedExposed);
#if CHECKS
                Console.WriteLine("ICE blocked-sink complete,count,raw,mdns,server,udp="+blockedRecord+" loopback bytes="+sink.Available);
#endif
                if(sink.Available>0) {Rtc="WebRTC 核验期间本机收到非白名单 UDP 数据，请检查网络限制。";return false;}
                if(blockedExposed) {Rtc="WebRTC 非白名单探测返回了明文地址候选，未通过。";return false;}
                if(!blockedOk) {Rtc="WebRTC 非白名单探测返回格式异常，无法判定拦截状态。";return false;}
                check();
                int beforeReplies=Volatile.Read(ref udpRelay.VerifiedReplies);
                bool stunOk=false,localExposed=false;
                int matchedCount=0;
                foreach(string stunServers in new[]{"[{urls:'stun:stun.l.google.com:19302'}]","[{urls:'stun:stun.cloudflare.com:3478'}]"}) {
                    check();
                    string ctrlRecord=browser.Evaluate(browser.MainPage,IceControlledCode.Replace("SERVERS",stunServers));
                    bool exp; int matched;
                    bool ok=IceControlledResult(ctrlRecord,route.Matches,out exp,out matched);
                    localExposed=localExposed || exp;
                    matchedCount+=matched;
#if CHECKS
                    Console.WriteLine("ICE controlled "+stunServers+" ok="+ok+" localExposed="+exp+" matched="+matched+" verifiedReplies="+(Volatile.Read(ref udpRelay.VerifiedReplies)-beforeReplies)+" loopback bytes="+sink.Available);
#endif
                    if(ok) { stunOk=true; break; }
                }
                int afterReplies=Volatile.Read(ref udpRelay.VerifiedReplies);
                if(sink.Available>0) {Rtc="WebRTC 受控 STUN 核验期间收到非白名单 UDP 数据，请检查网络限制。";return false;}
                if(localExposed) {Rtc="WebRTC 受控 STUN 核验检测到本机或私网明文地址，未通过。";return false;}
                if(!stunOk || afterReplies<=beforeReplies || matchedCount<1) {Rtc="WebRTC 未取得与住宅 TCP 一致的公网 UDP 候选，请检查住宅 UDP 链路。";return false;}
                Rtc="WebRTC 受控 STUN 通过：公网 UDP 出口与住宅 TCP 一致，未发现本机/私网地址，非白名单 UDP 仍已拦截。";
                return true;
            }
        }
        internal static IPAddress ParseAddress(string value) {
            IPAddress address;
            if (!Policy.IsCanonicalPublicIPv4(value, out address))
                throw new InvalidDataException("未取得可核对的公网 IPv4 出口。");
            return address;
        }
        internal static IPAddress ParseCloud(string text,out string colo) {
            var ips=Regex.Matches(text,@"(?m)^ip=([^\r\n]*)\r?$");
            var place=Regex.Match(text,@"(?m)^colo=([A-Z]{3})\r?$");
            if (text.Length > 16384 || Regex.Matches(text,@"(?m)^h=").Count != 1 ||
                Regex.Matches(text,@"(?m)^colo=").Count != 1) throw new InvalidDataException();
            if(ips.Count!=1 || !place.Success || !Regex.IsMatch(text,@"(?m)^h=www\.cloudflare\.com\r?$"))throw new InvalidDataException();
            colo=place.Groups[1].Value;
            return ParseAddress(ips[0].Groups[1].Value);
        }
        internal static string ReadPage(BrowserControl browser,string url,Action check) {
            if(url!=IpUrl && url!=CloudUrl)throw new InvalidOperationException();
            check();
            var nav=browser.Send("Page.navigate",new {url=url},browser.MainPage);
            if(nav==null || nav.Str("errorText")!="")throw new IOException();
            var end=System.Diagnostics.Stopwatch.StartNew();
            while(end.ElapsedMilliseconds<8000) {
                Thread.Sleep(150);
                string text;
                try {
                    text=browser.Evaluate(browser.MainPage,"location.href==='"+url+"' && document.readyState==='complete' && document.body ? (document.querySelector('pre')||document.body).innerText.slice(0,16000) : ''");
                } catch(InvalidOperationException) {continue;}
                if(!String.IsNullOrWhiteSpace(text))return text.Trim();
            }
            throw new TimeoutException();
        }
        internal bool Compare(IPAddress first,IPAddress second,IPAddress last,string colo) {
            if(!first.Equals(last)) {Cloud="检测期间 IP123 出口变化，请重新核验";return false;}
            if(!first.Equals(second)){Cloud="Cloudflare 与 IP123 出口不同，请检查分流";return false;}
            Cloud="Cloudflare 与 IP123 出口一致  ·  "+colo;return true;
        }
        internal void Run(BrowserControl browser,ExitRoute route,StunUdpRelay udpRelay,Action check,Action<string,string> report) {
            report("检查 WebRTC 地址", route.UdpEnabled ?
                "在独立浏览器空白页核验非白名单 UDP 拦截，并经住宅 SOCKS5 复测公网 STUN 出口。" :
                "在独立浏览器空白页运行两轮采集，不访问麦克风和摄像头。");
            bool rtc=false,cloud=false;
            try {rtc=CheckRtc(browser,route,udpRelay,check);}
            catch(OperationCanceledException){throw;}
            catch(Exception){Rtc="WebRTC 核验未完成，不能据此判断是否泄漏。";}
            check();
            report("核对 Cloudflare 出口","使用域名访问官方诊断页，比对 IP123 前后的出口。");
            try {
                var ip=ExitZone.Address(ReadPage(browser,IpUrl,check));
                string colo;
                var cf=ParseCloud(ReadPage(browser,CloudUrl,check),out colo);
                check();
                var after=route.CheckIp123();
                cloud=Compare(ip,cf,after,colo) && route.Matches(ip);
                if (!route.Matches(ip)) Cloud="隔离窗口与启动出口不同，已停止核验";
#if CHECKS
                Sample=ip;
                Console.WriteLine("Compare browser IP123=Cloudflare "+ip.Equals(cf)+" IP123 stable="+ip.Equals(after)+" colo="+colo);
#endif
            }
            catch(OperationCanceledException){throw;}
            catch(Exception e) {
                if(e is OutOfMemoryException)throw;
#if CHECKS
                Console.Error.WriteLine("Cloudflare check incomplete "+e.GetType().Name);
#endif
                Cloud="出口核验未完成，未取得有效的 IP123 或 Cloudflare 结果";
            }
            check();
            if (route.DnsVerified) Rtc += " " + route.Label + (route.UdpEnabled && route.UdpVerified ? " · 住宅 UDP 与加密 DNS 均已验证。" : " · 加密 DNS 解析成功。");
            Warning=!rtc || !cloud || !route.DnsVerified || (route.UdpEnabled && !route.UdpVerified);
        }
    }
}
