using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Jing {
    internal sealed class ResolutionDenied : Exception {
        internal ResolutionDenied() : base("加密 DNS 未返回有效的公网 IPv4，已阻止该连接。") { }
    }

    // 每个受控会话组使用独立缓存。只通过已选路线的住宅 SOCKS5 到达固定 DNS 端点，不调用系统解析器。
    internal sealed class SecureDns {
        internal const string Server = "1.1.1.1";
        const string TlsHost = "cloudflare-dns.com";
        internal sealed class Answer {
            internal string Address;
            internal int Ttl, Created;
            internal bool Fresh { get { return unchecked((uint)(Environment.TickCount - Created)) < (uint)(Ttl * 1000); } }
        }
        sealed class Record {
            internal string Owner, Alias, Address;
            internal uint Ttl;
        }
        readonly Dictionary<string,Answer> cache = new Dictionary<string,Answer>(StringComparer.Ordinal);
        readonly SemaphoreSlim[] gates = new SemaphoreSlim[32];
        readonly SemaphoreSlim slots = new SemaphoreSlim(5,5);
        int completed;
        internal int Completed { get { return Volatile.Read(ref completed); } }
        internal SecureDns() {
            for (int i=0;i<gates.Length;i++) gates[i]=new SemaphoreSlim(1,1);
        }
#if CHECKS
        internal Func<byte[],byte[]> Fixture { get; set; }
        internal int RealQueries;
#endif
        internal string Resolve(string name, Func<CancellationToken,TcpClient> open, CancellationToken cancel) {
            string host = Policy.Host(name, false);
            var gate = gates[host.GetHashCode() & (gates.Length-1)];
            if (!gate.Wait(12000,cancel)) throw new ResolutionDenied();
            try {
                cancel.ThrowIfCancellationRequested();
                Answer answer;
                lock (cache) if (cache.TryGetValue(host,out answer) && answer.Fresh) return answer.Address;
                if (!slots.Wait(10000,cancel)) throw new ResolutionDenied();
                try {
                    byte[] request = Query(host);
                    byte[] response;
#if CHECKS
                    if (Fixture!=null) response = Fixture(request);
                    else {
                        Interlocked.Increment(ref RealQueries);
                        response = Exchange(request,open,cancel);
                    }
#else
                    response = Exchange(request,open,cancel);
#endif
                    cancel.ThrowIfCancellationRequested();
                    answer = Parse(response,host);
#if CHECKS
                    if (Fixture==null)
#endif
                    Interlocked.Increment(ref completed);
                    if (answer.Ttl>0) lock (cache) {
                        if (cache.Count>=512) cache.Clear();
                        cache[host]=answer;
                    }
                    return answer.Address;
                } catch (OperationCanceledException) { throw; }
                  catch (GatewayException) { throw; }
                  catch { cancel.ThrowIfCancellationRequested(); throw new ResolutionDenied(); }
                  finally { slots.Release(); }
            } finally { gate.Release(); }
        }

        static byte[] Exchange(byte[] request, Func<CancellationToken,TcpClient> open, CancellationToken cancel) {
            using (var client = open(cancel))
            using (cancel.Register(client.Close))
            using (var timer = new Timer(_=>{ try { client.Close(); } catch { } }, null, 7500, Timeout.Infinite)) {
                client.ReceiveTimeout=6500;client.SendTimeout=4500;
                using (var tls = new SslStream(client.GetStream(), false)) {
                    ExitZone.AuthenticateModernTls(tls,TlsHost);
                    byte[] head=Encoding.ASCII.GetBytes("POST /dns-query HTTP/1.1\r\nHost: " + TlsHost +
                        "\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\n" +
                        "Accept-Encoding: identity\r\nConnection: close\r\nContent-Length: " +
                        request.Length.ToString(CultureInfo.InvariantCulture) + "\r\n\r\n");
                    tls.Write(head,0,head.Length);
                    tls.Write(request,0,request.Length);
                    tls.Flush();
                    return ExitZone.ReadBody(tls,"application/dns-message");
                }
            }
        }

        // RFC 8484 单次 HTTPS 请求使用 ID 0，仅查询 A 记录，不附带客户端子网。
        internal static byte[] Query(string host) {
            using (var packet=new MemoryStream()) {
                byte[] header = {0,0,1,0,0,1,0,0,0,0,0,0};
                packet.Write(header,0,header.Length);
                foreach (var part in Policy.Host(host,false).Split('.')) {
                    byte[] label = Encoding.ASCII.GetBytes(part);
                    packet.WriteByte((byte)label.Length);
                    packet.Write(label,0,label.Length);
                }
                packet.Write(new byte[]{0,0,1,0,1},0,5);
                return packet.ToArray();
            }
        }
        static int U16(byte[] b, ref int pos) {
            if (pos < 0 || pos > b.Length-2) throw new InvalidDataException();
            int value = (b[pos]<<8) | b[pos+1];
            pos+=2;return value;
        }
        static string Name(byte[] b, ref int pos) {
            int offset=pos, resume=-1;
            var name=new StringBuilder();
            for(int parts=0;parts<160;parts++) {
                if(offset>=b.Length)throw new InvalidDataException();
                int start=offset, n=b[offset++];
                if(n==0) {pos=resume<0?offset:resume;return name.ToString().ToLowerInvariant();}
                if((n&0xc0)==0xc0) {
                    if(offset>=b.Length)throw new InvalidDataException();
                    int next=((n&63)<<8)|b[offset++];
                    if(next<12 || next>=start)throw new InvalidDataException();
                    if(resume<0)resume=offset;
                    offset=next;continue;
                }
                if(n>63 || offset+n>b.Length)throw new InvalidDataException();
                if(name.Length>0)name.Append('.');
                if(name.Length+n>253)throw new InvalidDataException();
                for(int k=0;k<n;k++) {
                    byte ch=b[offset++];
                    if(ch<=32 || ch>=127 || ch=='.')throw new InvalidDataException();
                    name.Append((char)ch);
                }
            }
            throw new InvalidDataException();
        }
        internal static Answer Parse(byte[] b,string host) {
            if(b==null || b.Length<17 || b.Length>65535)throw new InvalidDataException();
            int i=0;
            if(U16(b,ref i)!=0)throw new InvalidDataException();
            int flags=U16(b,ref i);
            if((flags&0xfa4f)!=0x8000 || U16(b,ref i)!=1)throw new InvalidDataException();
            int count=U16(b,ref i);
            int total=count+U16(b,ref i)+U16(b,ref i);
            if(count==0 || total>256 || Name(b,ref i)!=host || U16(b,ref i)!=1 || U16(b,ref i)!=1)
                throw new InvalidDataException();
            var answers=new List<Record>();
            for(int k=0;k<total;k++) {
                string owner=Name(b,ref i);
                int type=U16(b,ref i), group=U16(b,ref i);
                uint ttl=((uint)U16(b,ref i)<<16)|(uint)U16(b,ref i);
                int length=U16(b,ref i), end=i+length;
                if(end>b.Length)throw new InvalidDataException();
                if(k<count && group==1 && (type==1 || type==5)) {
                    var rr=new Record{Owner=owner,Ttl=ttl};
                    if(type==1) {
                        if(length!=4)throw new InvalidDataException();
                        var ip=new IPAddress(new byte[]{b[i],b[i+1],b[i+2],b[i+3]});
                        if(!Policy.IsPublicIPv4(ip))throw new InvalidDataException();
                        rr.Address=ip.ToString();
                    } else {
                        rr.Alias=Policy.Host(Name(b,ref i),false);
                        if(i!=end)throw new InvalidDataException();
                    }
                    answers.Add(rr);
                }
                i=end;
            }
            if(i!=b.Length)throw new InvalidDataException();
            uint life=60;
            var seen=new HashSet<string>();
            while(seen.Count<16 && seen.Add(host)) {
                string alias=null,address=null;
                foreach(var rr in answers) {
                    if(rr.Owner!=host)continue;
                    life=Math.Min(life,rr.Ttl);
                    if(rr.Alias!=null) {
                        if(alias!=null && rr.Alias!=alias)throw new InvalidDataException();
                        alias=rr.Alias;
                    } else if(address==null)address=rr.Address;
                }
                if(alias!=null && address!=null)throw new InvalidDataException();
                if(address!=null)return new Answer{Address=address,Ttl=(int)life,Created=Environment.TickCount};
                if(alias==null)break;
                host=alias;
            }
            throw new InvalidDataException();
        }
    }
}
