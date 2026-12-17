using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Jing {
    // 只读取系统接口和路由。网卡选择仅作用于本次连接住宅 SOCKS5 的 IPv4 套接字。
    internal sealed class PhysicalPath {
        const SocketOptionName UnicastIf = (SocketOptionName)31;
        internal const string Changed = "物理网卡或本地路由发生变化，已停止住宅直连。请确认网络后重试。";
        internal const string Ambiguous = "检测到多个可用的物理 IPv4 出口，无法确定唯一网卡。请仅保留一个活跃物理网络后重试。";
        internal const string Missing = "未找到可确认的物理网卡和 IPv4 网关，已阻止住宅直连。";
        internal const string Unreachable = "从物理网卡连接住宅网关失败，已停止转发。请检查宽带、网关和服务商白名单。";

        // Windows x64 的 MIB_IF_ROW2。预留完整原生结构，只读本功能需要的字段。
        [StructLayout(LayoutKind.Explicit, Size=2048)]
        struct IfRow {
            [FieldOffset(0)] public ulong Luid;
            [FieldOffset(8)] public uint Index;
            [FieldOffset(12)] public Guid Id;
            [FieldOffset(1128)] public uint Type;
            [FieldOffset(1132)] public uint TunnelType;
            [FieldOffset(1152)] public byte Flags;
            [FieldOffset(1156)] public uint Oper;
            [FieldOffset(1160)] public uint Admin;
            [FieldOffset(1164)] public uint Media;
            [FieldOffset(1168)] public Guid Network;
        }
        [StructLayout(LayoutKind.Explicit, Size=28)]
        struct SockAddr {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(4)] public uint V4;
            internal SockAddr(IPAddress ip) : this() {
                if(ip.AddressFamily!=AddressFamily.InterNetwork)throw new GatewayException(Changed);
                Family=2;
                V4=BitConverter.ToUInt32(ip.GetAddressBytes(),0);
            }
        }
        // MIB_IPFORWARD_ROW2，地址族和地址值均按原生内存布局比较。
        [StructLayout(LayoutKind.Explicit, Size=104)]
        struct BestRoute {
            [FieldOffset(0)] public ulong Luid;
            [FieldOffset(8)] public uint Index;
            [FieldOffset(44)] public SockAddr NextHop;
            [FieldOffset(92)] public byte Loopback;
        }
        [DllImport("iphlpapi.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint GetIfEntry2(ref IfRow row);
        [DllImport("iphlpapi.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint GetBestRoute2(IntPtr luid, uint index, ref SockAddr source, ref SockAddr dest,
            uint options, out BestRoute route, out SockAddr bestSource);

        readonly IfRow adapter;
        readonly IPAddress source, nextHop;
        internal readonly string Stamp;
        internal int Index { get { return (int)adapter.Index; } }
        internal string Label { get { return (adapter.Type==71 ? "无线网卡" : "有线网卡")+" #"+Index; } }

        PhysicalPath(IfRow row, IPAddress address, IPAddress router) {
            adapter=row; source=address; nextHop=router;
            string id=String.Join("|",row.Id.ToString("N"),row.Network.ToString("N"),row.Luid.ToString(CultureInfo.InvariantCulture),
                row.Index.ToString(CultureInfo.InvariantCulture),address.ToString(),router.ToString());
            using(var hash=SHA256.Create())Stamp=Convert.ToBase64String(hash.ComputeHash(Encoding.ASCII.GetBytes(id)));
        }
        internal static bool IsHardware(uint type,uint tunnel,byte flags,uint oper,uint admin,uint media) {
            // 仅允许在线以太网与 Wi-Fi。过滤、隧道、虚拟端点、未认证和休眠接口均不作为候选。
            return (type==6 || type==71) && tunnel==0 && (flags & 0xfb)==1 && oper==1 && admin==1 && media==1;
        }
        static bool ReadAdapter(uint index,out IfRow row) {
            row=new IfRow {Index=index};
            return index>0 && index<0x1000000 && GetIfEntry2(ref row)==0 &&
                row.Index==index && row.Luid!=0 && row.Id!=Guid.Empty &&
                IsHardware(row.Type,row.TunnelType,row.Flags,row.Oper,row.Admin,row.Media);
        }
        internal static bool LocalAddress(IPAddress a) {
            if(a==null || a.AddressFamily!=AddressFamily.InterNetwork)return false;
            byte[] b=a.GetAddressBytes();
            return b[0]!=0 && b[0]!=127 && b[0]<224 && !(b[0]==169 && b[1]==254) &&
                !(b[0]==198 && (b[1]==18 || b[1]==19));
        }
        internal static void RequireSingle(int count) {
            if(count!=1)throw new GatewayException(count>1?Ambiguous:Missing);
        }
        internal static PhysicalPath Find() {
            var matches=new List<PhysicalPath>();
            try {
                foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()) {
                    if(nic.OperationalStatus!=OperationalStatus.Up || !nic.Supports(NetworkInterfaceComponent.IPv4) ||
                       (nic.NetworkInterfaceType!=NetworkInterfaceType.Ethernet && nic.NetworkInterfaceType!=NetworkInterfaceType.Wireless80211))continue;
                    var properties=nic.GetIPProperties();
                    var ipv4=properties.GetIPv4Properties();
                    IfRow row;
                    if(ipv4==null || !ReadAdapter((uint)ipv4.Index,out row))continue;
                    Guid nicId;
                    if(!Guid.TryParse(nic.Id,out nicId) || nicId!=row.Id)throw new GatewayException(Changed);
                    foreach(var router in properties.GatewayAddresses) {
                        if(!LocalAddress(router.Address))continue;
                        foreach(var ua in properties.UnicastAddresses) {
                            if(!LocalAddress(ua.Address) || ua.Address.Equals(router.Address) ||
                               ua.DuplicateAddressDetectionState!=DuplicateAddressDetectionState.Preferred)continue;
                            matches.Add(new PhysicalPath(row,ua.Address,router.Address));
                        }
                    }
                }
                RequireSingle(matches.Count);
                return matches[0];
            } catch(GatewayException){throw;}
              catch{throw new GatewayException(Missing);}
        }

        internal void Check(string host) {
            IPAddress destination;
            if(!Policy.IsCanonicalPublicIPv4(host,out destination) || destination.Equals(source) || destination.Equals(nextHop))
                throw new GatewayException(Changed);
            IfRow current;
            if(!ReadAdapter(adapter.Index,out current) || current.Luid!=adapter.Luid || current.Id!=adapter.Id ||
               current.Network!=adapter.Network || current.Type!=adapter.Type)throw new GatewayException(Changed);
            var src=new SockAddr(source);
            var dst=new SockAddr(destination);
            BestRoute route; SockAddr best;
            if(GetBestRoute2(IntPtr.Zero,adapter.Index,ref src,ref dst,0,out route,out best)!=0 ||
               route.Index!=adapter.Index || route.Luid!=adapter.Luid || route.Loopback!=0 ||
               route.NextHop.Family!=2 || route.NextHop.V4!=new SockAddr(nextHop).V4 ||
               best.Family!=2 || best.V4!=src.V4)throw new GatewayException(Changed);
        }
        void VerifyBinding(Socket socket) {
            var local=socket.LocalEndPoint as IPEndPoint;
            if(local==null || !source.Equals(local.Address) ||
              (int)socket.GetSocketOption(SocketOptionLevel.IP,UnicastIf)!=Index)throw new GatewayException(Changed);
        }
        internal void VerifyConnection(TcpClient client, string gatewayIp, int gatewayPort) {
            VerifyBinding(client.Client);
            var remote=client.Client.RemoteEndPoint as IPEndPoint;
            if(remote==null || remote.Port!=gatewayPort || remote.Address.ToString()!=gatewayIp)
                throw new GatewayException(Changed);
            Check(gatewayIp);
        }
        internal void VerifyConnection(TcpClient client, Residential home) {
            VerifyConnection(client, home.Host, home.Port);
        }

        // 受控 UDP 关联套接字同样严格绑定到唯一物理网卡与本地 IPv4 源地址，不走系统默认路由。
        internal Socket OpenUdp(string gatewayIp, IPAddress relayIp, CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            if(relayIp==null || !Policy.IsPublicIPv4(relayIp))throw new GatewayException(Changed);
            Check(gatewayIp);
            Check(relayIp.ToString());
            var socket=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);
            bool accepted=false;
            try {
                socket.SetSocketOption(SocketOptionLevel.IP,UnicastIf,IPAddress.HostToNetworkOrder(Index));
                socket.Bind(new IPEndPoint(source,0));
                VerifyBinding(socket);
                cancel.ThrowIfCancellationRequested();
                accepted=true;
                return socket;
            } catch(OperationCanceledException){throw;}
              catch(GatewayException){throw;}
              catch{cancel.ThrowIfCancellationRequested();throw new GatewayException(Unreachable);}
              finally{if(!accepted)socket.Close();}
        }
        internal Socket OpenUdp(Residential home, IPAddress relayIp, CancellationToken cancel) {
            return OpenUdp(home.Host, relayIp, cancel);
        }

        // 这里只接收已确认的代理网关公网 IPv4，不接受网页地址。连接失败绝不创建第二条系统默认连接。
        internal TcpClient Connect(string gatewayIp, int gatewayPort, CancellationToken cancel) {
            cancel.ThrowIfCancellationRequested();
            Check(gatewayIp);
            var client=new TcpClient(AddressFamily.InterNetwork);
            bool accepted=false;
            try {
                using(cancel.Register(client.Close)) {
                    Socket socket=client.Client;
                    socket.SetSocketOption(SocketOptionLevel.IP,UnicastIf,IPAddress.HostToNetworkOrder(Index));
                    socket.Bind(new IPEndPoint(source,0));
                    VerifyBinding(socket);
                    cancel.ThrowIfCancellationRequested();
                    if(!client.ConnectAsync(IPAddress.Parse(gatewayIp),gatewayPort).Wait(7000,cancel))
                        throw new GatewayException(Unreachable);
                    cancel.ThrowIfCancellationRequested();
                    VerifyConnection(client,gatewayIp,gatewayPort);
                    accepted=true;
                    return client;
                }
            } catch(OperationCanceledException){throw;}
              catch(GatewayException){throw;}
              catch{cancel.ThrowIfCancellationRequested();throw new GatewayException(Unreachable);}
              finally{if(!accepted)client.Close();}
        }
        internal TcpClient Connect(Residential home, CancellationToken cancel) {
            return Connect(home.Host, home.Port, cancel);
        }
    }
}
