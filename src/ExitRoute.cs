using System;
using System.Net;
using System.Threading;

namespace Jing {
    // 一段并行会话共用一个只读基准。后续探测只能延长有效期，不能学习新的出口。
    internal sealed class ExitRoute {
        internal const int IntervalMs = 15000;
        internal const int ExpiryMs = 30000;
        internal const string Changed = "检测到出口 IP 与本次启动时不同，已切断中转。请确认路线后重新启动。";
        internal const string Unavailable = "无法经住宅代理核对 Cloudflare 出口，已阻止转发。请检查网络或住宅网关。";
        readonly IPAddress baseline;
        readonly Func<CancellationToken, IPAddress> sample;
        readonly Func<CancellationToken, IPAddress> udpSample;
        readonly SemaphoreSlim measuring = new SemaphoreSlim(1, 1);
        readonly object gate = new object();
        readonly Upstream core;
        internal readonly BrowserRegion Region;
        internal readonly CancellationToken Token;
        DateTime checkedUtc;
        int checkedTick;
        bool broken;
        bool udpVerified;

        private ExitRoute(Upstream c, string json, Func<CancellationToken, IPAddress> probe, Func<CancellationToken, IPAddress> udpProbe, CancellationToken lifetime) {
            core = c;
            sample = probe;
            udpSample = udpProbe;
            Token = lifetime;
            baseline = ExitZone.Address(json);
            Region = new BrowserRegion(json);
        }

        internal static ExitRoute Open(Upstream core, CancellationToken lifetime, CancellationToken launch, Func<CancellationToken, IPAddress> udpProbe = null) {
            ExitRoute route;
            try {
                var json = ExitZone.Ip123(core, launch);
                route = new ExitRoute(core, json, t => ExitZone.Trace(core, t), udpProbe, lifetime);
            } catch (GatewayException) { throw; }
              catch (ResolutionDenied) { throw; }
              catch {
                launch.ThrowIfCancellationRequested();
                throw new Exception("无法经" + core.Label + "取得 IP123 公网 IPv4、时区或语言，已阻止启动。");
            }
            route.Refresh(launch, true);
            return route;
        }

        internal IPAddress CheckIp123() {
            return ExitZone.Address(ExitZone.Ip123(core, Token));
        }

        internal bool Matches(IPAddress address) { return address != null && baseline.Equals(address); }

        internal string Label { get { return core == null ? "模拟" : core.Label; } }
        internal bool DnsVerified { get { return core != null && core.DnsQueries >= 2; } }
        internal bool UdpEnabled { get { return udpSample != null; } }
        internal bool UdpVerified { get { lock (gate) return udpVerified; } }

        internal DateTime CheckedUtc { get { lock (gate) return checkedUtc; } }

        // 同时看单调计时与系统时钟。待机恢复、时钟回拨或探测卡住均不能延长有效期。
        bool FreshLocked(int maxMs) {
            if (broken || Token.IsCancellationRequested || checkedUtc == default(DateTime)) return false;
            var elapsed = DateTime.UtcNow - checkedUtc;
            return elapsed.TotalMilliseconds >= 0 && elapsed.TotalMilliseconds < maxMs &&
                   unchecked((uint)(Environment.TickCount - checkedTick)) < (uint)maxMs;
        }
        internal bool Valid() { lock (gate) return FreshLocked(ExpiryMs); }
        internal void RequireValid() {
            Token.ThrowIfCancellationRequested();
            if (!Valid()) throw new Exception("上一次出口核验已经失效，请重新启动。");
        }

        internal void Refresh(CancellationToken cancel, bool first = false, int recentMs = 0) {
            using (var local = CancellationTokenSource.CreateLinkedTokenSource(Token, cancel)) {
                var token = local.Token;
                measuring.Wait(token);
                try {
                    if (!first) RequireValid();
                    lock (gate) if (recentMs > 0 && FreshLocked(recentMs)) return;
                    IPAddress result;
                    try { result = sample(token); }
                    catch (Exception ex) {
                        token.ThrowIfCancellationRequested();
                        lock (gate) broken = true;
                        if (ex is GatewayException || ex is ResolutionDenied) throw;
                        throw new Exception(Unavailable);
                    }
                    token.ThrowIfCancellationRequested();
                    IPAddress udpResult = null;
                    if (udpSample != null) {
                        try { udpResult = udpSample(token); }
                        catch (Exception ex) {
                            token.ThrowIfCancellationRequested();
                            lock (gate) broken = true;
                            if (ex is GatewayException || ex is ResolutionDenied) throw;
                            throw new Exception("无法经住宅代理核对公网 UDP 出口，已阻止转发。");
                        }
                        token.ThrowIfCancellationRequested();
                    }
                    lock (gate) {
                        if (broken || (!first && !FreshLocked(ExpiryMs))) {
                            broken = true;
                            throw new Exception("核验已过期，已停止转发。");
                        }
                        if (!Matches(result)) {
                            broken = true;
                            throw new Exception(first ? "IP123 与 Cloudflare 观测到的出口不同，已阻止启动。请检查线路是否分流或轮换出口。" : Changed);
                        }
                        if (udpSample != null && !Matches(udpResult)) {
                            broken = true;
                            throw new Exception(first ? "住宅公网 UDP 与 TCP 出口不同，已阻止开启住宅 UDP。请改用“拦截 UDP”。" : StunUdpRelay.Mismatch);
                        }
                        if (udpSample != null) udpVerified = true;
                        checkedUtc = DateTime.UtcNow;
                        checkedTick = Environment.TickCount;
                    }
                } finally { measuring.Release(); }
            }
        }
#if CHECKS
        internal static ExitRoute Simulated(string json, Func<CancellationToken, IPAddress> probe, CancellationToken token, Func<CancellationToken, IPAddress> udpProbe = null) {
            var route = new ExitRoute(null, json, probe, udpProbe, token);
            route.Refresh(token, true);
            return route;
        }
        internal void ExpireForTest() { lock (gate) checkedTick = unchecked(checkedTick - ExpiryMs - 1); }
#endif
    }
}
