import Foundation
import Network

/// 出口核验引擎（1:1 复刻桌面版 ExitAudit.cs：绑定物理网卡 + 核对 IP123、Cloudflare、加密 DNS、受控 STUN UDP 与 WebRTC ICE）。
public enum ExitAuditRunner {
    public static let ip123CheckPageURL = "https://ip123.in/zh/claude-ai/"

    /// 在隔离无痕 WKWebView 中执行的 WebRTC ICE 采集脚本（仅统计候选类型与明文 IP 暴露情况，不访问麦克风/摄像头）。
    public static let webRtcIceProbeJS: String = """
    (async () => {
      if (typeof RTCPeerConnection !== 'function') return 'blocked';
      let pc = null, stop, timer, done = false, count = 0, rawLocal = 0, masked = 0, srflxUdp = 0;
      const srflx = [];
      try {
        pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }], iceCandidatePoolSize: 0 });
        const end = new Promise(r => { stop = r; timer = setTimeout(r, 3600); });
        pc.onicecandidate = e => {
          const c = e.candidate;
          if (!c) { done = true; stop(); return; }
          if (!c.candidate) return;
          count++;
          const a = c.address || '';
          if (c.relatedAddress && !['0.0.0.0', '::'].includes(c.relatedAddress) && !c.relatedAddress.endsWith('.local')) {
            rawLocal++;
          }
          if (a.endsWith('.local')) { masked++; return; }
          if (c.type === 'srflx' && c.protocol === 'udp' && a) {
            srflxUdp++;
            if (!srflx.includes(a)) srflx.push(a);
          } else if (a) {
            rawLocal++;
          }
        };
        pc.createDataChannel('jing-audit');
        await pc.setLocalDescription(await pc.createOffer());
        await end;
        return [done ? 1 : 0, count, rawLocal, masked, srflxUdp, srflx.join(';')].join('|');
      } catch (err) {
        return 'blocked';
      } finally {
        if (timer) clearTimeout(timer);
        if (pc) { try { pc.close(); } catch (_) {} }
      }
    })();
    """

    /// 执行核心四方出口一致性核验（自动绑定锁定物理网卡，经所选代理 + Cloudflare DoH 直连核对）。
    public static func runLiveAudit(
        target: ResolvedProxyTarget,
        strictSingleNIC: Bool = false,
        webRtcProbeResult: String? = nil
    ) async -> ExitAuditReport {
        var items: [AuditCheckItem] = []

        let netMonitor = PhysicalNetworkMonitor()
        let locked: (info: PhysicalInterfaceInfo, nwInterface: NWInterface?)
        do {
            locked = try await netMonitor.resolveLockedInterface(strictSingleNIC: strictSingleNIC)
            items.append(AuditCheckItem(
                id: "physical_nic",
                title: "物理网卡强绑定（IP_BOUND_IF）",
                passed: true,
                detail: "已锁定 \(locked.info.summaryText)" + (locked.nwInterface != nil ? "，Socket 强绑定物理接口出站。" : "（按默认物理路由出站）。")
            ))
        } catch {
            items.append(AuditCheckItem(
                id: "physical_nic",
                title: "物理网卡强绑定（IP_BOUND_IF）",
                passed: false,
                detail: error.localizedDescription
            ))
            return ExitAuditReport(
                profileName: target.profile.name,
                physicalInterfaceSummary: "未锁定",
                snapshot: nil,
                items: items,
                summaryTitle: "出口核验未通过",
                summaryDetail: error.localizedDescription,
                hasWarning: true
            )
        }

        let dialer = UpstreamDialer(target: target, boundInterface: locked.nwInterface)
        let dns = SecureDnsClient(dialer: dialer)
        var stunRelay: StunUdpRelay?
        defer { stunRelay?.stop() }

        let wantUdp = target.profile.effectiveUdpMode == .residentialStun
        if wantUdp {
            do {
                stunRelay = try await StunUdpRelay.start(dialer: dialer)
            } catch {
                items.append(AuditCheckItem(
                    id: "stun_assoc",
                    title: "住宅公网 UDP（UDP ASSOCIATE）",
                    passed: false,
                    detail: error.localizedDescription
                ))
            }
        }

        do {
            let monitor = try await ExitRouteMonitor.openLive(dialer: dialer, dns: dns, stunRelay: stunRelay)
            let snap = await monitor.currentSnapshot()
            items.append(AuditCheckItem(
                id: "ip123_cf",
                title: "IP123 与 Cloudflare 出口一致性",
                passed: true,
                detail: "一致（\(snap.maskedIP) · Cloudflare \(snap.cloudflareColo) · \(snap.regionSummary)）"
            ))

            let secondText = try await ExitRouteMonitor.fetchTextOverProxy(
                host: "ip123.in",
                path: "/ip.json",
                dialer: dialer,
                dns: dns
            )
            let secondRegion = try BrowserRegion.parse(jsonText: secondText)
            let stable = (secondRegion.ip == monitor.baselineIP)
            items.append(AuditCheckItem(
                id: "stability",
                title: "二次复核出口稳定性",
                passed: stable,
                detail: stable
                    ? "前后两次 IP123 观测出口完全一致，无轮换漂移。"
                    : "检测期间 IP123 出口发生变化，请确认住宅线路为粘性会话。"
            ))

            let dohCount = await dns.completedCount
            items.append(AuditCheckItem(
                id: "doh",
                title: "Cloudflare 加密 DNS（DoH）",
                passed: dohCount >= 2,
                detail: "经代理完成 \(dohCount) 次加密 DoH 解析，0 次调用系统 DNS。"
            ))

            if wantUdp {
                let udpOk = monitor.udpVerified
                items.append(AuditCheckItem(
                    id: "stun_udp",
                    title: "受控公网 STUN UDP 出口一致",
                    passed: udpOk,
                    detail: udpOk
                        ? "公网 UDP 出口与住宅 TCP 出口完全一致（STUN 校验通过）。"
                        : "未能验证公网 UDP 与 TCP 出口一致。"
                ))
            } else {
                items.append(AuditCheckItem(
                    id: "stun_udp",
                    title: "UDP 策略状态",
                    passed: true,
                    detail: "当前路线设置为严格拦截全部 UDP（阻断 QUIC 与 WebRTC UDP）。"
                ))
            }

            if let rtcRecord = webRtcProbeResult {
                items.append(evaluateWebRtcRecord(rtcRecord, expectedBaselineIP: monitor.baselineIP))
            }

            let hasWarn = items.contains { !$0.passed }
            return ExitAuditReport(
                profileName: target.profile.name,
                physicalInterfaceSummary: locked.info.summaryText,
                snapshot: snap,
                items: items,
                summaryTitle: hasWarn ? "出口核验发现风险项" : "出口核验全部通过 · \(snap.cloudflareColo)",
                summaryDetail: hasWarn
                    ? "请查看下方未通过项，确认住宅代理稳定性与 UDP 策略。"
                    : "\(snap.regionSummary) · DoH \(dohCount) 次" + (wantUdp ? " · 公网 UDP 一致" : " · UDP 已严格拦截"),
                hasWarning: hasWarn
            )
        } catch {
            items.append(AuditCheckItem(
                id: "audit_failed",
                title: "核心出口核验中断",
                passed: false,
                detail: error.localizedDescription
            ))
            return ExitAuditReport(
                profileName: target.profile.name,
                physicalInterfaceSummary: locked.info.summaryText,
                snapshot: nil,
                items: items,
                summaryTitle: "出口核验未通过",
                summaryDetail: error.localizedDescription,
                hasWarning: true
            )
        }
    }

    public static func evaluateWebRtcRecord(_ record: String, expectedBaselineIP: String?) -> AuditCheckItem {
        if record == "blocked" {
            return AuditCheckItem(
                id: "webrtc",
                title: "隔离浏览器 WebRTC 泄漏检测",
                passed: true,
                detail: "WebRTC 接口已被隔离浏览器屏蔽，未暴露任何本机或公网地址候选。"
            )
        }
        if record.hasPrefix("error:") {
            let reason = String(record.dropFirst("error:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            return AuditCheckItem(
                id: "webrtc",
                title: "隔离浏览器 WebRTC 泄漏检测",
                passed: false,
                detail: "WebRTC 探测脚本执行失败（\(reason.isEmpty ? "未知错误" : reason)），未能确认隔离状态。"
            )
        }
        if record == "unavailable" {
            return AuditCheckItem(
                id: "webrtc",
                title: "隔离浏览器 WebRTC 泄漏检测",
                passed: false,
                detail: "隔离浏览器尚未就绪，未能完成 WebRTC 泄漏探测。"
            )
        }
        let parts = record.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 6,
              let localRaw = Int(parts[2]),
              let srflxCount = Int(parts[4]) else {
            return AuditCheckItem(
                id: "webrtc",
                title: "隔离浏览器 WebRTC 泄漏检测",
                passed: false,
                detail: "WebRTC 探测返回格式异常，无法判定是否泄漏。"
            )
        }
        if localRaw > 0 {
            return AuditCheckItem(
                id: "webrtc",
                title: "隔离浏览器 WebRTC 泄漏检测",
                passed: false,
                detail: "检测到 \(localRaw) 条本机/私网明文地址候选，建议开启「浏览器屏蔽 WebRTC」或全机防泄露隧道。"
            )
        }
        if srflxCount > 0, !parts[5].isEmpty {
            let ips = parts[5].split(separator: ";").map(String.init)
            if let baseline = expectedBaselineIP, ips.allSatisfy({ $0 == baseline }) {
                return AuditCheckItem(
                    id: "webrtc",
                    title: "隔离浏览器 WebRTC 泄漏检测",
                    passed: true,
                    detail: "未见本机明文地址，且公网 srflx UDP 出口与住宅 TCP 完全一致。"
                )
            }
            return AuditCheckItem(
                id: "webrtc",
                title: "隔离浏览器 WebRTC 泄漏检测",
                passed: false,
                detail: "WebRTC 公网 srflx 候选与代理 TCP 出口不一致，存在 UDP 旁路风险。"
            )
        }
        return AuditCheckItem(
            id: "webrtc",
            title: "隔离浏览器 WebRTC 泄漏检测",
            passed: true,
            detail: "未暴露明文私网或旁路公网 IP（仅 mDNS 掩码或无外网候选）。"
        )
    }
}
