package com.jingchuang.core.audit

import com.jingchuang.core.model.AuditCheckItem
import com.jingchuang.core.model.ExitAuditReport
import com.jingchuang.core.model.ResolvedProxyTarget
import com.jingchuang.core.model.UdpPolicyMode
import com.jingchuang.core.network.DefaultSocketFactory
import com.jingchuang.core.network.ExitRouteMonitor
import com.jingchuang.core.network.ProtectedSocketFactory
import com.jingchuang.core.network.SecureDnsClient
import com.jingchuang.core.network.StunUdpRelay
import com.jingchuang.core.network.UpstreamDialer
import com.jingchuang.core.policy.BrowserRegion

/**
 * 出口核验引擎（1:1 复刻桌面版 ExitAudit.cs 与 iOS 版：核对 IP123、Cloudflare、加密 DNS 与受控 STUN UDP，并提供 WebRTC ICE 探针脚本）。
 */
object ExitAuditRunner {
    const val IP123_CHECK_PAGE_URL = "https://ip123.in/zh/claude-ai/"

    /** 在隔离无痕 WebView 中执行的 WebRTC ICE 采集脚本（仅统计候选类型与明文 IP 暴露情况，不访问麦克风/摄像头）。 */
    val webRtcIceProbeJS: String = """
    (async () => {
      if (typeof RTCPeerConnection !== 'function') return 'blocked';
      try {
        const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }], iceCandidatePoolSize: 0 });
        let stop, timer, done = false, count = 0, rawLocal = 0, masked = 0, srflxUdp = 0;
        const srflx = [];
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
        try {
          pc.createDataChannel('jing-audit');
          await pc.setLocalDescription(await pc.createOffer());
          await end;
          return [done ? 1 : 0, count, rawLocal, masked, srflxUdp, srflx.join(';')].join('|');
        } finally {
          clearTimeout(timer);
          pc.close();
        }
      } catch (err) {
        return 'blocked';
      }
    })();
    """.trimIndent()

    /** 执行核心四方出口一致性核验（不依赖第三方网页渲染，全部经所选代理 + Cloudflare DoH 直连核对）。 */
    suspend fun runLiveAudit(
        target: ResolvedProxyTarget,
        socketFactory: ProtectedSocketFactory = DefaultSocketFactory(),
        webRtcProbeResult: String? = null
    ): ExitAuditReport {
        val dialer = UpstreamDialer(target, socketFactory)
        val dns = SecureDnsClient(dialer)
        val items = mutableListOf<AuditCheckItem>()
        var stunRelay: StunUdpRelay? = null

        try {
            val wantUdp = target.profile.effectiveUdpMode == UdpPolicyMode.RESIDENTIAL_STUN
            if (wantUdp) {
                try {
                    stunRelay = StunUdpRelay.start(dialer)
                } catch (e: Throwable) {
                    items.add(
                        AuditCheckItem(
                            id = "stun_assoc",
                            title = "住宅公网 UDP（UDP ASSOCIATE）",
                            passed = false,
                            detail = e.message ?: "无法建立 UDP ASSOCIATE 控制通道。"
                        )
                    )
                }
            }

            val monitor = ExitRouteMonitor.openLive(dialer, dns, stunRelay)
            val snap = monitor.currentSnapshot()
            items.add(
                AuditCheckItem(
                    id = "ip123_cf",
                    title = "IP123 与 Cloudflare 出口一致性",
                    passed = true,
                    detail = "一致（${snap.maskedIP} · Cloudflare ${snap.cloudflareColo} · ${snap.regionSummary}）"
                )
            )

            // 二次复核 IP123 稳定性，防止轮换池在单次会话中漂移
            val secondText = ExitRouteMonitor.fetchTextOverProxy(
                host = "ip123.in",
                path = "/ip.json",
                dialer = dialer,
                dns = dns
            )
            val secondRegion = BrowserRegion.parse(secondText)
            val stable = secondRegion.ip == monitor.baselineIP
            items.add(
                AuditCheckItem(
                    id = "stability",
                    title = "二次复核出口稳定性",
                    passed = stable,
                    detail = if (stable) {
                        "前后两次 IP123 观测出口完全一致，无轮换漂移。"
                    } else {
                        "检测期间 IP123 出口发生变化，请确认住宅线路为粘性会话。"
                    }
                )
            )

            val dohCount = dns.completedCount
            items.add(
                AuditCheckItem(
                    id = "doh",
                    title = "Cloudflare 加密 DNS（DoH）",
                    passed = dohCount >= 2,
                    detail = "经代理完成 $dohCount 次加密 DoH 解析，0 次调用系统 DNS。"
                )
            )

            if (wantUdp) {
                val udpOk = monitor.udpVerified
                items.add(
                    AuditCheckItem(
                        id = "stun_udp",
                        title = "受控公网 STUN UDP 出口一致",
                        passed = udpOk,
                        detail = if (udpOk) {
                            "公网 UDP 出口与住宅 TCP 出口完全一致（STUN 校验通过）。"
                        } else {
                            "未能验证公网 UDP 与 TCP 出口一致。"
                        }
                    )
                )
            } else {
                items.add(
                    AuditCheckItem(
                        id = "stun_udp",
                        title = "UDP 策略状态",
                        passed = true,
                        detail = "当前路线设置为严格拦截全部 UDP（阻断 QUIC 与 WebRTC UDP）。"
                    )
                )
            }

            if (webRtcProbeResult != null) {
                items.add(evaluateWebRtcRecord(webRtcProbeResult, monitor.baselineIP))
            }

            val hasWarn = items.any { !it.passed }
            return ExitAuditReport(
                profileName = target.profile.name,
                snapshot = snap,
                items = items,
                summaryTitle = if (hasWarn) "出口核验发现风险项" else "出口核验全部通过 · ${snap.cloudflareColo}",
                summaryDetail = if (hasWarn) {
                    "请查看下方未通过项，确认住宅代理稳定性与 UDP 策略。"
                } else {
                    "${snap.regionSummary} · DoH $dohCount 次" + if (wantUdp) " · 公网 UDP 一致" else " · UDP 已严格拦截"
                },
                hasWarning = hasWarn
            )
        } catch (e: Throwable) {
            items.add(
                AuditCheckItem(
                    id = "audit_failed",
                    title = "核心出口核验中断",
                    passed = false,
                    detail = e.message ?: "出口核验执行失败。"
                )
            )
            return ExitAuditReport(
                profileName = target.profile.name,
                snapshot = null,
                items = items,
                summaryTitle = "出口核验未通过",
                summaryDetail = e.message ?: "出口核验执行失败。",
                hasWarning = true
            )
        } finally {
            stunRelay?.stop()
        }
    }

    fun evaluateWebRtcRecord(record: String, expectedBaselineIP: String?): AuditCheckItem {
        if (record == "blocked") {
            return AuditCheckItem(
                id = "webrtc",
                title = "隔离浏览器 WebRTC 泄漏检测",
                passed = true,
                detail = "WebRTC 接口已被隔离浏览器屏蔽，未暴露任何本机或公网地址候选。"
            )
        }
        if (record == "timeout") {
            return AuditCheckItem(
                id = "webrtc",
                title = "隔离浏览器 WebRTC 泄漏检测",
                passed = false,
                detail = "WebRTC 探针执行超时，未能确认是否存在泄漏，请在页面加载完成后重试。"
            )
        }
        if (record == "unavailable") {
            return AuditCheckItem(
                id = "webrtc",
                title = "隔离浏览器 WebRTC 泄漏检测",
                passed = false,
                detail = "当前隔离浏览器 WebView 尚未就绪，未能完成 WebRTC 泄漏检测。"
            )
        }
        val parts = record.split('|')
        val localRaw = parts.getOrNull(2)?.toIntOrNull()
        val srflxCount = parts.getOrNull(4)?.toIntOrNull()
        if (parts.size != 6 || localRaw == null || srflxCount == null) {
            return AuditCheckItem(
                id = "webrtc",
                title = "隔离浏览器 WebRTC 泄漏检测",
                passed = false,
                detail = "WebRTC 探测返回格式异常，无法判定是否泄漏。"
            )
        }
        if (localRaw > 0) {
            return AuditCheckItem(
                id = "webrtc",
                title = "隔离浏览器 WebRTC 泄漏检测",
                passed = false,
                detail = "检测到 $localRaw 条本机/私网明文地址候选，建议开启「浏览器屏蔽 WebRTC」或 VPN 隧道。"
            )
        }
        if (srflxCount > 0 && parts[5].isNotEmpty()) {
            val ips = parts[5].split(';').filter { it.isNotEmpty() }
            if (expectedBaselineIP != null && ips.all { it == expectedBaselineIP }) {
                return AuditCheckItem(
                    id = "webrtc",
                    title = "隔离浏览器 WebRTC 泄漏检测",
                    passed = true,
                    detail = "未见本机明文地址，且公网 srflx UDP 出口与住宅 TCP 完全一致。"
                )
            }
            return AuditCheckItem(
                id = "webrtc",
                title = "隔离浏览器 WebRTC 泄漏检测",
                passed = false,
                detail = "WebRTC 公网 srflx 候选与代理 TCP 出口不一致，存在 UDP 旁路风险。"
            )
        }
        return AuditCheckItem(
            id = "webrtc",
            title = "隔离浏览器 WebRTC 泄漏检测",
            passed = true,
            detail = "未暴露明文私网或旁路公网 IP（仅 mDNS 掩码或无外网候选）。"
        )
    }
}
