package com.jingchuang.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.StopCircle
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.jingchuang.android.browser.BrowserSessionPhase
import com.jingchuang.android.ui.state.AppViewModel
import com.jingchuang.android.ui.state.JingTab
import com.jingchuang.android.ui.theme.JingColors
import com.jingchuang.android.ui.theme.JingFormat
import com.jingchuang.core.audit.ExitAuditRunner
import com.jingchuang.core.model.AppSplitMode
import com.jingchuang.core.model.ExitSnapshot
import com.jingchuang.core.model.TrafficStats
import com.jingchuang.core.model.TunnelPhase

@Composable
fun DashboardScreen(
    viewModel: AppViewModel,
    onRequestStartVpn: () -> Unit,
    onOpenSystemVpnSettings: () -> Unit
) {
    val workspace by viewModel.workspace.collectAsStateWithLifecycle()
    val tunnel by viewModel.tunnelState.collectAsStateWithLifecycle()
    val browser by viewModel.browserState.collectAsStateWithLifecycle()
    val banner by viewModel.bannerNotice.collectAsStateWithLifecycle()
    val selectedProfile = workspace.selectedProfileId?.let { id ->
        workspace.profiles.firstOrNull { it.id == id }
    } ?: workspace.profiles.firstOrNull()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. 顶部品牌态势卡
        HeroStatusCard(
            profileName = selectedProfile?.name,
            profileBadge = selectedProfile?.kind?.shortBadge,
            profileSummary = selectedProfile?.let { "${it.endpointSummary} · ${it.effectiveUdpMode.displayName}" },
            tunnelPhase = tunnel.phase,
            browserRunning = browser.phase == BrowserSessionPhase.RUNNING,
            onSwitchProfile = { viewModel.selectTab(JingTab.PROFILES) }
        )

        // 2. 轻量提示条
        if (banner != null) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.secondaryContainer,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Filled.Info,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = banner!!,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = { viewModel.dismissBanner() }, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Filled.Close, contentDescription = "关闭", modifier = Modifier.size(16.dp))
                    }
                }
            }
        }

        // 3. 黑洞熔断告警卡
        if (tunnel.phase == TunnelPhase.TRIPPED) {
            KillSwitchAlertCard(
                reason = tunnel.faultReason ?: "检测到出口漂移、切网或住宅网关中断。",
                onStopTunnel = { viewModel.stopTunnel() }
            )
        }

        // 4. 系统级 VPN 隧道控制卡
        val splitMode = workspace.settings.appSplitMode
        val splitCount = when (splitMode) {
            AppSplitMode.GLOBAL -> 0
            AppSplitMode.ALLOWLIST_APPS -> workspace.settings.allowlistPackages.size
            AppSplitMode.DISALLOWLIST_APPS -> workspace.settings.disallowlistPackages.size
        }
        VpnControlCard(
            hasProfile = selectedProfile != null,
            tunnelPhase = tunnel.phase,
            faultReason = if (tunnel.phase == TunnelPhase.FAILED) tunnel.faultReason else null,
            splitMode = splitMode,
            splitCount = splitCount,
            physicalLabel = tunnel.physicalNetworkLabel,
            onStart = onRequestStartVpn,
            onStop = { viewModel.stopTunnel() },
            onRecheck = { viewModel.forceRecheckTunnel() },
            onConfigureSplit = { viewModel.selectTab(JingTab.APP_SPLIT) },
            onOpenSystemVpnSettings = onOpenSystemVpnSettings
        )

        // 5. 实时出口与遥测卡
        val snap = tunnel.snapshot
        if (snap != null && tunnel.isActive) {
            LiveTelemetryCard(snapshot = snap, stats = tunnel.stats)
        }

        // 6. 免 VPN 隔离浏览器快捷卡
        JingCard {
            Text(
                text = "免 VPN 防漏隔离浏览器",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = "独立无痕 WebView + 回环 DoH 中转（Fail-Closed 代理接管）+ 自动同步出口时区与语言，不开系统 VPN 也可独立浏览。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = { viewModel.selectTab(JingTab.BROWSER) },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = JingColors.Ink, contentColor = Color.White),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Icon(Icons.Filled.Language, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("进入隔离浏览器", fontWeight = FontWeight.SemiBold)
                }
                OutlinedButton(
                    onClick = { viewModel.openBrowserWithUrl(ExitAuditRunner.IP123_CHECK_PAGE_URL) },
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("打开 IP123", fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // 7. 安全自检与出口核验卡
        JingCard {
            Text(
                text = "安全自检与出口核验",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = { viewModel.runSelfCheck() },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("本机自检", fontWeight = FontWeight.SemiBold)
                }
                Button(
                    onClick = { viewModel.runExitAudit() },
                    enabled = selectedProfile != null,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Icon(Icons.Filled.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("出口核验", fontWeight = FontWeight.SemiBold)
                }
            }
        }

        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun HeroStatusCard(
    profileName: String?,
    profileBadge: String?,
    profileSummary: String?,
    tunnelPhase: TunnelPhase,
    browserRunning: Boolean,
    onSwitchProfile: () -> Unit
) {
    val (pillLabel, dotColor) = when {
        tunnelPhase == TunnelPhase.TRIPPED -> "黑洞熔断" to Color(0xFFFF6B57)
        tunnelPhase == TunnelPhase.CONNECTED -> "隧道防护中" to JingColors.Mint
        tunnelPhase == TunnelPhase.CONNECTING -> "核验连接中" to Color(0xFFFFD166)
        tunnelPhase == TunnelPhase.STOPPING -> "安全关闭中" to Color(0xFFFFB703)
        browserRunning -> "隔离浏览中" to JingColors.Mint
        else -> "空闲待命" to Color.White.copy(alpha = 0.65f)
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(JingColors.HeaderGradient)
            .padding(18.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "净窗 Android",
                            color = Color.White,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Surface(
                            shape = CircleShape,
                            color = Color.White.copy(alpha = 0.16f)
                        ) {
                            Text(
                                text = "1.0 · 三合一",
                                color = JingColors.Mint,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                    }
                    Text(
                        text = "防泄露住宅专线 · 按 App 精准隔离 · 免 VPN 浏览器",
                        color = Color.White.copy(alpha = 0.78f),
                        fontSize = 12.sp
                    )
                }

                Surface(
                    shape = CircleShape,
                    color = Color.Black.copy(alpha = 0.24f)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(dotColor)
                        )
                        Text(
                            text = pillLabel,
                            color = Color.White,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }

            HorizontalDivider(color = Color.White.copy(alpha = 0.18f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    imageVector = if (profileName == null) Icons.Filled.Warning else Icons.Filled.Router,
                    contentDescription = null,
                    tint = JingColors.Mint,
                    modifier = Modifier.size(20.dp)
                )
                Column(modifier = Modifier.weight(1f)) {
                    if (profileName != null) {
                        Text(
                            text = "当前路线：$profileName（$profileBadge）",
                            color = Color.White,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = profileSummary ?: "",
                            color = Color.White.copy(alpha = 0.76f),
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    } else {
                        Text(
                            text = "尚未配置代理路线，请前往「代理路线」添加住宅 SOCKS5 网关。",
                            color = Color.White.copy(alpha = 0.9f),
                            fontSize = 13.sp
                        )
                    }
                }
                Surface(
                    onClick = onSwitchProfile,
                    shape = CircleShape,
                    color = Color.White.copy(alpha = 0.18f)
                ) {
                    Text(
                        text = "切换",
                        color = Color.White,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun KillSwitchAlertCard(
    reason: String,
    onStopTunnel: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        border = BorderStroke(1.5.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.6f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Filled.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                Text(
                    text = "已触发严格黑洞熔断（Kill Switch）",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.error
                )
            }
            Text(text = reason, style = MaterialTheme.typography.bodyMedium)
            Text(
                text = "VPN 隧道仍保持占位并已丢弃全部外部转发，绝不回退到手机 Wi-Fi 或 5G 真实网络。排查后可手动关闭隧道恢复本机网络。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer.copy(alpha = 0.85f)
            )
            Button(
                onClick = onStopTunnel,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError
                ),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text("关闭隧道并恢复本机网络", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun VpnControlCard(
    hasProfile: Boolean,
    tunnelPhase: TunnelPhase,
    faultReason: String?,
    splitMode: AppSplitMode,
    splitCount: Int,
    physicalLabel: String,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onRecheck: () -> Unit,
    onConfigureSplit: () -> Unit,
    onOpenSystemVpnSettings: () -> Unit
) {
    val isActive = tunnelPhase == TunnelPhase.CONNECTED || tunnelPhase == TunnelPhase.TRIPPED
    val isBusy = tunnelPhase == TunnelPhase.CONNECTING || tunnelPhase == TunnelPhase.STOPPING

    val splitDesc = when (splitMode) {
        AppSplitMode.GLOBAL -> "全机保护"
        AppSplitMode.ALLOWLIST_APPS -> "仅隔离指定应用（已选 $splitCount 个）"
        AppSplitMode.DISALLOWLIST_APPS -> "全局保护（排除 $splitCount 个）"
    }

    JingCard(
        highlightBorder = if (tunnelPhase == TunnelPhase.CONNECTED) MaterialTheme.colorScheme.primary else null
    ) {
        Text(
            text = "系统级防泄露 VPN 隧道",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "基于 hev-socks5-tunnel 原生内核 + Cloudflare DoH + 阻断 IPv6/QUIC + 切网与 15 秒漂移黑洞熔断。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(10.dp))

        // 当前分流与物理网卡状态芯片行
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "隔离范围：$splitDesc",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (physicalLabel.isNotEmpty() && isActive) {
                        Text(
                            text = "已锁定物理出口：$physicalLabel（切网即熔断）",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                TextButton(
                    onClick = onConfigureSplit,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text("调整分流", fontSize = 12.sp)
                }
            }
        }

        if (!faultReason.isNullOrBlank()) {
            Spacer(Modifier.height(10.dp))
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.errorContainer,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = faultReason,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(10.dp)
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
            if (isActive) {
                Button(
                    onClick = onStop,
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    ),
                    shape = RoundedCornerShape(12.dp),
                    contentPadding = PaddingValues(vertical = 12.dp)
                ) {
                    Icon(Icons.Filled.StopCircle, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("停止防泄露隧道", fontWeight = FontWeight.Bold)
                }
                if (tunnelPhase == TunnelPhase.CONNECTED) {
                    OutlinedButton(
                        onClick = onRecheck,
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp)
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("复核", fontWeight = FontWeight.SemiBold)
                    }
                }
            } else {
                Button(
                    onClick = onStart,
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    contentPadding = PaddingValues(vertical = 13.dp)
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                    } else {
                        Icon(Icons.Filled.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(20.dp))
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = when {
                            isBusy -> "正在核验三方出口并建立隧道…"
                            !hasProfile -> "先添加代理路线"
                            else -> "核验出口并开启防泄露隧道"
                        },
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        Spacer(Modifier.height(6.dp))
        TextButton(
            onClick = onOpenSystemVpnSettings,
            contentPadding = PaddingValues(horizontal = 4.dp, vertical = 2.dp)
        ) {
            Icon(Icons.Filled.Settings, contentDescription = null, modifier = Modifier.size(15.dp))
            Spacer(Modifier.width(6.dp))
            Text(
                text = "前往系统 VPN 设置开启「始终开启 VPN」实现系统级零泄露",
                fontSize = 12.sp
            )
        }
    }
}

@Composable
private fun LiveTelemetryCard(snapshot: ExitSnapshot, stats: TrafficStats) {
    JingCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(
                    Icons.Filled.CheckCircle,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = "已核验住宅出口",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            Text(
                text = "复检于 ${JingFormat.time(snapshot.verifiedAtEpochMs)}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Spacer(Modifier.height(8.dp))
        Text(
            text = snapshot.regionSummary,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold
        )
        Text(
            text = "出口 IP：${snapshot.maskedIP} · Cloudflare ${snapshot.cloudflareColo} · " +
                if (snapshot.udpEnabled) {
                    if (snapshot.udpVerified) "受控 STUN UDP 一致" else "STUN 核验中"
                } else {
                    "UDP 已严格拦截"
                },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Spacer(Modifier.height(12.dp))
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                MetricTile(
                    title = "上行 / 下行",
                    value = "${JingFormat.bytes(stats.upBytes)} / ${JingFormat.bytes(stats.downBytes)}",
                    modifier = Modifier.weight(1f)
                )
                MetricTile(
                    title = "加密 DoH 解析",
                    value = "${maxOf(stats.dohQueryCount, snapshot.dohQueries)} 次",
                    modifier = Modifier.weight(1f)
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                MetricTile(
                    title = "拦截越界 UDP",
                    value = "${stats.blockedUdpCount} 包",
                    modifier = Modifier.weight(1f)
                )
                MetricTile(
                    title = "STUN 校验响应",
                    value = "${stats.stunVerifiedReplies} 次",
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

@Composable
private fun MetricTile(title: String, value: String, modifier: Modifier = Modifier) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = value,
                style = TextStyle(
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    fontFeatureSettings = "tnum"
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun JingCard(
    modifier: Modifier = Modifier,
    highlightBorder: Color? = null,
    content: @Composable () -> Unit
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(
            width = if (highlightBorder != null) 1.5.dp else 0.8.dp,
            color = highlightBorder ?: MaterialTheme.colorScheme.outline.copy(alpha = 0.65f)
        ),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            content()
        }
    }
}
