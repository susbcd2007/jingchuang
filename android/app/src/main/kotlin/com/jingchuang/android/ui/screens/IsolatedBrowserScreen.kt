package com.jingchuang.android.ui.screens

import android.webkit.WebView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.jingchuang.android.browser.BrowserSessionPhase
import com.jingchuang.android.browser.IsolatedWebViewBridge
import com.jingchuang.android.browser.IsolatedWebViewFactory
import com.jingchuang.android.ui.state.AppViewModel
import com.jingchuang.android.ui.theme.JingColors
import com.jingchuang.core.audit.ExitAuditRunner
import kotlinx.coroutines.launch

@Composable
fun IsolatedBrowserScreen(viewModel: AppViewModel) {
    val workspace by viewModel.workspace.collectAsStateWithLifecycle()
    val browserState by viewModel.browserState.collectAsStateWithLifecycle()
    val pendingUrl by viewModel.pendingBrowserUrl.collectAsStateWithLifecycle()
    val coroutineScope = rememberCoroutineScope()

    val selectedProfile = workspace.selectedProfileId?.let { id ->
        workspace.profiles.firstOrNull { it.id == id }
    } ?: workspace.profiles.firstOrNull()

    val urlInput by viewModel.browserUrlInput.collectAsStateWithLifecycle()
    var isLoading by remember { mutableStateOf(false) }
    var progress by remember { mutableIntStateOf(0) }
    var canGoBack by remember { mutableStateOf(false) }
    var canGoForward by remember { mutableStateOf(false) }
    var navError by remember { mutableStateOf<String?>(null) }

    val bridge = remember(browserState.sessionId) {
        IsolatedWebViewBridge { url, _, loading, prog, back, fwd, err ->
            if (url.isNotEmpty()) viewModel.updateBrowserUrlInput(url)
            isLoading = loading
            progress = prog
            canGoBack = back
            canGoForward = fwd
            navError = err
        }
    }

    // 处理从控制中心「打开 IP123」等快捷跳转传入的待访问网址
    LaunchedEffect(pendingUrl, browserState.phase) {
        val pending = pendingUrl ?: return@LaunchedEffect
        val consumed = viewModel.consumePendingBrowserUrl() ?: return@LaunchedEffect
        viewModel.updateBrowserUrlInput(consumed)
        if (browserState.phase == BrowserSessionPhase.RUNNING) {
            bridge.load(consumed)
        } else if (browserState.phase != BrowserSessionPhase.STARTING) {
            viewModel.startBrowserSession()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
    ) {
        // 顶部安全状态条
        val stripBg = when (browserState.phase) {
            BrowserSessionPhase.RUNNING -> MaterialTheme.colorScheme.primaryContainer
            BrowserSessionPhase.TRIPPED, BrowserSessionPhase.FAILED -> MaterialTheme.colorScheme.errorContainer
            else -> MaterialTheme.colorScheme.surfaceVariant
        }
        val stripFg = when (browserState.phase) {
            BrowserSessionPhase.RUNNING -> MaterialTheme.colorScheme.onPrimaryContainer
            BrowserSessionPhase.TRIPPED, BrowserSessionPhase.FAILED -> MaterialTheme.colorScheme.onErrorContainer
            else -> MaterialTheme.colorScheme.onSurfaceVariant
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(stripBg)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                imageVector = if (browserState.phase == BrowserSessionPhase.TRIPPED) Icons.Filled.Warning else Icons.Filled.Shield,
                contentDescription = null,
                tint = stripFg,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = browserState.statusText,
                color = stripFg,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (browserState.phase == BrowserSessionPhase.RUNNING) {
                Surface(
                    onClick = {
                        coroutineScope.launch {
                            val rtc = bridge.runWebRtcProbe()
                            viewModel.runExitAudit(webRtcProbeResult = rtc)
                        }
                    },
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.9f)
                ) {
                    Text(
                        text = "WebRTC 测漏",
                        color = MaterialTheme.colorScheme.primary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp)
                    )
                }
            }
            if (browserState.isReadyForWebView) {
                IconButton(
                    onClick = {
                        navError = null
                        viewModel.destroyBrowserSession()
                    },
                    modifier = Modifier.size(28.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.DeleteForever,
                        contentDescription = "销毁会话",
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }

        if (browserState.isReadyForWebView) {
            // 地址栏
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { viewModel.updateBrowserUrlInput(it) },
                    singleLine = true,
                    placeholder = { Text("仅支持 HTTPS 域名（如 claude.ai）", fontSize = 13.sp) },
                    leadingIcon = {
                        Icon(
                            Icons.Filled.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp)
                        )
                    },
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Uri,
                        imeAction = ImeAction.Go
                    ),
                    keyboardActions = KeyboardActions(onGo = { bridge.load(urlInput) }),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = { bridge.load(urlInput) },
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp)
                ) {
                    Text("前往", fontWeight = FontWeight.SemiBold)
                }
            }

            if (isLoading) {
                LinearProgressIndicator(
                    progress = { (progress.coerceIn(5, 100)) / 100f },
                    modifier = Modifier.fillMaxWidth()
                )
            }

            if (!navError.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = navError!!,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }
            }

            // 每次会话 ID 变更时重建全新加固无痕 WebView，离开或销毁时彻底清空销毁
            key(browserState.sessionId) {
                var holderWebView by remember { mutableStateOf<WebView?>(null) }
                DisposableEffect(browserState.sessionId) {
                    onDispose {
                        holderWebView?.let { IsolatedWebViewFactory.destroySafely(it) }
                        holderWebView = null
                        bridge.webView = null
                    }
                }
                AndroidView(
                    factory = { ctx ->
                        IsolatedWebViewFactory.create(
                            context = ctx,
                            region = browserState.region,
                            syncLocaleAndTimezone = workspace.settings.browserSyncLocaleAndTimezone,
                            blockWebRTC = workspace.settings.browserBlockWebRTC,
                            bridge = bridge
                        ).also { wv ->
                            holderWebView = wv
                            bridge.load(urlInput)
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                )
            }

            HorizontalDivider()
            // 底部浏览器控制栏
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row {
                    IconButton(onClick = { bridge.goBack() }, enabled = canGoBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "后退")
                    }
                    IconButton(onClick = { bridge.goForward() }, enabled = canGoForward) {
                        Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = "前进")
                    }
                }

                OutlinedButton(
                    onClick = {
                        viewModel.updateBrowserUrlInput(ExitAuditRunner.IP123_CHECK_PAGE_URL)
                        bridge.load(ExitAuditRunner.IP123_CHECK_PAGE_URL)
                    },
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text("IP123 检测", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }

                IconButton(onClick = { if (isLoading) bridge.stopLoading() else bridge.reload() }) {
                    Icon(
                        imageVector = if (isLoading) Icons.Filled.Close else Icons.Filled.Refresh,
                        contentDescription = if (isLoading) "停止" else "刷新"
                    )
                }
            }
        } else {
            // 冷启动引导面板
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                JingCard {
                    Text(
                        text = "免 VPN 无痕防漏隔离窗口",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "每次启动前与销毁时均彻底清除 Cookie、缓存与 WebStorage；采用 AndroidX WebKit ProxyController 独占绑定本机回环 DoH 中转（Fail-Closed：若系统 WebView 不支持代理接管将直接拒载，绝不直连），并每 15 秒核验出口漂移。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (!browserState.errorMessage.isNullOrBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.errorContainer,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = browserState.errorMessage!!,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }
                }

                JingCard {
                    Text(
                        text = "起始网址（仅 HTTPS 443）",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { viewModel.updateBrowserUrlInput(it) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp)
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        QuickUrlChip("IP123 检测") { viewModel.updateBrowserUrlInput(ExitAuditRunner.IP123_CHECK_PAGE_URL) }
                        QuickUrlChip("Claude") { viewModel.updateBrowserUrlInput("https://claude.ai") }
                        QuickUrlChip("ChatGPT") { viewModel.updateBrowserUrlInput("https://chatgpt.com") }
                    }
                }

                JingCard {
                    Text(
                        text = "浏览器防漏选项",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "自动同步出口地区时区与首选语言",
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f)
                        )
                        Switch(
                            checked = workspace.settings.browserSyncLocaleAndTimezone,
                            onCheckedChange = { checked ->
                                viewModel.updateSettings { it.copy(browserSyncLocaleAndTimezone = checked) }
                            }
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text("严格屏蔽 WebRTC", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                text = "在页面加载前禁用 RTCPeerConnection，防止免 VPN 模式下 UDP 漏 IP",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = workspace.settings.browserBlockWebRTC,
                            onCheckedChange = { checked ->
                                viewModel.updateSettings { it.copy(browserBlockWebRTC = checked) }
                            }
                        )
                    }
                }

                Button(
                    onClick = { viewModel.startBrowserSession() },
                    enabled = browserState.phase != BrowserSessionPhase.STARTING,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    contentPadding = PaddingValues(vertical = 14.dp)
                ) {
                    if (browserState.phase == BrowserSessionPhase.STARTING) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                    } else {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null)
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (selectedProfile == null) {
                            "请先添加代理路线"
                        } else {
                            "核验出口并打开隔离浏览器（${selectedProfile.name}）"
                        },
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
    }
}

@Composable
private fun QuickUrlChip(label: String, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        shape = CircleShape,
        color = MaterialTheme.colorScheme.primaryContainer
    ) {
        Text(
            text = label,
            color = MaterialTheme.colorScheme.onPrimaryContainer,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
        )
    }
}
