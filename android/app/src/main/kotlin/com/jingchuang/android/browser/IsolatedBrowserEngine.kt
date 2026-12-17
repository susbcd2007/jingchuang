package com.jingchuang.android.browser

import android.content.Context
import android.webkit.CookieManager
import android.webkit.WebStorage
import android.webkit.WebViewDatabase
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import com.jingchuang.core.model.ExitSnapshot
import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.ProxyProfile
import com.jingchuang.core.model.ResolvedProxyTarget
import com.jingchuang.core.model.UdpPolicyMode
import com.jingchuang.core.network.DefaultSocketFactory
import com.jingchuang.core.network.ExitRouteMonitor
import com.jingchuang.core.network.LocalRelayMode
import com.jingchuang.core.network.LocalRelayServer
import com.jingchuang.core.network.SecureDnsClient
import com.jingchuang.core.network.StunUdpRelay
import com.jingchuang.core.network.UpstreamDialer
import com.jingchuang.core.policy.BrowserRegion
import com.jingchuang.core.storage.ProfileStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import java.util.concurrent.Executor
import kotlin.coroutines.resume

/**
 * 免 VPN 隔离浏览器会话状态。
 */
enum class BrowserSessionPhase {
    IDLE,
    STARTING,
    RUNNING,
    TRIPPED,
    FAILED
}

data class BrowserSessionState(
    val phase: BrowserSessionPhase = BrowserSessionPhase.IDLE,
    val sessionId: String = UUID.randomUUID().toString(),
    val relayPort: Int? = null,
    val activeProfileName: String = "",
    val region: BrowserRegion? = null,
    val snapshot: ExitSnapshot? = null,
    val statusText: String = "未启动隔离浏览器会话",
    val errorMessage: String? = null
) {
    val isReadyForWebView: Boolean
        get() = (phase == BrowserSessionPhase.RUNNING || phase == BrowserSessionPhase.TRIPPED) && relayPort != null
}

/**
 * 免 VPN 隔离浏览器会话引擎（Fail-Closed 设计）：
 * 1. 先检查系统 WebView 是否支持 `WebViewFeature.PROXY_OVERRIDE`，不支持则直接报错拒载，绝不降级直连；
 * 2. 在进程内启动独立 `LocalRelayServer`（严格 HTTPS 443 + Cloudflare DoH + 15 秒出口漂移熔断）；
 * 3. 在挂起等待 `ProxyController.setProxyOverride(...)` 生效后再放行 WebView 渲染；
 * 4. 启动前与销毁时彻底清理 Cookie / WebStorage / HTTP 认证缓存。
 */
class IsolatedBrowserEngine(
    private val context: Context,
    private val store: ProfileStore
) {
    private val _state = MutableStateFlow(BrowserSessionState())
    val state: StateFlow<BrowserSessionState> = _state.asStateFlow()

    private val sessionMutex = Mutex()
    private val handleLock = Any()

    @Volatile
    private var relay: LocalRelayServer? = null

    @Volatile
    private var monitor: ExitRouteMonitor? = null

    @Volatile
    private var stunRelay: StunUdpRelay? = null

    private val directExecutor = Executor { command -> command.run() }

    fun isProxyOverrideSupported(): Boolean =
        WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)

    fun isDocumentStartScriptSupported(): Boolean =
        WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)

    suspend fun startSession(profile: ProxyProfile) = sessionMutex.withLock {
        destroySessionLocked()

        // Fail-Closed：若系统精简版 WebView 不支持 PROXY_OVERRIDE，直接拒载防止真实 IP 直连
        if (!isProxyOverrideSupported()) {
            _state.value = BrowserSessionState(
                phase = BrowserSessionPhase.FAILED,
                activeProfileName = profile.name,
                statusText = "隔离会话启动失败",
                errorMessage = "当前设备的系统 WebView 不支持 PROXY_OVERRIDE 代理接管（已阻止直连防泄露）。请升级 Android System WebView，或改用「VPN 隧道 + 系统 Chrome」模式。"
            )
            return@withLock
        }

        _state.value = BrowserSessionState(
            phase = BrowserSessionPhase.STARTING,
            activeProfileName = profile.name,
            statusText = "正在经「${profile.name}」核验出口并建立回环防漏中转…"
        )

        var openedRelay: LocalRelayServer? = null
        var openedMonitor: ExitRouteMonitor? = null

        try {
            clearAllWebViewStorage(context)

            val credentials = withContext(Dispatchers.IO) {
                store.loadCredentials(profile.id)
            }
            val socketFactory = DefaultSocketFactory()
            val gatewayIPv4 = withContext(Dispatchers.IO) {
                socketFactory.resolveProxyGatewayIPv4(profile.host)
            }
            val target = ResolvedProxyTarget(profile, gatewayIPv4, credentials)
            val dialer = UpstreamDialer(target, socketFactory)
            val dns = SecureDnsClient(dialer)

            // 免 VPN 浏览器固定采用 BLOCK_ALL 策略，不开启 StunUdpRelay（避免浪费 UDP 控制通道与误报）
            openedMonitor = ExitRouteMonitor.openLive(dialer, dns, stunRelay = null)
            val snap = openedMonitor.currentSnapshot()

            openedRelay = LocalRelayServer(
                mode = LocalRelayMode.BrowserStrict,
                dialer = dialer,
                dns = dns,
                monitor = openedMonitor,
                stunRelay = null,
                udpMode = UdpPolicyMode.BLOCK_ALL
            )
            val port = openedRelay.start()

            // 等待 ProxyController 完成进程内 WebView 代理切换后再允许创建 WebView
            applyWebViewProxyOverride(port)

            synchronized(handleLock) {
                stunRelay = null
                monitor = openedMonitor
                relay = openedRelay
            }

            _state.value = BrowserSessionState(
                phase = BrowserSessionPhase.RUNNING,
                sessionId = UUID.randomUUID().toString(),
                relayPort = port,
                activeProfileName = profile.name,
                region = openedMonitor.region,
                snapshot = snap,
                statusText = "隔离会话运行中 · ${snap.regionSummary}",
                errorMessage = null
            )

            openedMonitor.startWatchdog(
                intervalMs = ExitRouteMonitor.RECHECK_INTERVAL_MS,
                onHeartbeat = { freshSnap ->
                    _state.update { cur ->
                        if (cur.phase == BrowserSessionPhase.RUNNING) {
                            cur.copy(
                                snapshot = freshSnap,
                                statusText = "隔离会话运行中 · ${freshSnap.regionSummary}"
                            )
                        } else {
                            cur
                        }
                    }
                },
                onTrip = { reason ->
                    handleTrip(reason)
                }
            )
        } catch (e: CancellationException) {
            withContext(NonCancellable) {
                runCatching { openedRelay?.stop() }
                runCatching { openedMonitor?.stopWatchdog() }
                runCatching { clearWebViewProxyOverride() }
            }
            throw e
        } catch (e: Throwable) {
            withContext(NonCancellable) {
                runCatching { openedRelay?.stop() }
                runCatching { openedMonitor?.stopWatchdog() }
                runCatching { clearWebViewProxyOverride() }
            }
            _state.value = BrowserSessionState(
                phase = BrowserSessionPhase.FAILED,
                activeProfileName = profile.name,
                statusText = "隔离会话启动失败",
                errorMessage = e.message ?: "无法建立隔离浏览器会话。"
            )
        }
    }

    suspend fun destroySession() = sessionMutex.withLock {
        destroySessionLocked()
    }

    /**
     * 供 `ViewModel.onCleared()` 调用的同步即时销毁入口：
     * 此时 `viewModelScope` 已取消，因此同步停止哨兵/中转/STUN，并启动独立短生命周期主线程作用域清理 WebView 代理覆写与存储后自动取消自身。
     */
    fun teardownImmediatelyOnClear() {
        stopRuntimeHandlesImmediately()
        _state.value = BrowserSessionState(
            phase = BrowserSessionPhase.IDLE,
            sessionId = UUID.randomUUID().toString(),
            statusText = "无痕隔离会话已销毁，Cookie 与缓存已彻底清空。"
        )
        val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        cleanupScope.launch {
            try {
                if (isProxyOverrideSupported()) {
                    runCatching { clearWebViewProxyOverride() }
                }
                runCatching { clearAllWebViewStorage(context) }
            } finally {
                cleanupScope.cancel()
            }
        }
    }

    private suspend fun destroySessionLocked() {
        stopRuntimeHandlesImmediately()
        if (isProxyOverrideSupported()) {
            runCatching { clearWebViewProxyOverride() }
        }
        clearAllWebViewStorage(context)
        _state.value = BrowserSessionState(
            phase = BrowserSessionPhase.IDLE,
            sessionId = UUID.randomUUID().toString(),
            statusText = "无痕隔离会话已销毁，Cookie 与缓存已彻底清空。"
        )
    }

    private fun stopRuntimeHandlesImmediately() {
        val monToStop: ExitRouteMonitor?
        val relayToStop: LocalRelayServer?
        val stunToStop: StunUdpRelay?
        synchronized(handleLock) {
            monToStop = monitor
            monitor = null
            relayToStop = relay
            relay = null
            stunToStop = stunRelay
            stunRelay = null
        }
        runCatching { monToStop?.stopWatchdog() }
        runCatching { relayToStop?.stop() }
        runCatching { stunToStop?.stop() }
    }

    private fun handleTrip(reason: String) {
        relay?.tripKillSwitch(reason)
        _state.update { cur ->
            if (cur.phase == BrowserSessionPhase.RUNNING || cur.phase == BrowserSessionPhase.STARTING) {
                cur.copy(
                    phase = BrowserSessionPhase.TRIPPED,
                    errorMessage = reason,
                    statusText = "已触发熔断：所有网页转发已切断"
                )
            } else {
                cur
            }
        }
    }

    private suspend fun applyWebViewProxyOverride(port: Int) = withContext(Dispatchers.Main) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            throw JingError.PolicyViolation("当前设备的系统 WebView 不支持 PROXY_OVERRIDE 代理接管，已阻止直连。")
        }
        val builder = ProxyConfig.Builder()
            .addProxyRule("http://127.0.0.1:$port")
            .removeImplicitRules()
        val config = builder.build()
        suspendCancellableCoroutine { cont ->
            ProxyController.getInstance().setProxyOverride(config, directExecutor) {
                if (cont.isActive) cont.resume(Unit)
            }
        }
    }

    private suspend fun clearWebViewProxyOverride() = withContext(Dispatchers.Main) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) return@withContext
        suspendCancellableCoroutine { cont ->
            ProxyController.getInstance().clearProxyOverride(directExecutor) {
                if (cont.isActive) cont.resume(Unit)
            }
        }
    }

    private suspend fun clearAllWebViewStorage(ctx: Context) = withContext(Dispatchers.Main) {
        runCatching {
            val cm = CookieManager.getInstance()
            withTimeoutOrNull(3_000L) {
                suspendCancellableCoroutine<Unit> { cont ->
                    cm.removeAllCookies {
                        if (cont.isActive) cont.resume(Unit)
                    }
                }
            }
            cm.flush()
        }
        runCatching { WebStorage.getInstance().deleteAllData() }
        runCatching { WebViewDatabase.getInstance(ctx).clearHttpAuthUsernamePassword() }
    }
}
