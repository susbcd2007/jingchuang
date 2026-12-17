package com.jingchuang.android.ui.state

import android.app.Application
import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.jingchuang.android.JingChuangApplication
import com.jingchuang.android.browser.BrowserSessionState
import com.jingchuang.android.browser.IsolatedBrowserEngine
import com.jingchuang.android.tunnel.HevTunnelBridge
import com.jingchuang.android.tunnel.InstalledAppItem
import com.jingchuang.android.tunnel.InstalledAppsRepository
import com.jingchuang.android.tunnel.JingVpnService
import com.jingchuang.android.tunnel.TunnelStateRepository
import com.jingchuang.core.audit.ExitAuditRunner
import com.jingchuang.core.audit.SelfCheckRunner
import com.jingchuang.core.model.AppSettings
import com.jingchuang.core.model.AppSplitMode
import com.jingchuang.core.model.AuditCheckItem
import com.jingchuang.core.model.ExitAuditReport
import com.jingchuang.core.model.ProxyKind
import com.jingchuang.core.model.ProxyProfile
import com.jingchuang.core.model.ResolvedProxyTarget
import com.jingchuang.core.model.SelfCheckReport
import com.jingchuang.core.model.TunnelRuntimeState
import com.jingchuang.core.model.UdpPolicyMode
import com.jingchuang.core.network.DefaultSocketFactory
import com.jingchuang.core.storage.StoredWorkspace
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

enum class JingTab(val label: String) {
    DASHBOARD("控制中心"),
    BROWSER("隔离浏览器"),
    APP_SPLIT("应用分流"),
    PROFILES("代理路线")
}

data class AuditDialogState(
    val isVisible: Boolean = false,
    val isRunning: Boolean = false,
    val title: String = "",
    val selfCheck: SelfCheckReport? = null,
    val exitAudit: ExitAuditReport? = null
)

/**
 * 净窗 Android 全局状态控制器：协调代理配置、系统 VPN 隧道、按 App 隔离、免 VPN 隔离浏览器与安全自检/核验。
 */
class AppViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as JingChuangApplication
    private val store = app.profileStore

    val browserEngine = IsolatedBrowserEngine(application.applicationContext, store)

    val tunnelState: StateFlow<TunnelRuntimeState> = TunnelStateRepository.state
    val browserState: StateFlow<BrowserSessionState> = browserEngine.state

    private val _workspace = MutableStateFlow(store.loadWorkspace())
    val workspace: StateFlow<StoredWorkspace> = _workspace.asStateFlow()

    private val _selectedTab = MutableStateFlow(JingTab.DASHBOARD)
    val selectedTab: StateFlow<JingTab> = _selectedTab.asStateFlow()

    private val _bannerNotice = MutableStateFlow<String?>(null)
    val bannerNotice: StateFlow<String?> = _bannerNotice.asStateFlow()

    private val _pendingBrowserUrl = MutableStateFlow<String?>(null)
    val pendingBrowserUrl: StateFlow<String?> = _pendingBrowserUrl.asStateFlow()

    private val _browserUrlInput = MutableStateFlow(_workspace.value.settings.defaultAuditUrl)
    val browserUrlInput: StateFlow<String> = _browserUrlInput.asStateFlow()

    fun updateBrowserUrlInput(url: String) {
        _browserUrlInput.value = url
    }

    private val _installedApps = MutableStateFlow<List<InstalledAppItem>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppItem>> = _installedApps.asStateFlow()

    private val _appsLoading = MutableStateFlow(false)
    val appsLoading: StateFlow<Boolean> = _appsLoading.asStateFlow()

    private val _auditDialog = MutableStateFlow(AuditDialogState())
    val auditDialog: StateFlow<AuditDialogState> = _auditDialog.asStateFlow()

    private val _showHelpDialog = MutableStateFlow(false)
    val showHelpDialog: StateFlow<Boolean> = _showHelpDialog.asStateFlow()

    private var pendingVpnStartProfileId: String? = null
    private val storeMutex = Mutex()
    private var installedAppsLoadedOnce = false

    val selectedProfile: ProxyProfile?
        get() {
            val ws = _workspace.value
            return ws.selectedProfileId?.let { id -> ws.profiles.firstOrNull { it.id == id } }
                ?: ws.profiles.firstOrNull()
        }

    fun selectTab(tab: JingTab) {
        _selectedTab.value = tab
        if (tab == JingTab.APP_SPLIT) {
            ensureInstalledAppsLoaded()
        }
    }

    fun dismissBanner() {
        _bannerNotice.value = null
    }

    fun setShowHelp(show: Boolean) {
        _showHelpDialog.value = show
    }

    fun dismissAuditDialog() {
        _auditDialog.value = AuditDialogState()
    }

    fun openBrowserWithUrl(url: String) {
        _pendingBrowserUrl.value = url
        _selectedTab.value = JingTab.BROWSER
    }

    fun consumePendingBrowserUrl(): String? {
        val current = _pendingBrowserUrl.value
        _pendingBrowserUrl.value = null
        return current
    }

    // MARK: - 代理路线 CRUD（Keystore 加解密与磁盘 I/O 统一下沉至 Dispatchers.IO 并串行化）

    fun upsertProfile(
        existingId: String?,
        name: String,
        kind: ProxyKind,
        host: String,
        port: Int,
        username: String,
        passwordInput: String,
        udpMode: UdpPolicyMode,
        onSuccess: () -> Unit = {},
        onError: (String) -> Unit = { _bannerNotice.value = it }
    ) {
        viewModelScope.launch {
            storeMutex.withLock {
                try {
                    val (saved, updatedWs) = withContext(Dispatchers.IO) {
                        val savedProfile = store.upsertProfile(
                            existingId = existingId,
                            name = name,
                            kind = kind,
                            host = host,
                            port = port,
                            username = username,
                            passwordInput = passwordInput,
                            udpMode = udpMode
                        )
                        savedProfile to store.loadWorkspace()
                    }
                    _workspace.value = updatedWs
                    _bannerNotice.value = "已加密保存路线「${saved.name}」。"
                    onSuccess()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    onError(e.message ?: "保存代理路线失败。")
                }
            }
        }
    }

    fun deleteProfile(id: String) {
        viewModelScope.launch {
            storeMutex.withLock {
                try {
                    val updatedWs = withContext(Dispatchers.IO) {
                        store.deleteProfile(id)
                        store.loadWorkspace()
                    }
                    _workspace.value = updatedWs
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    _bannerNotice.value = "删除代理路线失败：${e.message ?: "存储异常"}"
                }
            }
        }
    }

    fun selectProfile(id: String) {
        viewModelScope.launch {
            storeMutex.withLock {
                try {
                    val updatedWs = withContext(Dispatchers.IO) {
                        store.selectProfile(id)
                        store.loadWorkspace()
                    }
                    _workspace.value = updatedWs
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    _bannerNotice.value = "切换代理路线失败：${e.message ?: "存储异常"}"
                }
            }
        }
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        viewModelScope.launch {
            storeMutex.withLock {
                try {
                    val next = transform(_workspace.value.settings)
                    val updatedWs = withContext(Dispatchers.IO) {
                        store.updateSettings(next)
                        store.loadWorkspace()
                    }
                    _workspace.value = updatedWs
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    _bannerNotice.value = "保存设置失败：${e.message ?: "存储异常"}"
                }
            }
        }
    }

    // MARK: - 按应用分流管理（首次进入应用分流页面时按需懒加载）

    fun ensureInstalledAppsLoaded() {
        if (installedAppsLoadedOnce || _appsLoading.value) return
        refreshInstalledApps()
    }

    fun refreshInstalledApps() {
        if (_appsLoading.value) return
        viewModelScope.launch {
            _appsLoading.value = true
            try {
                _installedApps.value = InstalledAppsRepository.loadInstalledNetworkApps(app)
                installedAppsLoadedOnce = true
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                _bannerNotice.value = "读取已安装应用列表失败：${e.message ?: "系统查询受限"}"
            } finally {
                _appsLoading.value = false
            }
        }
    }

    fun setAppSplitMode(mode: AppSplitMode) {
        updateSettings { it.copy(appSplitMode = mode) }
        if (tunnelState.value.isActive) {
            _bannerNotice.value = "分流策略已更新，请重新开启 VPN 隧道使新规则生效。"
        }
    }

    fun togglePackageForCurrentMode(packageName: String) {
        updateSettings { settings ->
            when (settings.appSplitMode) {
                AppSplitMode.ALLOWLIST_APPS -> {
                    val next = if (packageName in settings.allowlistPackages) {
                        settings.allowlistPackages - packageName
                    } else {
                        settings.allowlistPackages + packageName
                    }
                    settings.copy(allowlistPackages = next)
                }
                AppSplitMode.DISALLOWLIST_APPS -> {
                    val next = if (packageName in settings.disallowlistPackages) {
                        settings.disallowlistPackages - packageName
                    } else {
                        settings.disallowlistPackages + packageName
                    }
                    settings.copy(disallowlistPackages = next)
                }
                AppSplitMode.GLOBAL -> settings
            }
        }
    }

    fun selectRecommendedAppsForAllowlist() {
        val installed = _installedApps.value
            .filter { it.isRecommendedTarget }
            .map { it.packageName }
        updateSettings {
            it.copy(
                appSplitMode = AppSplitMode.ALLOWLIST_APPS,
                allowlistPackages = (it.allowlistPackages + installed).distinct()
            )
        }
        _bannerNotice.value = if (installed.isEmpty()) {
            "本机未检测到预置的常见海外浏览器或 AI 应用，可从下方列表手动勾选。"
        } else {
            "已自动勾选 ${installed.size} 个常见浏览器与 AI 客户端。"
        }
    }

    fun clearSelectedAppsForCurrentMode() {
        updateSettings { settings ->
            when (settings.appSplitMode) {
                AppSplitMode.ALLOWLIST_APPS -> settings.copy(allowlistPackages = emptyList())
                AppSplitMode.DISALLOWLIST_APPS -> settings.copy(disallowlistPackages = emptyList())
                AppSplitMode.GLOBAL -> settings
            }
        }
    }

    // MARK: - VPN 隧道控制

    /**
     * 尝试启动 VPN 隧道；若尚未授予系统 VPN 权限，则返回系统授权 Intent 交由 Activity 拉起弹窗。
     */
    fun prepareAndStartTunnel(profile: ProxyProfile? = selectedProfile): Intent? {
        val target = profile
        if (target == null) {
            _selectedTab.value = JingTab.PROFILES
            _bannerNotice.value = "请先添加至少一条住宅 SOCKS5 或代理路线。"
            return null
        }
        val settings = _workspace.value.settings
        if (settings.appSplitMode == AppSplitMode.ALLOWLIST_APPS && settings.allowlistPackages.isEmpty()) {
            _selectedTab.value = JingTab.APP_SPLIT
            _bannerNotice.value = "当前为「仅隔离指定应用」模式，请先至少勾选 1 个需要保护的应用。"
            return null
        }
        val consentIntent = VpnService.prepare(app)
        if (consentIntent != null) {
            pendingVpnStartProfileId = target.id
            return consentIntent
        }
        startTunnelService(target.id)
        return null
    }

    fun onVpnPermissionResult(granted: Boolean) {
        val profileId = pendingVpnStartProfileId
        pendingVpnStartProfileId = null
        if (granted) {
            startTunnelService(profileId)
        } else {
            _bannerNotice.value = "未授予系统 VPN 权限，防泄露隧道未启动。"
        }
    }

    private fun startTunnelService(profileId: String?) {
        val intent = JingVpnService.startIntent(app, profileId)
        ContextCompat.startForegroundService(app, intent)
    }

    fun stopTunnel() {
        val intent = JingVpnService.stopIntent(app)
        app.startService(intent)
    }

    fun forceRecheckTunnel() {
        val intent = JingVpnService.recheckIntent(app)
        app.startService(intent)
    }

    fun createSystemVpnSettingsIntent(): Intent =
        Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    // MARK: - 隔离浏览器控制

    fun startBrowserSession() {
        val target = selectedProfile
        if (target == null) {
            _selectedTab.value = JingTab.PROFILES
            _bannerNotice.value = "请先在「代理路线」中添加代理后再启动隔离浏览器。"
            return
        }
        viewModelScope.launch {
            browserEngine.startSession(target)
        }
    }

    fun destroyBrowserSession() {
        viewModelScope.launch {
            browserEngine.destroySession()
        }
    }

    // MARK: - 本机自检与出口实机核验

    fun runSelfCheck() {
        viewModelScope.launch {
            _auditDialog.value = AuditDialogState(isVisible = true, isRunning = true, title = "本机离线安全自检")
            val report = withContext(Dispatchers.IO) {
                val nativeOk = HevTunnelBridge.isNativeAvailable()
                val proxyOverrideOk = browserEngine.isProxyOverrideSupported()
                val docStartOk = browserEngine.isDocumentStartScriptSupported()
                val platformChecks = listOf(
                    AuditCheckItem(
                        id = "hev_jni",
                        title = "hev-socks5-tunnel 原生 TUN 内核",
                        passed = nativeOk,
                        detail = if (nativeOk) {
                            "已成功加载原生 libhev-socks5-tunnel.so（与净窗 iOS 同源低内存协议栈）。"
                        } else {
                            "未能加载 libhev-socks5-tunnel.so，请检查 APK 架构是否匹配当前手机。"
                        }
                    ),
                    AuditCheckItem(
                        id = "webview_proxy",
                        title = "免 VPN 隔离浏览器（WebView PROXY_OVERRIDE）",
                        passed = proxyOverrideOk,
                        detail = if (proxyOverrideOk) {
                            "系统 Chromium WebView 支持独占代理接管" + if (docStartOk) "与文档最早期脚本注入。" else "（将采用加载早期脚本回退注入）。"
                        } else {
                            "当前系统 WebView 不支持 PROXY_OVERRIDE，免 VPN 浏览器将执行 Fail-Closed 拒载防漏；请使用系统 VPN 隧道模式。"
                        }
                    )
                )
                SelfCheckRunner.run(app.credentialStore, extraPlatformChecks = platformChecks)
            }
            _auditDialog.value = AuditDialogState(
                isVisible = true,
                isRunning = false,
                title = "本机离线安全自检",
                selfCheck = report
            )
        }
    }

    fun runExitAudit(webRtcProbeResult: String? = null) {
        val profile = selectedProfile
        if (profile == null) {
            _bannerNotice.value = "请先添加并选择一条代理路线再运行出口核验。"
            return
        }
        viewModelScope.launch {
            _auditDialog.value = AuditDialogState(
                isVisible = true,
                isRunning = true,
                title = "出口一致性核验 · ${profile.name}"
            )
            val report = withContext(Dispatchers.IO) {
                try {
                    val creds = store.loadCredentials(profile.id)
                    val sf = DefaultSocketFactory()
                    val ip = sf.resolveProxyGatewayIPv4(profile.host)
                    val target = ResolvedProxyTarget(profile, ip, creds)
                    ExitAuditRunner.runLiveAudit(target, sf, webRtcProbeResult)
                } catch (e: Throwable) {
                    ExitAuditReport(
                        profileName = profile.name,
                        snapshot = null,
                        items = listOf(
                            AuditCheckItem(
                                id = "prep_failed",
                                title = "代理路线准备失败",
                                passed = false,
                                detail = e.message ?: "无法读取代理配置或解析网关地址。"
                            )
                        ),
                        summaryTitle = "出口核验未通过",
                        summaryDetail = e.message ?: "无法开始出口核验。",
                        hasWarning = true
                    )
                }
            }
            _auditDialog.value = AuditDialogState(
                isVisible = true,
                isRunning = false,
                title = "出口一致性核验 · ${profile.name}",
                exitAudit = report
            )
        }
    }

    override fun onCleared() {
        super.onCleared()
        // viewModelScope 在 onCleared() 执行时已取消，须同步停止本地中转/哨兵并在独立主线程短作用域清理 WebView 代理与存储
        browserEngine.teardownImmediatelyOnClear()
    }
}
