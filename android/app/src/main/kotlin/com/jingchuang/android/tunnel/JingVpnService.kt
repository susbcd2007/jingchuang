package com.jingchuang.android.tunnel

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.jingchuang.android.JingChuangApplication
import com.jingchuang.android.MainActivity
import com.jingchuang.android.R
import com.jingchuang.core.model.AppSplitMode
import com.jingchuang.core.model.JingError
import com.jingchuang.core.model.ProxyProfile
import com.jingchuang.core.model.ResolvedProxyTarget
import com.jingchuang.core.model.TrafficStats
import com.jingchuang.core.model.TunnelPhase
import com.jingchuang.core.model.TunnelRuntimeState
import com.jingchuang.core.model.UdpPolicyMode
import com.jingchuang.core.network.DefaultSocketFactory
import com.jingchuang.core.network.ExitRouteMonitor
import com.jingchuang.core.network.LocalRelayMode
import com.jingchuang.core.network.LocalRelayServer
import com.jingchuang.core.network.ProtectedSocketFactory
import com.jingchuang.core.network.SecureDnsClient
import com.jingchuang.core.network.StunUdpRelay
import com.jingchuang.core.network.UpstreamDialer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * 净窗 Android 系统级防泄露 VPN 隧道服务（`VpnService` + `hev-socks5-tunnel` 2.21.0 + `jing-core`）：
 * 1. 启动前锁定当前活跃物理网卡（Wi-Fi / 蜂窝 / 以太网），经 `VpnService.protect()` + `Network.bindSocket()` 直连代理；
 * 2. 强制完成 IP123 + Cloudflare + （可选）STUN 公网 UDP 三方一致基线核验；
 * 3. 下发 TUN 路由（捕获全部 IPv4/IPv6 + 重定向系统 DNS 至 `10.8.0.53`），按设置支持全机 / 仅隔离指定应用 / 排除指定应用；
 * 4. 运行期间监控物理网口切换与每 15 秒出口巡检，任何切网、断链或出口漂移立即触发严格黑洞熔断（保持 TUN 占位但切断全部转发，绝不回退本机网络）。
 */
class JingVpnService : VpnService() {

    private data class PhysicalNetworkBaseline(
        val network: Network,
        val handle: Long,
        val label: String,
        val interfaceName: String?,
        val ipv4Addresses: Set<String>,
        val isMetered: Boolean,
        val initialPhysicalHandles: Set<Long>
    )

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val sessionGeneration = AtomicLong(0L)
    private val stopping = AtomicBoolean(false)
    private val blackholed = AtomicBoolean(false)

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var localRelay: LocalRelayServer? = null

    @Volatile
    private var monitor: ExitRouteMonitor? = null

    @Volatile
    private var stunRelay: StunUdpRelay? = null

    @Volatile
    private var configFile: File? = null

    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var statsJob: Job? = null

    private val store by lazy { (application as JingChuangApplication).profileStore }

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        val restartMode = if (isAlwaysOnStart(intent)) START_STICKY else START_NOT_STICKY
        when (action) {
            ACTION_STOP -> {
                serviceScope.launch { stopTunnelCleanly() }
                return START_NOT_STICKY
            }
            ACTION_FORCE_RECHECK -> {
                serviceScope.launch { performManualRecheck() }
                return restartMode
            }
            ACTION_START, SERVICE_INTERFACE, null -> {
                // 若通过 startForegroundService 重入（即使正处于 CONNECTING），也必须先调用 promoteToForeground() 避免 ForegroundServiceDidNotStartInTimeException
                promoteToForeground(
                    title = "净窗 · 正在核验住宅出口",
                    text = "正在完成三方出口一致性核验，请稍候…",
                    isAlert = false
                )
                if (TunnelStateRepository.state.value.phase == TunnelPhase.CONNECTING) {
                    return restartMode
                }
                val requestedProfileId = intent?.getStringExtra(EXTRA_PROFILE_ID)
                serviceScope.launch { startTunnelInternal(requestedProfileId) }
                return restartMode
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        // 不提前调用 super.onRevoke()（其会立刻触发 stopSelf 抢占清理），交由 stopTunnelCleanly() 完成资源与状态收尾后再 stopSelf()
        serviceScope.launch { stopTunnelCleanly() }
    }

    override fun onDestroy() {
        stopping.set(true)
        sessionGeneration.incrementAndGet()
        statsJob?.cancel()
        statsJob = null
        unregisterPhysicalNetworkMonitor()

        val monToStop = monitor.also { monitor = null }
        val relayToStop = localRelay.also { localRelay = null }
        val stunToStop = stunRelay.also { stunRelay = null }
        val tunToClose = tunInterface.also { tunInterface = null }
        val cfgToDelete = configFile.also { configFile = null }
        val hadActiveResources = monToStop != null ||
            relayToStop != null ||
            stunToStop != null ||
            tunToClose != null ||
            HevTunnelBridge.isRunning()

        val currentPhase = TunnelStateRepository.state.value.phase
        val idleSnapshot = if (currentPhase != TunnelPhase.IDLE && currentPhase != TunnelPhase.FAILED) {
            val idle = TunnelRuntimeState(
                phase = TunnelPhase.IDLE,
                statusMessage = "隧道已停止，未残留代理规则。",
                faultReason = null,
                stats = TrafficStats(),
                updatedAtEpochMs = System.currentTimeMillis()
            )
            TunnelStateRepository.update(idle)
            idle
        } else {
            null
        }

        serviceScope.cancel()
        if (hadActiveResources || idleSnapshot != null) {
            // 在独立后台线程顺序执行 HevTunnelBridge.stop() (pthread_join) 与资源释放，避免在主线程 onDestroy() 阻塞引发 ANR
            Thread({
                runCatching { monToStop?.stopWatchdog() }
                runCatching { HevTunnelBridge.stop() }
                runCatching { tunToClose?.close() }
                runCatching { relayToStop?.stop() }
                runCatching { stunToStop?.stop() }
                runCatching { cfgToDelete?.delete() }
                if (idleSnapshot != null) {
                    runCatching { store.saveRuntimeState(idleSnapshot) }
                }
            }, "jing-vpn-teardown").start()
        } else {
            runCatching { cfgToDelete?.delete() }
        }
        super.onDestroy()
    }

    private fun isAlwaysOnStart(intent: Intent?): Boolean {
        val alwaysOnApi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            runCatching { isAlwaysOn }.getOrDefault(false)
        return alwaysOnApi || intent?.action == SERVICE_INTERFACE
    }

    // MARK: - 核心启动编排

    private suspend fun startTunnelInternal(requestedProfileId: String?) = lifecycleMutex.withLock {
        val gen = sessionGeneration.incrementAndGet()
        stopping.set(false)
        blackholed.set(false)
        val startupFault = AtomicReference<String?>(null)
        teardownResourcesLocked()

        val ws = store.loadWorkspace()
        val profile = requestedProfileId?.let { id -> ws.profiles.firstOrNull { it.id == id } }
            ?: store.loadSelectedProfile()
        if (profile == null) {
            failStart("未找到可用的代理路线，请先在「代理路线」中添加住宅 SOCKS5 专线。")
            return@withLock
        }

        val settings = ws.settings
        val splitMode = settings.appSplitMode
        val validatedSplitPackages = resolveValidatedSplitPackages(splitMode, settings.allowlistPackages, settings.disallowlistPackages)
        if (splitMode == AppSplitMode.ALLOWLIST_APPS && validatedSplitPackages.isEmpty()) {
            failStart("当前处于「仅隔离指定应用」模式，请先在「应用分流」中至少勾选 1 个已安装应用。")
            return@withLock
        }

        val baseline = capturePhysicalBaseline()
        if (baseline == null) {
            failStart("未检测到可用的物理网络连接（Wi-Fi / 蜂窝 / 以太网），已阻止启动。")
            return@withLock
        }

        val credentials = try {
            store.loadCredentials(profile.id)
        } catch (e: Throwable) {
            failStart(e.message ?: "无法读取加密代理凭据，请重新填写密码。")
            return@withLock
        }

        publishState(
            TunnelRuntimeState(
                phase = TunnelPhase.CONNECTING,
                profileId = profile.id,
                profileName = profile.name,
                proxyKind = profile.kind,
                udpMode = profile.effectiveUdpMode,
                appSplitMode = splitMode,
                isolatedAppCount = validatedSplitPackages.size,
                physicalNetworkLabel = baseline.label,
                statusMessage = "正在通过「${baseline.label}」核验三方出口一致性…",
                faultReason = null
            )
        )

        var openedStun: StunUdpRelay? = null
        var openedRelay: LocalRelayServer? = null
        var openedMonitor: ExitRouteMonitor? = null
        var openedTun: ParcelFileDescriptor? = null
        var writtenYamlFile: File? = null

        try {
            if (!HevTunnelBridge.isNativeAvailable()) {
                throw JingError.GatewayBroken("底层 hev-socks5-tunnel 原生内核加载失败，请确认 APK 包含当前设备 CPU 架构。")
            }

            // 1. 绑定物理网口 + VpnService.protect()，彻底杜绝路由自环
            val socketFactory = VpnProtectedSocketFactory(this, baseline.network)
            val gatewayIPv4 = socketFactory.resolveProxyGatewayIPv4(profile.host)
            val target = ResolvedProxyTarget(profile, gatewayIPv4, credentials)
            val dialer = UpstreamDialer(target, socketFactory)
            val dns = SecureDnsClient(dialer)

            // 2. 若开启受控住宅 STUN UDP，预先建立 RFC 1928 UDP ASSOCIATE
            if (profile.effectiveUdpMode == UdpPolicyMode.RESIDENTIAL_STUN) {
                openedStun = StunUdpRelay.start(dialer) { reason ->
                    startupFault.compareAndSet(null, reason)
                    serviceScope.launch { enterBlackholeKillSwitch(reason, expectedGen = gen) }
                }
            }

            // 3. 启动前强制三方一致基线校验（IP123 == Cloudflare == STUN UDP），并在 Doze 唤醒复检时校验物理网卡未变更
            openedMonitor = ExitRouteMonitor.openLive(
                dialer = dialer,
                dns = dns,
                stunRelay = openedStun,
                preRefreshCheck = { verifyPhysicalBaselineStillIntact(baseline) }
            )
            val baselineSnapshot = openedMonitor.currentSnapshot()

            // 4. 生成本次会话专属随机本机回环凭据（纯 ASCII），防止同机排除应用劫持 127.0.0.1 代理端口
            val (localUser, localPass) = generateLocalSocksCredentials()
            openedRelay = LocalRelayServer(
                mode = LocalRelayMode.PacketTunnel(
                    virtualDnsIP = HevConfigBuilder.VIRTUAL_DNS_IP,
                    authUsername = localUser,
                    authPassword = localPass
                ),
                dialer = dialer,
                dns = dns,
                monitor = openedMonitor,
                stunRelay = openedStun,
                udpMode = profile.effectiveUdpMode
            )
            val localPort = openedRelay.start()

            // 若建 TUN 前已发生 STUN 故障或会话被取消/替换，直接中止启动
            if (stopping.get() || sessionGeneration.get() != gen) {
                throw CancellationException("隧道启动已被取消或替换。")
            }
            startupFault.get()?.let { fault ->
                throw JingError.GatewayBroken(fault)
            }

            // 5. 构建并建立 Android TUN 接口（含 IPv6 捕获、虚拟 DNS 与按 App 精准分流）
            openedTun = buildAndEstablishTun(
                profile = profile,
                baseline = baseline,
                splitMode = splitMode,
                splitPackages = validatedSplitPackages
            ) ?: throw JingError.GatewayBroken("系统未授权建立 VPN 隧道，请重新点击开启并允许系统 VPN 权限。")

            // 6. 写入纯 ASCII 配置文件（0600 仅宿主可读）并启动 hev-socks5-tunnel 原生协议栈
            val yamlFile = File(cacheDir, "hev-tunnel.yml")
            yamlFile.writeText(
                HevConfigBuilder.buildYaml(localPort, socksUsername = localUser, socksPassword = localPass),
                Charsets.US_ASCII
            )
            runCatching {
                yamlFile.setReadable(false, false)
                yamlFile.setReadable(true, true)
                yamlFile.setWritable(false, false)
                yamlFile.setWritable(true, true)
            }
            writtenYamlFile = yamlFile
            configFile = yamlFile

            val started = withContext(Dispatchers.IO) {
                HevTunnelBridge.start(yamlFile.absolutePath, openedTun.fd)
            }
            if (!started) {
                throw JingError.GatewayBroken("hev-socks5-tunnel 原生引擎启动返回失败。")
            }

            stunRelay = openedStun
            monitor = openedMonitor
            localRelay = openedRelay
            tunInterface = openedTun

            // 7. 注册物理网络切换监听（切网/断网/IP 变更立即黑洞熔断）
            registerPhysicalNetworkMonitor(baseline, gen)

            // 8. 启动 15 秒出口巡检哨兵
            openedMonitor.startWatchdog(
                intervalMs = ExitRouteMonitor.RECHECK_INTERVAL_MS,
                onHeartbeat = { freshSnap ->
                    if (!blackholed.get() && !stopping.get() && sessionGeneration.get() == gen) {
                        mutateState(persist = true) { s ->
                            if (s.phase == TunnelPhase.CONNECTED) {
                                s.copy(
                                    snapshot = freshSnap,
                                    statusMessage = "出口核验一致：${freshSnap.regionSummary}"
                                )
                            } else {
                                s
                            }
                        }
                    }
                },
                onTrip = { reason ->
                    serviceScope.launch { enterBlackholeKillSwitch(reason, expectedGen = gen) }
                }
            )

            // 最终发布 CONNECTED 前再次核验会话代次与启动期故障，防止竞态覆盖 IDLE 或悄悄跳过黑洞熔断
            if (stopping.get() || sessionGeneration.get() != gen) {
                teardownResourcesLocked()
                return@withLock
            }
            val earlyFault = startupFault.get()
            if (earlyFault != null || blackholed.get()) {
                enterBlackholeKillSwitchLocked(earlyFault ?: "启动阶段检测到通道故障，已触发严格黑洞熔断。")
                return@withLock
            }

            val splitLabel = when (splitMode) {
                AppSplitMode.GLOBAL -> "全机保护"
                AppSplitMode.ALLOWLIST_APPS -> "仅隔离 ${validatedSplitPackages.size} 个应用"
                AppSplitMode.DISALLOWLIST_APPS -> "全局保护（排除 ${validatedSplitPackages.size} 个）"
            }

            publishState(
                TunnelRuntimeState(
                    phase = TunnelPhase.CONNECTED,
                    profileId = profile.id,
                    profileName = profile.name,
                    proxyKind = profile.kind,
                    udpMode = profile.effectiveUdpMode,
                    appSplitMode = splitMode,
                    isolatedAppCount = validatedSplitPackages.size,
                    physicalNetworkLabel = baseline.label,
                    snapshot = baselineSnapshot,
                    stats = openedRelay.currentTrafficStats(),
                    statusMessage = "$splitLabel · ${baselineSnapshot.regionSummary}",
                    faultReason = null
                )
            )
            promoteToForeground(
                title = "净窗防护运行中 · ${baselineSnapshot.cloudflareColo}",
                text = "$splitLabel · ${baselineSnapshot.regionSummary}",
                isAlert = false
            )
            startStatsAndHealthLoop(gen)
        } catch (e: CancellationException) {
            runCatching { HevTunnelBridge.stop() }
            runCatching { openedTun?.close() }
            runCatching { openedRelay?.stop() }
            runCatching { openedMonitor?.stopWatchdog() }
            runCatching { openedStun?.stop() }
            runCatching { writtenYamlFile?.delete() }
            throw e
        } catch (e: Throwable) {
            runCatching { HevTunnelBridge.stop() }
            runCatching { openedTun?.close() }
            runCatching { openedRelay?.stop() }
            runCatching { openedMonitor?.stopWatchdog() }
            runCatching { openedStun?.stop() }
            runCatching { writtenYamlFile?.delete() }
            if (!stopping.get() && sessionGeneration.get() == gen) {
                failStart(e.message ?: "隧道启动失败。")
            }
        }
    }

    /**
     * 严格黑洞熔断（Kill Switch）：
     * 在 `lifecycleMutex` 下串行核对会话代次，故意保持 `tunInterface` 占位不退出 VPN，
     * 同时立即切断所有上游连接与新转发请求，确保受保护流量绝不回退到手机 Wi-Fi 或 5G 真实网络。
     */
    private suspend fun enterBlackholeKillSwitch(reason: String, expectedGen: Long) = lifecycleMutex.withLock {
        if (stopping.get() || sessionGeneration.get() != expectedGen) return@withLock
        enterBlackholeKillSwitchLocked(reason)
    }

    private fun enterBlackholeKillSwitchLocked(reason: String) {
        if (stopping.get() || !blackholed.compareAndSet(false, true)) return
        unregisterPhysicalNetworkMonitor()
        monitor?.stopWatchdog()
        localRelay?.tripKillSwitch(reason)
        stunRelay?.stop()

        mutateState(persist = true) { s ->
            s.copy(
                phase = TunnelPhase.TRIPPED,
                faultReason = reason,
                statusMessage = "已触发严格黑洞熔断（流量已拦截，绝不回退本机网络）。请确认后手动关闭或重连。"
            )
        }
        promoteToForeground(
            title = "净窗已触发黑洞熔断（流量已锁死）",
            text = reason,
            isAlert = true
        )
        postKillSwitchAlertNotification(reason)
    }

    private suspend fun performManualRecheck() {
        val gen = sessionGeneration.get()
        if (stopping.get() || blackholed.get()) return
        val activeMon = monitor ?: return
        try {
            activeMon.refresh()
            if (stopping.get() || blackholed.get() || sessionGeneration.get() != gen) return
            val freshSnap = activeMon.currentSnapshot()
            mutateState(persist = true) { s ->
                if (s.phase == TunnelPhase.CONNECTED) {
                    s.copy(
                        snapshot = freshSnap,
                        statusMessage = "人工复核通过：${freshSnap.regionSummary}"
                    )
                } else {
                    s
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            enterBlackholeKillSwitch(e.message ?: "人工复核未通过，已触发黑洞熔断。", expectedGen = gen)
        }
    }

    private suspend fun stopTunnelCleanly() = lifecycleMutex.withLock {
        stopping.set(true)
        sessionGeneration.incrementAndGet()
        mutateState(persist = true) { s -> s.copy(phase = TunnelPhase.STOPPING, statusMessage = "正在安全撤销隧道规则…") }
        teardownResourcesLocked()
        publishState(
            TunnelRuntimeState(
                phase = TunnelPhase.IDLE,
                statusMessage = "隧道已安全关闭，未残留代理规则。",
                faultReason = null,
                stats = TrafficStats()
            )
        )
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private suspend fun failStart(reason: String) {
        unregisterPhysicalNetworkMonitor()
        publishState(
            TunnelRuntimeState(
                phase = TunnelPhase.FAILED,
                statusMessage = "隧道未能启动",
                faultReason = reason
            )
        )
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private suspend fun teardownResourcesLocked() {
        statsJob?.cancel()
        statsJob = null
        unregisterPhysicalNetworkMonitor()
        monitor?.stopWatchdog()
        monitor = null
        // 须先停止 hev-socks5-tunnel 并等待其 pthread 退出，再关闭 TUN fd
        withContext(Dispatchers.IO) {
            HevTunnelBridge.stop()
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        runCatching { localRelay?.stop() }
        localRelay = null
        runCatching { stunRelay?.stop() }
        stunRelay = null
        runCatching { configFile?.delete() }
        configFile = null
    }

    // MARK: - TUN 路由与分应用隔离构建

    private fun buildAndEstablishTun(
        profile: ProxyProfile,
        baseline: PhysicalNetworkBaseline,
        splitMode: AppSplitMode,
        splitPackages: List<String>
    ): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("净窗 · ${profile.name}")
            .setMtu(HevConfigBuilder.TUNNEL_MTU)
            .addAddress(HevConfigBuilder.TUNNEL_IPV4, 24)
            .addRoute("0.0.0.0", 0)
            // 捕获全部 IPv6 流量至 TUN，在 LocalRelayServer 统一拒收 ATYP=4，封堵双栈直连旁路
            .addAddress(HevConfigBuilder.TUNNEL_IPV6, 64)
            .addRoute("::", 0)
            // 强制系统 DNS 指向虚拟地址 10.8.0.53，由 LocalRelayServer 经 Cloudflare DoH 解析
            .addDnsServer(HevConfigBuilder.VIRTUAL_DNS_IP)
            .setUnderlyingNetworks(arrayOf(baseline.network))
            .setMetered(baseline.isMetered)

        when (splitMode) {
            AppSplitMode.GLOBAL -> {
                // 排除净窗自身（配合 VpnService.protect 双重防环路）
                runCatching { builder.addDisallowedApplication(packageName) }
            }
            AppSplitMode.ALLOWLIST_APPS -> {
                for (pkg in splitPackages) {
                    if (pkg != packageName) {
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            }
            AppSplitMode.DISALLOWLIST_APPS -> {
                runCatching { builder.addDisallowedApplication(packageName) }
                for (pkg in splitPackages) {
                    if (pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }
        }
        return builder.establish()
    }

    private fun resolveValidatedSplitPackages(
        mode: AppSplitMode,
        allowlist: List<String>,
        disallowlist: List<String>
    ): List<String> {
        val raw = when (mode) {
            AppSplitMode.GLOBAL -> return emptyList()
            AppSplitMode.ALLOWLIST_APPS -> allowlist
            AppSplitMode.DISALLOWLIST_APPS -> disallowlist
        }
        val pm = packageManager
        return raw.distinct().filter { pkg ->
            pkg != packageName && runCatching {
                pm.getPackageInfo(pkg, 0)
                true
            }.getOrDefault(false)
        }
    }

    // MARK: - 物理网口锁定与切网熔断监听

    @Suppress("DEPRECATION")
    private fun capturePhysicalBaseline(): PhysicalNetworkBaseline? {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null
        // 隧道启动前一次性读取当前全部物理网口快照，用于区分已有双网与运行期新增切网
        val allPhysical = cm.allNetworks.filter { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@filter false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
        if (allPhysical.isEmpty()) return null

        val active = cm.activeNetwork
        val chosen = if (active != null && allPhysical.any { it.networkHandle == active.networkHandle }) {
            active
        } else {
            allPhysical.firstOrNull { net ->
                cm.getNetworkCapabilities(net)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            } ?: allPhysical.first()
        }

        val caps = cm.getNetworkCapabilities(chosen) ?: return null
        val lp = cm.getLinkProperties(chosen)
        val label = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "以太网"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "蜂窝数据"
            else -> "物理网络"
        }
        val ipv4Set = extractIPv4Set(lp)
        val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        return PhysicalNetworkBaseline(
            network = chosen,
            handle = chosen.networkHandle,
            label = label,
            interfaceName = lp?.interfaceName,
            ipv4Addresses = ipv4Set,
            isMetered = isMetered,
            initialPhysicalHandles = allPhysical.map { it.networkHandle }.toSet()
        )
    }

    private fun verifyPhysicalBaselineStillIntact(baseline: PhysicalNetworkBaseline) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: throw JingError.ExitUnavailable("无法读取系统网络服务，已触发黑洞熔断。")
        val caps = cm.getNetworkCapabilities(baseline.network)
            ?: throw JingError.ExitUnavailable("锁定的物理网络（${baseline.label}）已失效，已触发黑洞熔断。")
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        ) {
            throw JingError.ExitUnavailable("锁定的物理网络能力已变化，已触发黑洞熔断。")
        }
        val lp = cm.getLinkProperties(baseline.network)
            ?: throw JingError.ExitUnavailable("锁定的物理网卡属性丢失，已触发黑洞熔断。")
        val curIface = lp.interfaceName
        val curIpv4 = extractIPv4Set(lp)
        if ((baseline.interfaceName != null && curIface != baseline.interfaceName) ||
            (baseline.ipv4Addresses.isNotEmpty() && curIpv4 != baseline.ipv4Addresses)
        ) {
            throw JingError.ExitUnavailable("检测到锁定的物理网卡接口或 IPv4 地址已变更，已触发黑洞熔断。")
        }
    }

    private fun generateLocalSocksCredentials(): Pair<String, String> {
        val rng = SecureRandom()
        fun randomHex(byteCount: Int): String {
            val raw = ByteArray(byteCount)
            rng.nextBytes(raw)
            val sb = StringBuilder(byteCount * 2)
            for (b in raw) {
                val v = b.toInt() and 0xFF
                sb.append("0123456789abcdef"[v ushr 4])
                sb.append("0123456789abcdef"[v and 0x0F])
            }
            return sb.toString()
        }
        return "jc_${randomHex(8)}" to randomHex(24)
    }

    private fun registerPhysicalNetworkMonitor(baseline: PhysicalNetworkBaseline, gen: Long) {
        unregisterPhysicalNetworkMonitor()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                if (network.networkHandle == baseline.handle) {
                    serviceScope.launch {
                        enterBlackholeKillSwitch(
                            "锁定的物理网络（${baseline.label}）已断开，已触发严格黑洞熔断保护。",
                            expectedGen = gen
                        )
                    }
                }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                if (network.networkHandle != baseline.handle) return
                val newIface = linkProperties.interfaceName
                val newIpv4 = extractIPv4Set(linkProperties)
                if ((baseline.interfaceName != null && newIface != baseline.interfaceName) ||
                    (baseline.ipv4Addresses.isNotEmpty() && newIpv4 != baseline.ipv4Addresses)
                ) {
                    serviceScope.launch {
                        enterBlackholeKillSwitch(
                            "物理网卡接口或 IPv4 地址发生变更，已触发严格黑洞熔断保护。",
                            expectedGen = gen
                        )
                    }
                }
            }

            override fun onAvailable(network: Network) {
                if (network.networkHandle in baseline.initialPhysicalHandles) return
                val caps = cm.getNetworkCapabilities(network) ?: return
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
                // 运行期新接入 Wi-Fi 或以太网会导致系统路由优先级漂移，直接熔断防止绕行
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                ) {
                    serviceScope.launch {
                        enterBlackholeKillSwitch(
                            "检测到新物理网络接入（发生切网），已触发严格黑洞熔断保护。",
                            expectedGen = gen
                        )
                    }
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(request, cb)
            networkCallback = cb
        }
    }

    private fun unregisterPhysicalNetworkMonitor() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun extractIPv4Set(lp: LinkProperties?): Set<String> {
        if (lp == null) return emptySet()
        return lp.linkAddresses.mapNotNull { la ->
            (la.address as? Inet4Address)?.hostAddress
        }.toSet()
    }

    private fun startStatsAndHealthLoop(gen: Long) {
        statsJob?.cancel()
        statsJob = serviceScope.launch {
            while (isActive && !stopping.get() && sessionGeneration.get() == gen) {
                delay(2_000L)
                if (stopping.get() || sessionGeneration.get() != gen) break
                if (!blackholed.get() && !HevTunnelBridge.isRunning()) {
                    enterBlackholeKillSwitch(
                        "底层 hev-socks5-tunnel 协议栈意外退出，已切入严格黑洞熔断保护。",
                        expectedGen = gen
                    )
                    continue
                }
                val relayStats = localRelay?.currentTrafficStats() ?: TrafficStats()
                val tunStats = HevTunnelBridge.getStats()
                val combined = TrafficStats(
                    upBytes = maxOf(relayStats.upBytes, tunStats.txBytes),
                    downBytes = maxOf(relayStats.downBytes, tunStats.rxBytes),
                    upPackets = tunStats.txPackets,
                    downPackets = tunStats.rxPackets,
                    activeConnections = relayStats.activeConnections,
                    blockedUdpCount = relayStats.blockedUdpCount,
                    dohQueryCount = relayStats.dohQueryCount,
                    stunVerifiedReplies = relayStats.stunVerifiedReplies
                )
                // 每 2 秒统计心跳仅刷新内存 StateFlow，不写盘（避免持续闪存 I/O 磨损）
                mutateState(persist = false) { s ->
                    if (s.phase == TunnelPhase.CONNECTED || s.phase == TunnelPhase.TRIPPED) {
                        s.copy(stats = combined)
                    } else {
                        s
                    }
                }
            }
        }
    }

    // MARK: - 前台通知与黑洞熔断告警通知

    private fun ensureNotificationChannels() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val statusChannel = NotificationChannel(
            CHANNEL_STATUS,
            "净窗隧道运行状态",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "显示防泄露住宅隧道的实时状态与快捷停止按钮"
            setShowBadge(false)
        }
        val alertChannel = NotificationChannel(
            CHANNEL_ALERT,
            "黑洞熔断安全告警",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "发生出口漂移、切网或代理中断触发黑洞熔断时的紧急告警"
        }
        nm.createNotificationChannel(statusChannel)
        nm.createNotificationChannel(alertChannel)
    }

    private fun promoteToForeground(title: String, text: String, isAlert: Boolean) {
        val notification = buildForegroundNotification(title, text, isAlert)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Throwable) {
            // Android 12+ 后台限制触发 ForegroundServiceStartNotAllowedException 或其他前台启动异常时安全降级发通知，避免崩溃
            val isFgsDenied = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                e is ForegroundServiceStartNotAllowedException
            if (isFgsDenied || e is SecurityException || e is IllegalStateException) {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                runCatching { nm?.notify(NOTIFICATION_ID, notification) }
            }
        }
    }

    private fun buildForegroundNotification(title: String, text: String, isAlert: Boolean): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            100,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            101,
            Intent(this, JingVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, if (isAlert) CHANNEL_ALERT else CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_shield_notify)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setOngoing(true)
            .setOnlyAlertOnce(!isAlert)
            .setContentIntent(openIntent)
            .addAction(0, if (isAlert) "关闭隧道恢复网络" else "停止隧道", stopIntent)
            .build()
    }

    private fun postKillSwitchAlertNotification(reason: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val openIntent = PendingIntent.getActivity(
            this,
            200,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setSmallIcon(R.drawable.ic_shield_notify)
            .setContentTitle("净窗已触发黑洞熔断")
            .setContentText("$reason 流量已被拦截保护，绝不回退本机网络。")
            .setStyle(NotificationCompat.BigTextStyle().bigText("$reason 流量已被拦截保护，绝不回退本机网络。请打开净窗检查路线后手动关闭或重连。"))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        runCatching { nm.notify(KILLSWITCH_ALERT_ID, notif) }
    }

    private fun publishState(state: TunnelRuntimeState) {
        val stamped = state.copy(updatedAtEpochMs = System.currentTimeMillis())
        TunnelStateRepository.update(stamped)
        store.saveRuntimeState(stamped)
    }

    private fun mutateState(
        persist: Boolean = true,
        block: (TunnelRuntimeState) -> TunnelRuntimeState
    ) {
        val prev = TunnelStateRepository.state.value
        val next = TunnelStateRepository.mutate { current ->
            val updated = block(current)
            if (updated == current) current else updated.copy(updatedAtEpochMs = System.currentTimeMillis())
        }
        if (persist && (next.phase != prev.phase || next.statusMessage != prev.statusMessage || next.faultReason != prev.faultReason)) {
            store.saveRuntimeState(next)
        }
    }

    /**
     * 绑定物理 `Network` 并调用 `VpnService.protect()` 的防环路套接字工厂。
     * 注意：Android libcore 的 `Socket()` 默认延迟创建底层原生 fd（初始为 -1），
     * 必须先触发底层 fd 分配并绑定物理网口，再调用 `VpnService.protect()` 并校验返回 `true`。
     */
    private class VpnProtectedSocketFactory(
        private val vpnService: VpnService,
        private val physicalNetwork: Network
    ) : DefaultSocketFactory() {

        override fun createProtectedTcpSocket(): Socket {
            val sock = Socket()
            try {
                // 读取 socket 选项强制触发 PlainSocketImpl.create() 分配有效原生 fd，再绑定物理网卡
                sock.reuseAddress.also { /* force native fd creation before protect() */ }
                physicalNetwork.bindSocket(sock)
                if (!vpnService.protect(sock)) {
                    throw JingError.GatewayBroken("系统未能保护上游 TCP 套接字（VpnService.protect 返回 false）。")
                }
                return sock
            } catch (e: JingError) {
                runCatching { sock.close() }
                throw e
            } catch (e: Exception) {
                runCatching { sock.close() }
                throw JingError.GatewayBroken("无法初始化或绑定上游 TCP 套接字至物理网卡：${e.message}")
            }
        }

        override fun createProtectedUdpSocket(): DatagramSocket {
            val sock = DatagramSocket()
            try {
                // 确保底层原生 UDP fd 已就绪并绑定至锁定的物理网卡，再调用 VpnService.protect()
                sock.reuseAddress.also { /* ensure native fd initialized before protect() */ }
                physicalNetwork.bindSocket(sock)
                if (!vpnService.protect(sock)) {
                    throw JingError.GatewayBroken("系统未能保护上游 UDP 套接字（VpnService.protect 返回 false）。")
                }
                return sock
            } catch (e: JingError) {
                runCatching { sock.close() }
                throw e
            } catch (e: Exception) {
                runCatching { sock.close() }
                throw JingError.GatewayBroken("无法初始化或绑定上游 UDP 套接字至物理网卡：${e.message}")
            }
        }

        override fun resolveHostAddresses(host: String): Array<InetAddress> =
            physicalNetwork.getAllByName(host)
    }

    companion object {
        const val ACTION_START = "com.jingchuang.android.action.START_TUNNEL"
        const val ACTION_STOP = "com.jingchuang.android.action.STOP_TUNNEL"
        const val ACTION_FORCE_RECHECK = "com.jingchuang.android.action.FORCE_RECHECK"
        const val EXTRA_PROFILE_ID = "extra_profile_id"

        private const val CHANNEL_STATUS = "jingchuang_vpn_status"
        private const val CHANNEL_ALERT = "jingchuang_killswitch_alert"
        private const val NOTIFICATION_ID = 1001
        private const val KILLSWITCH_ALERT_ID = 1002

        fun startIntent(context: Context, profileId: String? = null): Intent =
            Intent(context, JingVpnService::class.java).apply {
                action = ACTION_START
                if (profileId != null) putExtra(EXTRA_PROFILE_ID, profileId)
            }

        fun stopIntent(context: Context): Intent =
            Intent(context, JingVpnService::class.java).apply { action = ACTION_STOP }

        fun recheckIntent(context: Context): Intent =
            Intent(context, JingVpnService::class.java).apply { action = ACTION_FORCE_RECHECK }
    }
}
