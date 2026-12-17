package com.jingchuang.android.tunnel

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 本机可纳入分应用隔离的应用条目。
 */
data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val isRecommendedTarget: Boolean
)

/**
 * 读取本机已安装且具备联网能力的应用列表，并为常见浏览器与 AI 客户端提供一键快捷分组。
 */
object InstalledAppsRepository {

    /** 常见需要住宅专线隔离的浏览器与 AI 客户端包名清单。 */
    val recommendedTargetPackages: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.canary",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "com.brave.browser",
        "com.opera.browser",
        "com.anthropic.claude",
        "com.openai.chatgpt",
        "ai.perplexity.app.android",
        "com.google.android.apps.bard",
        "com.twitter.android",
        "org.telegram.messenger",
        "com.discord",
        "com.github.android"
    )

    suspend fun loadInstalledNetworkApps(context: Context): List<InstalledAppItem> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName
        // 使用轻量级 getInstalledApplications(0) 避免 GET_PERMISSIONS 巨型 Binder 载荷触发 TransactionTooLargeException
        val apps: List<ApplicationInfo> = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(0)
            }
        } catch (_: Throwable) {
            fallbackQueryApplications(pm)
        }

        val result = ArrayList<InstalledAppItem>(apps.size)
        val seen = HashSet<String>(apps.size)

        for (appInfo in apps) {
            val pkg = appInfo.packageName ?: continue
            if (pkg == selfPkg || !seen.add(pkg)) continue
            val hasInternet = runCatching {
                pm.checkPermission(Manifest.permission.INTERNET, pkg) == PackageManager.PERMISSION_GRANTED
            }.getOrDefault(false)
            if (!hasInternet) continue

            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isRecommended = pkg in recommendedTargetPackages
            // 仅对非推荐系统应用检查桌面入口，减少跨进程 Binder 次数并隐藏纯底层系统服务
            if (isSystem && !isRecommended) {
                val hasLauncher = runCatching { pm.getLaunchIntentForPackage(pkg) != null }.getOrDefault(false)
                if (!hasLauncher) continue
            }

            val label = runCatching { pm.getApplicationLabel(appInfo).toString().trim() }
                .getOrDefault(pkg)
                .ifEmpty { pkg }
            result.add(
                InstalledAppItem(
                    packageName = pkg,
                    label = label,
                    isSystemApp = isSystem,
                    isRecommendedTarget = isRecommended
                )
            )
        }

        result.sortedWith(
            compareByDescending<InstalledAppItem> { it.isRecommendedTarget }
                .thenBy { it.isSystemApp }
                .thenBy { it.label.lowercase() }
        )
    }

    private fun fallbackQueryApplications(pm: PackageManager): List<ApplicationInfo> {
        val collected = LinkedHashMap<String, ApplicationInfo>()
        runCatching {
            val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val activities = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(launcherIntent, 0)
            }
            for (ri in activities) {
                val info = ri.activityInfo?.applicationInfo ?: continue
                val pkg = info.packageName ?: continue
                collected.putIfAbsent(pkg, info)
            }
        }
        for (pkg in recommendedTargetPackages) {
            if (pkg in collected) continue
            runCatching {
                val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, 0)
                }
                collected[pkg] = info
            }
        }
        return collected.values.toList()
    }
}
