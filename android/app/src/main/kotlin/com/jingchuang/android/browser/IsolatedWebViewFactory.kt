package com.jingchuang.android.browser

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.PermissionRequest
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import com.jingchuang.core.audit.ExitAuditRunner
import com.jingchuang.core.policy.BrowserRegion
import com.jingchuang.core.policy.Policy
import kotlinx.coroutines.suspendCancellableCoroutine
import java.io.ByteArrayInputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume

/**
 * 隔离无痕 WebView 控制桥接器（状态回调与 WebRTC 探针执行）。
 */
class IsolatedWebViewBridge(
    var acceptLanguage: String = "en-US,en;q=0.9",
    val onStateChanged: (url: String, title: String, loading: Boolean, progress: Int, canBack: Boolean, canForward: Boolean, error: String?) -> Unit
) {
    var webView: WebView? = null
    private var lastUrl: String = ""
    private var lastTitle: String = ""
    private var loading: Boolean = false
    private var progress: Int = 0
    private var lastError: String? = null

    fun load(rawUrl: String) {
        lastError = null
        try {
            val validUrl = Policy.validateBrowserURL(rawUrl)
            lastUrl = validUrl
            emit()
            webView?.loadUrl(validUrl, mapOf("Accept-Language" to acceptLanguage))
        } catch (e: Throwable) {
            lastError = e.message ?: "无效的 HTTPS 网址。"
            emit()
        }
    }

    fun goBack() { webView?.goBack() }
    fun goForward() { webView?.goForward() }
    fun reload() {
        lastError = null
        emit()
        webView?.reload()
    }
    fun stopLoading() { webView?.stopLoading() }

    internal fun updateNav(
        url: String? = null,
        title: String? = null,
        isLoading: Boolean? = null,
        progressVal: Int? = null,
        error: String? = lastError
    ) {
        if (url != null && url != "about:blank") lastUrl = url
        if (title != null) lastTitle = title
        if (isLoading != null) loading = isLoading
        if (progressVal != null) progress = progressVal
        lastError = error
        emit()
    }

    private fun emit() {
        val wv = webView
        onStateChanged(
            lastUrl,
            lastTitle,
            loading,
            progress,
            wv?.canGoBack() == true,
            wv?.canGoForward() == true,
            lastError
        )
    }

    /** 在当前无痕 WebView 中执行一次 WebRTC ICE 测漏脚本。 */
    suspend fun runWebRtcProbe(): String {
        val wv = webView ?: return "unavailable"
        return suspendCancellableCoroutine { cont ->
            val cancelled = AtomicBoolean(false)
            val pendingRunnable = AtomicReference<Runnable?>(null)
            cont.invokeOnCancellation {
                cancelled.set(true)
                pendingRunnable.getAndSet(null)?.let { wv.removeCallbacks(it) }
            }

            // 将 Promise 异步结果经临时全局变量拉回，避免依赖额外 JavascriptInterface 暴露攻击面
            val wrapperJs = """
                (function() {
                  window.__jcRtcDone = false;
                  window.__jcRtcVal = '';
                  ${ExitAuditRunner.webRtcIceProbeJS}.then(function(r) {
                    window.__jcRtcVal = String(r);
                    window.__jcRtcDone = true;
                  }).catch(function() {
                    window.__jcRtcVal = 'blocked';
                    window.__jcRtcDone = true;
                  });
                  return 'started';
                })();
            """.trimIndent()
            val startTask = Runnable {
                if (cancelled.get() || !cont.isActive) return@Runnable
                wv.evaluateJavascript(wrapperJs) {
                    if (cancelled.get() || !cont.isActive) return@evaluateJavascript
                    pollProbeResult(wv, attemptsLeft = 24, cancelled = cancelled, pendingRunnable = pendingRunnable) { value ->
                        pendingRunnable.set(null)
                        if (cont.isActive) cont.resume(value)
                    }
                }
            }
            pendingRunnable.set(startTask)
            wv.post(startTask)
        }
    }

    private fun pollProbeResult(
        wv: WebView,
        attemptsLeft: Int,
        cancelled: AtomicBoolean,
        pendingRunnable: AtomicReference<Runnable?>,
        done: (String) -> Unit
    ) {
        if (cancelled.get()) return
        if (attemptsLeft <= 0) {
            // 超时返回 "timeout"，由审计器明确判为未通过，绝不误报 "blocked"
            done("timeout")
            return
        }
        val task = Runnable {
            if (cancelled.get()) return@Runnable
            wv.evaluateJavascript("window.__jcRtcDone ? window.__jcRtcVal : '__PENDING__'") { raw ->
                if (cancelled.get()) return@evaluateJavascript
                val clean = raw?.trim()?.removeSurrounding("\"") ?: "__PENDING__"
                if (clean != "__PENDING__" && clean != "null") {
                    done(clean)
                } else {
                    pollProbeResult(wv, attemptsLeft - 1, cancelled, pendingRunnable, done)
                }
            }
        }
        pendingRunnable.set(task)
        wv.postDelayed(task, 200L)
    }
}

/**
 * 构建深度防泄露加固的 Android 无痕 WebView：
 * - 禁用文件/内容协议访问、定位、SafeBrowsing 遥测、混合内容与本地磁盘缓存；
 * - 使用 `WebViewCompat.addDocumentStartJavaScript` 在页面最早期注入出口时区、语言与 WebRTC 屏蔽脚本；
 * - 在 `shouldOverrideUrlLoading` 与 `shouldInterceptRequest` 严格阻断非 HTTPS 443 与私网/本地域名请求。
 */
object IsolatedWebViewFactory {

    @SuppressLint("SetJavaScriptEnabled")
    fun create(
        context: Context,
        region: BrowserRegion?,
        syncLocaleAndTimezone: Boolean,
        blockWebRTC: Boolean,
        bridge: IsolatedWebViewBridge
    ): WebView {
        val webView = WebView(context)
        val settings = webView.settings
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.allowFileAccess = false
        settings.allowContentAccess = false
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        settings.cacheMode = WebSettings.LOAD_NO_CACHE
        settings.setGeolocationEnabled(false)
        settings.safeBrowsingEnabled = false
        settings.setSupportMultipleWindows(false)
        settings.useWideViewPort = true
        settings.loadWithOverviewMode = true
        settings.builtInZoomControls = true
        settings.displayZoomControls = false

        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true)

        val guardScript = BrowserRegion.buildBrowserGuardScript(
            region = region,
            syncLocaleAndTimezone = syncLocaleAndTimezone,
            blockWebRTC = blockWebRTC
        )
        if (guardScript.isNotEmpty() && WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
            WebViewCompat.addDocumentStartJavaScript(webView, guardScript, setOf("*"))
        }

        if (region != null) {
            bridge.acceptLanguage = region.acceptLanguageHeader
        }

        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                bridge.updateNav(progressVal = newProgress)
            }

            override fun onReceivedTitle(view: WebView?, title: String?) {
                bridge.updateNav(title = title ?: "")
            }

            override fun onPermissionRequest(request: PermissionRequest?) {
                // 严格拒绝摄像头、麦克风与 WebRTC 媒体设备权限
                request?.deny()
            }

            override fun onGeolocationPermissionsShowPrompt(
                origin: String?,
                callback: GeolocationPermissions.Callback?
            ) {
                callback?.invoke(origin, false, false)
            }
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val uri = request?.url ?: return true
                if (uri.toString() == "about:blank") return false
                return if (isAllowedWebUri(uri, allowWss = false)) {
                    bridge.updateNav(error = null)
                    // 返回 false 让 Chromium 原生完成跳转，避免丢失 Referer、OAuth 重定向链与浏览历史
                    false
                } else {
                    bridge.updateNav(error = "已拦截非安全跳转：仅允许访问标准 HTTPS 443 公网域名。")
                    true
                }
            }

            override fun shouldInterceptRequest(view: WebView?, request: WebResourceRequest?): WebResourceResponse? {
                val uri = request?.url ?: return blockedEmptyResponse()
                val scheme = uri.scheme?.lowercase() ?: ""
                if (scheme == "about" || scheme == "data" || scheme == "blob") return null
                // 直接校验 android.net.Uri（HTTPS/WSS + 443 + 无认证信息 + 公网域名），
                // 避免 java.net.URI 2048 字符上限与特殊查询参数误杀合法 CDN/OAuth 资源请求
                return if (isAllowedWebUri(uri, allowWss = true)) {
                    null
                } else {
                    blockedEmptyResponse()
                }
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                bridge.updateNav(url = url, isLoading = true, progressVal = 10, error = null)
                if (guardScript.isNotEmpty() && !WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                    view?.evaluateJavascript(guardScript, null)
                }
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                bridge.updateNav(url = url, title = view?.title ?: "", isLoading = false, progressVal = 100)
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?
            ) {
                if (request?.isForMainFrame == true) {
                    bridge.updateNav(
                        isLoading = false,
                        error = "页面加载失败（若已触发熔断则所有流量已被阻断）：${error?.description ?: "网络错误"}"
                    )
                }
            }
        }

        bridge.webView = webView
        return webView
    }

    fun destroySafely(webView: WebView) {
        runCatching {
            webView.stopLoading()
            webView.loadUrl("about:blank")
            webView.clearHistory()
            webView.clearCache(true)
            webView.clearFormData()
            webView.destroy()
        }
    }

    private fun isAllowedWebUri(uri: Uri, allowWss: Boolean): Boolean {
        val scheme = uri.scheme?.lowercase() ?: return false
        val schemeOk = scheme == "https" || (allowWss && scheme == "wss")
        if (!schemeOk) return false
        if (!uri.encodedUserInfo.isNullOrEmpty() || uri.userInfo != null) return false
        val encodedAuthority = uri.encodedAuthority ?: return false
        if (encodedAuthority.contains('@')) return false
        val port = uri.port
        if (port != -1 && port != 443) return false
        val host = uri.host ?: return false
        return runCatching {
            Policy.validateHost(host, allowPublicIP = false)
            true
        }.getOrDefault(false)
    }

    private fun blockedEmptyResponse(): WebResourceResponse =
        WebResourceResponse("text/plain", "utf-8", 403, "Blocked by JingChuang", emptyMap(), ByteArrayInputStream(ByteArray(0)))
}
