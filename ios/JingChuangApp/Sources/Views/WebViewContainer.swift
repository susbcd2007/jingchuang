import SwiftUI
import WebKit
import Network
import Observation
import JingCore

/// 管理当前隔离浏览器 `WKWebView` 的导航状态与指令桥接。
@MainActor
@Observable
final class WebViewBridge {
    var currentURLString: String = ""
    var pageTitle: String = ""
    var isLoading: Bool = false
    var estimatedProgress: Double = 0
    var canGoBack: Bool = false
    var canGoForward: Bool = false
    var lastNavigationError: String?

    weak var webView: WKWebView?
    var acceptLanguage: String = "en-US,en;q=0.9"

    func load(urlString: String) {
        lastNavigationError = nil
        do {
            let validURL = try Policy.validateBrowserURL(urlString)
            var request = URLRequest(url: validURL)
            request.setValue(acceptLanguage, forHTTPHeaderField: "Accept-Language")
            currentURLString = validURL.absoluteString
            webView?.load(request)
        } catch {
            lastNavigationError = error.localizedDescription
        }
    }

    func goBack() { webView?.goBack() }
    func goForward() { webView?.goForward() }
    func reload() {
        lastNavigationError = nil
        webView?.reload()
    }
    func stopLoading() { webView?.stopLoading() }

    /// 在当前隔离 WebView（或临时无痕探测页）中执行一次 WebRTC ICE 泄漏采集。
    func runWebRtcProbe() async -> String {
        guard let webView = webView else { return "unavailable" }
        let body = "return await \(ExitAuditRunner.webRtcIceProbeJS)"
        do {
            let result = try await webView.callAsyncJavaScript(body, in: nil, contentWorld: .page)
            return result as? String ?? "unavailable"
        } catch {
            return "error:\(error.localizedDescription)"
        }
    }
}

/// 绑定 iOS 17+ `WKWebsiteDataStore.proxyConfigurations` 与非持久化无痕容器的隔离浏览器视图。
struct WebViewContainer: UIViewRepresentable {
    let relayPort: UInt16
    let region: BrowserRegion?
    let syncLocaleAndTimezone: Bool
    let blockWebRTC: Bool
    let initialURL: String?
    let bridge: WebViewBridge

    func makeCoordinator() -> Coordinator {
        Coordinator(bridge: bridge)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()

        // 1. 始终创建全新非持久化无痕容器，关闭即销毁全部 Cookie / 缓存 / LocalStorage
        let dataStore = WKWebsiteDataStore.nonPersistent()
        if let nwPort = NWEndpoint.Port(rawValue: relayPort) {
            let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwPort)
            var proxyConfig = ProxyConfiguration(httpCONNECTProxy: endpoint)
            proxyConfig.allowFailover = false
            dataStore.proxyConfigurations = [proxyConfig]
        }
        config.websiteDataStore = dataStore
        config.allowsInlineMediaPlayback = true

        // 2. 在文档最早期向主帧与全部子帧注入地区语言/时区对齐及 WebRTC 防护脚本
        let ucc = WKUserContentController()
        let scriptSource = Self.buildGuardScript(
            region: region,
            syncLocaleAndTimezone: syncLocaleAndTimezone,
            blockWebRTC: blockWebRTC
        )
        if !scriptSource.isEmpty {
            let userScript = WKUserScript(
                source: scriptSource,
                injectionTime: .atDocumentStart,
                forMainFrameOnly: false
            )
            ucc.addUserScript(userScript)
        }
        config.userContentController = ucc

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.allowsBackForwardNavigationGestures = true
        webView.backgroundColor = .systemBackground

        context.coordinator.observe(webView)
        let targetBridge = bridge
        let targetAcceptLanguage = region?.acceptLanguageHeader
        let targetInitialURL = initialURL
        let coordinator = context.coordinator
        Task { @MainActor in
            guard webView.navigationDelegate === coordinator else { return }
            targetBridge.webView = webView
            if let lang = targetAcceptLanguage {
                targetBridge.acceptLanguage = lang
            }
            if let initial = targetInitialURL, !initial.isEmpty {
                targetBridge.load(urlString: initial)
            }
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {
        if let reg = region {
            let header = reg.acceptLanguageHeader
            let targetBridge = bridge
            if targetBridge.acceptLanguage != header {
                Task { @MainActor in
                    targetBridge.acceptLanguage = header
                }
            }
        }
    }

    static func dismantleUIView(_ uiView: WKWebView, coordinator: Coordinator) {
        uiView.stopLoading()
        uiView.navigationDelegate = nil
        uiView.uiDelegate = nil
        coordinator.invalidateObservers()
    }

    /// 构造无注入风险的页面早期防护脚本（所有参数均来自经过严格正则校验的 IANA 时区与 BCP-47 语言标签）。
    static func buildGuardScript(
        region: BrowserRegion?,
        syncLocaleAndTimezone: Bool,
        blockWebRTC: Bool
    ) -> String {
        var chunks: [String] = []

        if syncLocaleAndTimezone, let reg = region {
            let tz = reg.timeZone
            let lang = reg.language
            let shortLang = String(lang.split(separator: "-").first ?? "en")
            // 使用 iOS Foundation TimeZone 动态计算当前时区相对 UTC 的分钟偏移（含夏令时，JS getTimezoneOffset 符号相反）
            let offsetMinutes: Int
            if let tzObj = TimeZone(identifier: tz) {
                offsetMinutes = -(tzObj.secondsFromGMT(for: Date()) / 60)
            } else {
                offsetMinutes = 0
            }
            let tzJSON = jsonQuoted(tz)
            let langJSON = jsonQuoted(lang)
            let shortLangJSON = jsonQuoted(shortLang)

            chunks.append("""
            (() => {
              const targetTz = \(tzJSON);
              const targetLang = \(langJSON);
              const targetLangs = Object.freeze([\(langJSON), \(shortLangJSON)]);
              const fixedOffset = \(offsetMinutes);
              try {
                Object.defineProperty(Navigator.prototype, 'language', { get: () => targetLang, configurable: true });
                Object.defineProperty(Navigator.prototype, 'languages', { get: () => targetLangs, configurable: true });
              } catch (_) {}
              const OrigDTF = Intl.DateTimeFormat;
              try {
                const explicitTzMap = new WeakMap();
                const WrappedDTF = function(locales, options) {
                  const hasExplicitTz = Boolean(options && options.timeZone);
                  const opts = Object.assign({}, options || {});
                  if (!hasExplicitTz) opts.timeZone = targetTz;
                  const inst = new OrigDTF(locales || targetLang, opts);
                  explicitTzMap.set(inst, hasExplicitTz ? String(options.timeZone) : targetTz);
                  return inst;
                };
                WrappedDTF.prototype = OrigDTF.prototype;
                WrappedDTF.supportedLocalesOf = OrigDTF.supportedLocalesOf.bind(OrigDTF);
                const origResolved = OrigDTF.prototype.resolvedOptions;
                OrigDTF.prototype.resolvedOptions = function() {
                  const r = origResolved.call(this);
                  const tz = explicitTzMap.get(this) || targetTz;
                  return Object.assign({}, r, { timeZone: tz, locale: targetLang });
                };
                Intl.DateTimeFormat = WrappedDTF;
              } catch (_) {}
              try {
                const partsFormatter = new OrigDTF('en-US', {
                  timeZone: targetTz,
                  weekday: 'short',
                  month: 'short',
                  day: '2-digit',
                  year: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit',
                  hour12: false,
                  timeZoneName: 'long'
                });
                const gmtFormatter = new OrigDTF('en-US', {
                  timeZone: targetTz,
                  timeZoneName: 'longOffset'
                });
                const parseOffsetMinutes = (date) => {
                  try {
                    const tzPart = gmtFormatter.formatToParts(date).find(p => p.type === 'timeZoneName');
                    const raw = tzPart ? tzPart.value : '';
                    const m = /^GMT([+-])([0-9]{2}):([0-9]{2})$/.exec(raw);
                    if (m) {
                      const mins = parseInt(m[2], 10) * 60 + parseInt(m[3], 10);
                      return m[1] === '+' ? -mins : mins;
                    }
                    if (raw === 'GMT') return 0;
                  } catch (_) {}
                  return fixedOffset;
                };
                const formatGmtTag = (offsetMins) => {
                  const eastMins = -offsetMins;
                  const sign = eastMins >= 0 ? '+' : '-';
                  const abs = Math.abs(eastMins);
                  const hh = String(Math.floor(abs / 60)).padStart(2, '0');
                  const mm = String(abs % 60).padStart(2, '0');
                  return 'GMT' + sign + hh + mm;
                };
                const formatDateParts = (date) => {
                  const map = {};
                  for (const p of partsFormatter.formatToParts(date)) {
                    map[p.type] = p.value;
                  }
                  const hh = map.hour === '24' ? '00' : (map.hour || '00');
                  const offsetMins = parseOffsetMinutes(date);
                  const timePart = `${hh}:${map.minute || '00'}:${map.second || '00'} ${formatGmtTag(offsetMins)} (${map.timeZoneName || targetTz})`;
                  const datePart = `${map.weekday || 'Thu'} ${map.month || 'Jan'} ${map.day || '01'} ${map.year || '1970'}`;
                  return { datePart, timePart };
                };
                Date.prototype.getTimezoneOffset = function() {
                  if (isNaN(this.getTime())) return NaN;
                  return parseOffsetMinutes(this);
                };
                Date.prototype.toTimeString = function() {
                  if (isNaN(this.getTime())) return 'Invalid Date';
                  return formatDateParts(this).timePart;
                };
                Date.prototype.toString = function() {
                  if (isNaN(this.getTime())) return 'Invalid Date';
                  const p = formatDateParts(this);
                  return `${p.datePart} ${p.timePart}`;
                };
              } catch (_) {}
            })();
            """)
        }

        if blockWebRTC {
            chunks.append("""
            (() => {
              try {
                const blocked = function() {
                  throw new DOMException('WebRTC is disabled by JingChuang strict isolation mode.', 'NotAllowedError');
                };
                Object.defineProperty(window, 'RTCPeerConnection', { value: blocked, writable: false, configurable: false });
                Object.defineProperty(window, 'webkitRTCPeerConnection', { value: blocked, writable: false, configurable: false });
                Object.defineProperty(window, 'mozRTCPeerConnection', { value: blocked, writable: false, configurable: false });
              } catch (_) {}
            })();
            """)
        }

        return chunks.joined(separator: "\n")
    }

    private static func jsonQuoted(_ value: String) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: [value]),
              let arr = String(data: data, encoding: .utf8),
              arr.count >= 2 else {
            return "\"\""
        }
        return String(arr.dropFirst().dropLast())
    }

    @MainActor
    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        let bridge: WebViewBridge
        private var observations: [NSKeyValueObservation] = []

        init(bridge: WebViewBridge) {
            self.bridge = bridge
        }

        func observe(_ webView: WKWebView) {
            invalidateObservers()
            observations = [
                webView.observe(\.isLoading, options: [.new]) { [weak self] wv, _ in
                    Task { @MainActor in self?.bridge.isLoading = wv.isLoading }
                },
                webView.observe(\.estimatedProgress, options: [.new]) { [weak self] wv, _ in
                    Task { @MainActor in self?.bridge.estimatedProgress = wv.estimatedProgress }
                },
                webView.observe(\.canGoBack, options: [.new]) { [weak self] wv, _ in
                    Task { @MainActor in self?.bridge.canGoBack = wv.canGoBack }
                },
                webView.observe(\.canGoForward, options: [.new]) { [weak self] wv, _ in
                    Task { @MainActor in self?.bridge.canGoForward = wv.canGoForward }
                },
                webView.observe(\.title, options: [.new]) { [weak self] wv, _ in
                    Task { @MainActor in self?.bridge.pageTitle = wv.title ?? "" }
                },
                webView.observe(\.url, options: [.new]) { [weak self] wv, _ in
                    Task { @MainActor in
                        if let abs = wv.url?.absoluteString, abs != "about:blank" {
                            self?.bridge.currentURLString = abs
                        }
                    }
                }
            ]
        }

        func invalidateObservers() {
            observations.forEach { $0.invalidate() }
            observations.removeAll()
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction
        ) async -> WKNavigationActionPolicy {
            guard let url = navigationAction.request.url else {
                return .cancel
            }
            if url.absoluteString == "about:blank" {
                return .allow
            }
            // 主帧跳转严格校验 HTTPS 443 公网域名，阻断降级 HTTP、私网地址或本地协议
            if navigationAction.targetFrame?.isMainFrame == true {
                do {
                    _ = try Policy.validateBrowserURL(url.absoluteString)
                    bridge.lastNavigationError = nil
                    return .allow
                } catch {
                    bridge.lastNavigationError = "已拦截非安全跳转：\(error.localizedDescription)"
                    return .cancel
                }
            }
            // 子帧仅允许 https 或 about:blank
            let scheme = url.scheme?.lowercased() ?? ""
            return (scheme == "https" || scheme == "about") ? .allow : .cancel
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            // 拦截 target="_blank" 弹窗，保持在同一无痕隔离窗口内打开
            if navigationAction.targetFrame == nil, let url = navigationAction.request.url {
                bridge.load(urlString: url.absoluteString)
            }
            return nil
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            let nsErr = error as NSError
            if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled { return }
            bridge.lastNavigationError = "页面加载失败（若已触发熔断则所有流量已被阻断）：\(error.localizedDescription)"
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            let nsErr = error as NSError
            if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled { return }
            bridge.lastNavigationError = "页面加载中断：\(error.localizedDescription)"
        }
    }
}
