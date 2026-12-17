import SwiftUI
import AppKit
import WebKit
import Network
import Observation
import JingCore

/// 管理 macOS 内置隔离浏览器 `WKWebView` 的导航状态与指令桥接。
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

    /// 在当前隔离 WebView 中执行一次 WebRTC ICE 泄漏采集。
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

/// 绑定 macOS 14+ `WKWebsiteDataStore.proxyConfigurations` 与非持久化无痕容器的隔离浏览器视图。
struct WebViewContainer: NSViewRepresentable {
    let relayPort: UInt16
    let region: BrowserRegion?
    let syncLocaleAndTimezone: Bool
    let blockWebRTC: Bool
    let initialURL: String?
    let bridge: WebViewBridge

    func makeCoordinator() -> Coordinator {
        Coordinator(bridge: bridge)
    }

    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()

        // 1. 始终创建全新非持久化无痕容器，关闭即彻底销毁 Cookie / 缓存 / LocalStorage
        let dataStore = WKWebsiteDataStore.nonPersistent()
        if let nwPort = NWEndpoint.Port(rawValue: relayPort) {
            let endpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwPort)
            var proxyConfig = ProxyConfiguration(httpCONNECTProxy: endpoint, tlsOptions: nil)
            proxyConfig.allowFailover = false
            dataStore.proxyConfigurations = [proxyConfig]
        }
        config.websiteDataStore = dataStore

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

        bridge.webView = webView
        if let reg = region {
            bridge.acceptLanguage = reg.acceptLanguageHeader
        }
        context.coordinator.observe(webView)

        if let initial = initialURL, !initial.isEmpty {
            bridge.load(urlString: initial)
        }
        return webView
    }

    func updateNSView(_ nsView: WKWebView, context: Context) {
        if let reg = region {
            bridge.acceptLanguage = reg.acceptLanguageHeader
        }
    }

    static func dismantleNSView(_ nsView: WKWebView, coordinator: Coordinator) {
        nsView.stopLoading()
        nsView.navigationDelegate = nil
        nsView.uiDelegate = nil
        coordinator.invalidateObservers()
    }

    /// 构造无注入风险的页面早期防护脚本。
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
              try {
                const explicitTz = new WeakMap();
                const OrigDTF = Intl.DateTimeFormat;
                const WrappedDTF = function(locales, options) {
                  const opts = Object.assign({}, options || {});
                  const requestedTz = opts.timeZone;
                  if (!opts.timeZone) opts.timeZone = targetTz;
                  const inst = new OrigDTF(locales || targetLang, opts);
                  explicitTz.set(inst, requestedTz || targetTz);
                  return inst;
                };
                WrappedDTF.prototype = OrigDTF.prototype;
                WrappedDTF.supportedLocalesOf = OrigDTF.supportedLocalesOf.bind(OrigDTF);
                const origResolved = OrigDTF.prototype.resolvedOptions;
                OrigDTF.prototype.resolvedOptions = function() {
                  const r = origResolved.call(this);
                  const tzOverride = explicitTz.get(this) || targetTz;
                  return Object.assign({}, r, { timeZone: tzOverride, locale: targetLang });
                };
                Intl.DateTimeFormat = WrappedDTF;

                const partsFmt = new OrigDTF('en-US', {
                  timeZone: targetTz,
                  weekday: 'short',
                  month: 'short',
                  day: '2-digit',
                  year: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit',
                  hourCycle: 'h23',
                  timeZoneName: 'long'
                });
                const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
                const extractParts = (d) => {
                  const m = {};
                  for (const p of partsFmt.formatToParts(d)) m[p.type] = p.value;
                  return m;
                };
                const computeOffsetMin = (d) => {
                  const m = extractParts(d);
                  const hr = m.hour === '24' ? 0 : parseInt(m.hour, 10);
                  const asUtc = Date.UTC(
                    parseInt(m.year, 10),
                    monthNames.indexOf(m.month),
                    parseInt(m.day, 10),
                    hr,
                    parseInt(m.minute, 10),
                    parseInt(m.second, 10)
                  );
                  const utcSec = Math.floor(d.getTime() / 1000) * 1000;
                  return Math.round((utcSec - asUtc) / 60000);
                };
                const formatGmtOffset = (offMin) => {
                  const sign = offMin <= 0 ? '+' : '-';
                  const abs = Math.abs(offMin);
                  const hh = String(Math.floor(abs / 60)).padStart(2, '0');
                  const mm = String(abs % 60).padStart(2, '0');
                  return 'GMT' + sign + hh + mm;
                };
                Date.prototype.getTimezoneOffset = function() {
                  if (isNaN(this.getTime())) return NaN;
                  try { return computeOffsetMin(this); } catch (_) { return fixedOffset; }
                };
                Date.prototype.toTimeString = function() {
                  if (isNaN(this.getTime())) return 'Invalid Date';
                  try {
                    const m = extractParts(this);
                    const hh = m.hour === '24' ? '00' : m.hour;
                    const off = computeOffsetMin(this);
                    const tzName = m.timeZoneName || targetTz;
                    return hh + ':' + m.minute + ':' + m.second + ' ' + formatGmtOffset(off) + ' (' + tzName + ')';
                  } catch (_) {
                    return '00:00:00 ' + formatGmtOffset(fixedOffset) + ' (' + targetTz + ')';
                  }
                };
                Date.prototype.toString = function() {
                  if (isNaN(this.getTime())) return 'Invalid Date';
                  try {
                    const m = extractParts(this);
                    const hh = m.hour === '24' ? '00' : m.hour;
                    const off = computeOffsetMin(this);
                    const tzName = m.timeZoneName || targetTz;
                    return m.weekday + ' ' + m.month + ' ' + m.day + ' ' + m.year + ' ' + hh + ':' + m.minute + ':' + m.second + ' ' + formatGmtOffset(off) + ' (' + tzName + ')';
                  } catch (_) {
                    return this.toUTCString();
                  }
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
            let scheme = url.scheme?.lowercased() ?? ""
            return (scheme == "https" || scheme == "about") ? .allow : .cancel
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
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
