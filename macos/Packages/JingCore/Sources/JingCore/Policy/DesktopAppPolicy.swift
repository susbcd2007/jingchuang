import Foundation

/// 支持的外部桌面应用隔离类型。
public enum DesktopAppKind: String, Codable, CaseIterable, Sendable, Identifiable {
    case chrome
    case edge
    case claude
    case codex
    case antigravity
    case chatgpt
    case curl
    case custom

    public var id: String { rawValue }

    /// 是否支持 Chromium `--remote-debugging-pipe` 匿名管道时区/语言对齐与临时无痕 Profile。
    public var supportsChromiumCDP: Bool {
        self == .chrome || self == .edge
    }

    /// 是否接受 Chromium 命令行代理与禁 QUIC 参数。
    public var supportsChromiumProxyFlags: Bool {
        switch self {
        case .chrome, .edge, .claude, .codex, .antigravity:
            return true
        case .chatgpt, .curl, .custom:
            return false
        }
    }

    public var needsStartURL: Bool {
        self == .chrome || self == .edge || self == .curl
    }
}

/// 单个可隔离启动的桌面应用描述。
public struct DesktopAppDescriptor: Identifiable, Equatable, Sendable {
    public let id: String
    public let kind: DesktopAppKind
    public let displayName: String
    public let subtitle: String
    public let bundlePath: String
    public let executablePath: String
    public let installed: Bool
    public let isChromiumBased: Bool
    public let customAppID: UUID?

    public init(
        id: String,
        kind: DesktopAppKind,
        displayName: String,
        subtitle: String,
        bundlePath: String,
        executablePath: String,
        installed: Bool,
        isChromiumBased: Bool,
        customAppID: UUID? = nil
    ) {
        self.id = id
        self.kind = kind
        self.displayName = displayName
        self.subtitle = subtitle
        self.bundlePath = bundlePath
        self.executablePath = executablePath
        self.installed = installed
        self.isChromiumBased = isChromiumBased
        self.customAppID = customAppID
    }
}

/// 桌面应用探测、隔离启动参数构造与环境变量策略（纯 Swift，支持离线单测）。
public enum DesktopAppPolicy {
    public struct BuiltinTemplate: Sendable {
        public let id: String
        public let kind: DesktopAppKind
        public let displayName: String
        public let subtitle: String
        public let candidateBundlePaths: [String]
        public let relativeExecutable: String
        public let isChromiumBased: Bool
    }

    public static let builtinTemplates: [BuiltinTemplate] = [
        BuiltinTemplate(
            id: "chrome",
            kind: .chrome,
            displayName: "Google Chrome",
            subtitle: "无痕临时 Profile · 匿名管道 CDP 同步时区语言 · 禁 QUIC",
            candidateBundlePaths: [
                "/Applications/Google Chrome.app",
                "~/Applications/Google Chrome.app"
            ],
            relativeExecutable: "Contents/MacOS/Google Chrome",
            isChromiumBased: true
        ),
        BuiltinTemplate(
            id: "edge",
            kind: .edge,
            displayName: "Microsoft Edge",
            subtitle: "无痕临时 Profile · 匿名管道 CDP 同步时区语言 · 禁 QUIC",
            candidateBundlePaths: [
                "/Applications/Microsoft Edge.app",
                "~/Applications/Microsoft Edge.app"
            ],
            relativeExecutable: "Contents/MacOS/Microsoft Edge",
            isChromiumBased: true
        ),
        BuiltinTemplate(
            id: "claude",
            kind: .claude,
            displayName: "Claude",
            subtitle: "受控代理参数与环境变量隔离 · 15 秒漂移熔断",
            candidateBundlePaths: [
                "/Applications/Claude.app",
                "~/Applications/Claude.app"
            ],
            relativeExecutable: "Contents/MacOS/Claude",
            isChromiumBased: true
        ),
        BuiltinTemplate(
            id: "codex",
            kind: .codex,
            displayName: "Codex",
            subtitle: "受控代理参数与环境变量隔离 · 15 秒漂移熔断",
            candidateBundlePaths: [
                "/Applications/Codex.app",
                "~/Applications/Codex.app"
            ],
            relativeExecutable: "Contents/MacOS/Codex",
            isChromiumBased: true
        ),
        BuiltinTemplate(
            id: "antigravity",
            kind: .antigravity,
            displayName: "Antigravity",
            subtitle: "受控代理参数与环境变量隔离 · 15 秒漂移熔断",
            candidateBundlePaths: [
                "/Applications/Antigravity.app",
                "~/Applications/Antigravity.app"
            ],
            relativeExecutable: "Contents/MacOS/Antigravity",
            isChromiumBased: true
        ),
        BuiltinTemplate(
            id: "chatgpt",
            kind: .chatgpt,
            displayName: "ChatGPT",
            subtitle: "代理环境变量隔离 · 推荐搭配全机隧道达内核级零泄露",
            candidateBundlePaths: [
                "/Applications/ChatGPT.app",
                "~/Applications/ChatGPT.app"
            ],
            relativeExecutable: "Contents/MacOS/ChatGPT",
            isChromiumBased: false
        ),
        BuiltinTemplate(
            id: "curl",
            kind: .curl,
            displayName: "系统 curl 检测",
            subtitle: "单次 HTTPS HEAD 隔离探测 · 用完即毁",
            candidateBundlePaths: [
                "/usr/bin/curl"
            ],
            relativeExecutable: "",
            isChromiumBased: false
        )
    ]

    /// 扫描当前 Mac 已安装的受控应用与用户添加的自定义 `.app`。
    public static func discoverInstalledApps(
        customApps: [CustomDesktopApp] = [],
        fileManager: FileManager = .default
    ) -> [DesktopAppDescriptor] {
        var list: [DesktopAppDescriptor] = []

        for tpl in builtinTemplates {
            if tpl.kind == .curl {
                let exec = "/usr/bin/curl"
                list.append(DesktopAppDescriptor(
                    id: tpl.id,
                    kind: .curl,
                    displayName: tpl.displayName,
                    subtitle: tpl.subtitle,
                    bundlePath: exec,
                    executablePath: exec,
                    installed: fileManager.isExecutableFile(atPath: exec),
                    isChromiumBased: false
                ))
                continue
            }

            var foundBundle = ""
            var foundExec = ""
            for rawCandidate in tpl.candidateBundlePaths {
                let expanded = NSString(string: rawCandidate).expandingTildeInPath
                let candidateExec = (expanded as NSString).appendingPathComponent(tpl.relativeExecutable)
                if fileManager.isExecutableFile(atPath: candidateExec) {
                    foundBundle = expanded
                    foundExec = candidateExec
                    break
                }
            }
            list.append(DesktopAppDescriptor(
                id: tpl.id,
                kind: tpl.kind,
                displayName: tpl.displayName,
                subtitle: tpl.subtitle,
                bundlePath: foundBundle.isEmpty ? tpl.candidateBundlePaths[0] : foundBundle,
                executablePath: foundExec,
                installed: !foundExec.isEmpty,
                isChromiumBased: tpl.isChromiumBased
            ))
        }

        for custom in customApps {
            let resolvedExec = resolveBundleExecutable(bundlePath: custom.bundlePath, fileManager: fileManager)
            list.append(DesktopAppDescriptor(
                id: "custom-\(custom.id.uuidString)",
                kind: .custom,
                displayName: custom.displayName,
                subtitle: custom.isChromiumBased ? "自定义应用（Chromium 参数 + 环境变量隔离）" : "自定义应用（代理环境变量隔离）",
                bundlePath: custom.bundlePath,
                executablePath: resolvedExec ?? "",
                installed: resolvedExec != nil,
                isChromiumBased: custom.isChromiumBased,
                customAppID: custom.id
            ))
        }

        return list
    }

    /// 解析 `.app` 包内主可执行文件路径（通过 Info.plist 的 `CFBundleExecutable`）。
    public static func resolveBundleExecutable(bundlePath: String, fileManager: FileManager = .default) -> String? {
        let expanded = NSString(string: bundlePath).expandingTildeInPath
        if fileManager.isExecutableFile(atPath: expanded), !expanded.hasSuffix(".app") {
            return expanded
        }
        let infoPath = (expanded as NSString).appendingPathComponent("Contents/Info.plist")
        guard let dict = NSDictionary(contentsOfFile: infoPath),
              let execName = dict["CFBundleExecutable"] as? String,
              !execName.isEmpty,
              !execName.contains("/"),
              !execName.contains("..") else {
            return nil
        }
        let execPath = ((expanded as NSString).appendingPathComponent("Contents/MacOS") as NSString)
            .appendingPathComponent(execName)
        return fileManager.isExecutableFile(atPath: execPath) ? execPath : nil
    }

    /// 构造 Chrome / Edge 严格无痕隔离启动参数（支持独立中转模式或叠加全机隧道模式）。
    public static func buildChromiumBrowserArguments(
        userDataDir: String,
        localRelayPort: UInt16?,
        region: BrowserRegion?,
        useRemoteDebuggingPipe: Bool,
        initialURL: String
    ) -> [String] {
        var args: [String] = [
            "--user-data-dir=\(userDataDir)",
            "--incognito",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-domain-reliability",
            "--disable-sync",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--metrics-recording-only",
            "--new-window"
        ]

        if let port = localRelayPort {
            args.append("--proxy-server=http://127.0.0.1:\(port)")
            args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
            args.append("--proxy-bypass-list=<-loopback>")
        }

        if let reg = region {
            args.append("--lang=\(reg.language)")
            args.append("--accept-lang=\(reg.acceptLanguageHeader)")
            args.append("-AppleLanguages")
            args.append("(\"\(reg.language)\")")
        }

        if useRemoteDebuggingPipe {
            args.append("--remote-debugging-pipe")
            // 匿名管道接管后先打开空白页完成时区/语言强校验，再由 CDP 导航到目标网址
            args.append("about:blank")
        } else {
            args.append(initialURL)
        }

        return args
    }

    /// 构造 Electron / AI 桌面客户端（Claude / Codex / Antigravity / 自定义 Chromium）隔离启动参数。
    public static func buildDesktopAppArguments(
        isChromiumBased: Bool,
        localRelayPort: UInt16?,
        region: BrowserRegion?
    ) -> [String] {
        guard isChromiumBased else { return [] }
        var args: [String] = [
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
        ]
        if let port = localRelayPort {
            args.append("--proxy-server=http://127.0.0.1:\(port)")
            args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
            args.append("--proxy-bypass-list=<-loopback>")
        }
        if let reg = region {
            args.append("--lang=\(reg.language)")
        }
        return args
    }

    /// 构造受控隔离进程的环境变量（注入本地中转代理、剥离系统旧代理并对齐时区 `TZ` 与 `LANG`）。
    public static func buildIsolatedEnvironment(
        base: [String: String],
        localRelayPort: UInt16?,
        region: BrowserRegion?
    ) -> [String: String] {
        var env = base
        // 清理可能干扰代理路由的既有代理变量
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
            env.removeValue(forKey: key)
        }
        if let port = localRelayPort {
            let httpProxy = "http://127.0.0.1:\(port)"
            let socksProxy = "socks5h://127.0.0.1:\(port)"
            env["HTTP_PROXY"] = httpProxy
            env["HTTPS_PROXY"] = httpProxy
            env["ALL_PROXY"] = socksProxy
            env["http_proxy"] = httpProxy
            env["https_proxy"] = httpProxy
            env["all_proxy"] = socksProxy
            env["NO_PROXY"] = "127.0.0.1,localhost"
            env["no_proxy"] = "127.0.0.1,localhost"
        }
        if let reg = region {
            env["TZ"] = reg.timeZone
            env["LANG"] = reg.posixLocale
            env["LC_ALL"] = reg.posixLocale
        }
        return env
    }

    /// 构造系统 `curl` 单次 HTTPS 隔离探测参数。
    public static func buildCurlArguments(url: URL, localRelayPort: UInt16?) -> [String] {
        var args = [
            "--silent",
            "--show-error",
            "--head",
            "--max-time", "15",
            "--proto", "=https",
            "--proto-redir", "=https",
            "--ipv4",
            "--noproxy", ""
        ]
        if let port = localRelayPort {
            args.append(contentsOf: ["--proxy", "socks5h://127.0.0.1:\(port)"])
        }
        args.append(url.absoluteString)
        return args
    }
}
