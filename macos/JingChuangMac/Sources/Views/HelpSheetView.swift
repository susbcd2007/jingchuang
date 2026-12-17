import SwiftUI

/// 安全模型、三合一边界与开源 DMG 首次打开指引。
struct HelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("净窗 macOS 安全架构与使用说明")
                    .font(.title3.bold())
                Spacer()
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    section(
                        title: "1. 三合一防泄露层级说明",
                        body: """
                        • 全机防泄露隧道（内核最高级）：按需弹窗一次管理员授权，通过内嵌 hev-socks5-tunnel 创建 utun 虚拟网卡，将系统 DNS 内存态重定向至 10.8.0.53（强制经住宅代理走 Cloudflare DoH），并挂载 pf 防火墙锚点 com.apple/000.jingchuang 阻断全部非网关直连 IPv4、全部 IPv6 与外部 53 端口。触发漂移或切网时自动进入黑洞熔断，绝不回退本机真实宽带；关闭隧道或退出净窗即彻底退出特权助手并还原网络，不在 /Library/LaunchDaemons 残留任何常驻服务。
                        • 桌面应用隔离启动器（免管理员密码）：支持一键隔离启动 Chrome / Edge（独立临时无痕 Profile + 匿名管道 --remote-debugging-pipe 同步主页面与 Worker 时区/语言 + 禁 QUIC + --host-resolver-rules）以及 Claude / Codex / Antigravity / ChatGPT / curl。注意：不开启全机隧道时该模式依赖应用层代理参数约束；若同时开启全机隧道，将自动进入「内核零泄露 + 独立无痕与时区对齐」叠加模式。
                        • 内置无痕隔离浏览器（免管理员密码）：基于 macOS 14 原生 WKWebsiteDataStore.nonPersistent() 与 proxyConfigurations，关闭会话即销毁全部 Cookie 与缓存，并默认屏蔽 WebRTC。
                        """
                    )

                    section(
                        title: "2. 物理网卡绑定与切网保护",
                        body: """
                        • 净窗自动过滤 utun / awdl0 / llw0 / bridge0 / anpi / lo0 等虚拟接口，锁定默认主物理网口并以 IP_BOUND_IF 绑定出站套接字，避免全机隧道环路与跨网卡串流。
                        • 如需与 Windows 2.7 一致的“多物理网卡直接拒绝启动”严格策略，可在「代理与设置」中开启「严格单物理网卡模式」。
                        """
                    )

                    section(
                        title: "3. 开源未公证 DMG 首次运行说明",
                        body: """
                        • 如通过 GitHub Actions 开源编译的未公证 DMG 安装，首次双击若提示“无法验证开发者”，请在终端对拖入“应用程序”的净窗执行一次：
                          xattr -dr com.apple.quarantine "/Applications/JingChuang.app"
                        • 若曾因系统强制断电导致网络异常，可直接点击控制中心的「修复系统网络与 DNS」按钮一键还原。
                        """
                    )
                }
            }
        }
        .padding(20)
        .frame(width: 600, height: 500)
    }

    private func section(title: String, body: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.headline)
                .foregroundStyle(JingTheme.accent)
            Text(body)
                .font(.callout)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .jingCard()
    }
}
