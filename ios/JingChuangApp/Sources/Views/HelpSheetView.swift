import SwiftUI

struct HelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("两种工作模式") {
                    infoRow(
                        title: "1. 全机防泄露 VPN 隧道（推荐）",
                        body: "通过 iOS 系统 `NEPacketTunnelProvider` 接管全机流量，保护 Claude、ChatGPT、Safari 等所有原生 App。强制经所选代理走 Cloudflare DoH（1.1.1.1:443），封堵 IPv6、QUIC（UDP 443）与非白名单 UDP，每 15 秒复核出口一致性。"
                    )
                    infoRow(
                        title: "2. 免 VPN 内置隔离浏览器",
                        body: "每次打开均创建全新非持久化无痕 `WKWebView`，通过 iOS 17 `proxyConfigurations` 绑定至本机回环防漏中转。无需开启系统 VPN 即可独立使用（可与 Shadowrocket 等其他 VPN 互不干扰），关闭即清空全部缓存与 Cookie。"
                    )
                }

                Section("严格黑洞熔断（Kill Switch）") {
                    infoRow(
                        title: "绝不回退蜂窝网络或 Wi-Fi",
                        body: "运行中若检测到 IP 漂移、Cloudflare 与基线不一致、STUN 公网 UDP 异常或网关断联，系统 VPN 不会直接退出（防止后台 App 瞬间切回真实网络），而是切入黑洞模式丢弃全部流量并弹出通知，待你排查后手动关闭或重连。"
                    )
                }

                Section("iOS 平台客观边界") {
                    infoRow(
                        title: "系统 VPN 互斥",
                        body: "iOS 同一时间仅允许 1 个活跃 VPN；开启净窗全机隧道会自动停用 Shadowrocket/Clash 等其他 VPN。如需共存，可不开全机隧道而改用「隔离浏览器」标签页。"
                    )
                    infoRow(
                        title: "隔离浏览器时区与语言同步",
                        body: "隔离浏览器会在页面最早期向主帧与全部子帧注入出口地区的时区与语言，并在严格模式下禁用 WebRTC；受限于 WebKit 沙盒机制，网页独立拉起的 Web Worker 无法从应用层底层覆写，但网络出口始终受回环中转 100% 锁定。"
                    )
                    infoRow(
                        title: "住宅凭据安全",
                        body: "账号与密码加密存储在 iOS 系统 Keychain 中，绝不明文落盘。由于普通 RFC 1929 SOCKS5 认证为明文传输，建议定期在服务商后台轮换住宅密码。"
                    )
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("净窗 iOS 使用说明")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }

    private func infoRow(title: String, body: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.subheadline.weight(.semibold))
            Text(body)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 3)
    }
}
