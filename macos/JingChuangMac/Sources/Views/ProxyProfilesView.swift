import SwiftUI
import JingCore

/// 多组代理路线管理与 macOS 安全偏好设置页面。
struct ProxyProfilesView: View {
    @Bindable var appState: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                profilesSection
                securityPreferencesSection
            }
            .padding(24)
        }
        .navigationTitle("代理路线与安全设置")
    }

    private var profilesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("代理出口路线")
                        .font(.headline)
                    Text("主推纯住宅 SOCKS5（强制公网 IPv4 + RFC 1929 防降级），凭据仅由 macOS Keychain 加密保管。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    appState.editingProfile = nil
                    appState.showProfileEditor = true
                } label: {
                    Label("新增路线", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .tint(JingTheme.accent)
            }

            if appState.workspace.profiles.isEmpty {
                VStack(spacing: 8) {
                    Text("当前无任何代理路线")
                        .font(.callout.bold())
                    Text("点击右上角「新增路线」，填入你的住宅 SOCKS5 网关公网 IPv4、端口、账号与密码。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(24)
                .background(JingTheme.windowBackground.opacity(0.6))
                .clipShape(RoundedRectangle(cornerRadius: 10))
            } else {
                ForEach(appState.workspace.profiles) { profile in
                    profileRow(profile)
                }
            }
        }
        .jingCard()
    }

    private func profileRow(_ profile: ProxyProfile) -> some View {
        let isSelected = (appState.selectedProfile?.id == profile.id)
        return HStack(spacing: 12) {
            Button {
                appState.selectProfile(profile)
            } label: {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? JingTheme.accent : .secondary)
            }
            .buttonStyle(.borderless)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(profile.name)
                        .font(.subheadline.bold())
                    Text(profile.kind.shortBadge)
                        .font(.caption2.bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(JingTheme.mintSoft)
                        .foregroundStyle(JingTheme.accentDark)
                        .clipShape(Capsule())
                    Text(profile.effectiveUdpMode.displayName)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Text("\(profile.endpointSummary) · 账号：\(profile.username.isEmpty ? "无认证" : profile.username)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button("编辑") {
                appState.editingProfile = profile
                appState.showProfileEditor = true
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button(role: .destructive) {
                appState.deleteProfile(profile)
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(12)
        .background(isSelected ? JingTheme.accent.opacity(0.08) : JingTheme.windowBackground.opacity(0.5))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(isSelected ? JingTheme.accent.opacity(0.45) : Color.clear, lineWidth: 1)
        )
    }

    private var securityPreferencesSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("安全与隔离偏好")
                .font(.headline)

            Toggle(isOn: Binding(
                get: { appState.workspace.settings.strictSinglePhysicalNIC },
                set: { val in appState.updateSettings { $0.strictSinglePhysicalNIC = val } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("严格单物理网卡模式（对标 Windows 净窗 2.7）")
                        .font(.subheadline.bold())
                    Text("开启后若 Mac 同时连着 Wi-Fi 与有线以太网将拒绝启动；关闭时默认自动锁定主路由物理网口（IP_BOUND_IF）并在切网时立即熔断。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            Toggle(isOn: Binding(
                get: { appState.workspace.settings.browserSyncLocaleAndTimezone },
                set: { val in appState.updateSettings { $0.browserSyncLocaleAndTimezone = val } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("自动同步出口地区时区与首选语言")
                        .font(.subheadline.bold())
                    Text("隔离启动 Chrome / Edge 时通过匿名管道（--remote-debugging-pipe）同步主页面与 Worker 时区；内置浏览器通过早期脚本注入。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            Toggle(isOn: Binding(
                get: { appState.workspace.settings.browserBlockWebRTC },
                set: { val in appState.updateSettings { $0.browserBlockWebRTC = val } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("内置隔离浏览器严格屏蔽 WebRTC")
                        .font(.subheadline.bold())
                    Text("在文档最早期禁用 RTCPeerConnection，杜绝任何局域网或旁路 UDP IP 泄露。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            Toggle(isOn: Binding(
                get: { appState.workspace.settings.verifyAppCodeSignature },
                set: { val in appState.updateSettings { $0.verifyAppCodeSignature = val } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("启动外部应用前执行 codesign 离线签名校验")
                        .font(.subheadline.bold())
                    Text("验证 Chrome / Edge / AI 客户端的签名完整性，防止启动被篡改的应用副本。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .jingCard()
    }
}
