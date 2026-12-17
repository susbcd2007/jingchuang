import SwiftUI
import JingCore

struct ProxyProfileEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var appState: AppState
    let editing: ProxyProfile?

    @State private var name: String = ""
    @State private var kind: ProxyKind = .residentialSocks5
    @State private var host: String = ""
    @State private var portText: String = ""
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var udpMode: UdpPolicyMode = .residentialStun
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                if let err = errorMessage {
                    Section {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(JingTheme.danger)
                    }
                }

                Section("路线名称与类型") {
                    TextField("例如：美国弗吉尼亚住宅 1 号", text: $name)
                    Picker("代理类型", selection: $kind) {
                        ForEach(ProxyKind.allCases) { item in
                            Text(item.displayName).tag(item)
                        }
                    }
                    .onChange(of: kind) { _, newKind in
                        if !newKind.supportsControlledStunUdp {
                            udpMode = .blockAll
                        } else if editing == nil {
                            udpMode = newKind == .residentialSocks5 ? .residentialStun : .blockAll
                        }
                    }
                }

                Section {
                    TextField(
                        kind.requiresStrictPublicIPv4Host ? "住宅网关公网 IPv4（如 38.x.x.x）" : "代理公网 IPv4 或公网域名",
                        text: $host
                    )
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                    .keyboardType(.asciiCapable)

                    TextField("端口（1 - 65535）", text: $portText)
                        .keyboardType(.numberPad)
                } header: {
                    Text("网关地址")
                } footer: {
                    if kind.requiresStrictPublicIPv4Host {
                        Text("住宅专线强制填写标准公网 IPv4，避免连接住宅网关前向系统 DNS 暴露查询。")
                    } else {
                        Text("若填写公网域名，启动全机 VPN 前会自动锁定其公网 IPv4 并排除出 TUN 路由防止回环。")
                    }
                }

                Section {
                    TextField(kind.requiresAuth ? "用户名（必填）" : "用户名（无认证可留空）", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)

                    SecureField(
                        editing != nil && editing?.hasPassword == true
                            ? "留空则保留原钥匙串密码（改地址/账号需重填）"
                            : (kind.requiresAuth ? "密码（必填，存入 Keychain）" : "密码（无认证可留空）"),
                        text: $password
                    )
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled(true)
                } header: {
                    Text("认证凭据（系统 Keychain 加密）")
                } footer: {
                    Text("为防旧密码被误发往新网关，更换地址、端口或用户名时必须重新输入密码。")
                }

                Section {
                    Picker("UDP 策略", selection: $udpMode) {
                        ForEach(UdpPolicyMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .disabled(!kind.supportsControlledStunUdp)

                    Text(kind.supportsControlledStunUdp ? udpMode.detailText : "HTTP CONNECT 代理不支持 UDP 转发，已自动锁定为严格拦截全部 UDP。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } header: {
                    Text("UDP 与防漏策略")
                }
            }
            .navigationTitle(editing == nil ? "新增代理路线" : "编辑代理路线")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") { save() }
                        .fontWeight(.semibold)
                }
            }
            .onAppear {
                if let p = editing {
                    name = p.name
                    kind = p.kind
                    host = p.host
                    portText = String(p.port)
                    username = p.username
                    password = ""
                    udpMode = p.effectiveUdpMode
                }
            }
        }
    }

    private func save() {
        errorMessage = nil
        guard let portNum = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)), portNum >= 1 else {
            errorMessage = "端口须为 1 到 65535 之间的整数。"
            return
        }
        do {
            try appState.upsertProfile(
                existingID: editing?.id,
                name: name,
                kind: kind,
                host: host,
                port: portNum,
                username: username,
                passwordInput: password,
                udpMode: kind.supportsControlledStunUdp ? udpMode : .blockAll
            )
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
