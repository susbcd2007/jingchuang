import SwiftUI
import JingCore

/// 新增或编辑代理路线弹窗（完整复刻防误发旧密码原则：换网关/端口/协议/账号时必须重输密码）。
struct ProxyProfileEditorSheet: View {
    let existing: ProxyProfile?
    let onSave: (String, ProxyKind, String, UInt16, String, String, UdpPolicyMode) throws -> Void

    @Environment(\.dismiss) private var dismiss

    @State private var name: String = ""
    @State private var kind: ProxyKind = .residentialSocks5
    @State private var host: String = ""
    @State private var portText: String = "1080"
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var udpMode: UdpPolicyMode = .residentialStun
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text(existing == nil ? "新增代理路线" : "编辑代理路线")
                    .font(.title3.bold())
                Spacer()
                Button("取消") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            Form {
                TextField("路线名称（如：美国弗吉尼亚住宅）", text: $name)

                Picker("代理协议", selection: $kind) {
                    ForEach(ProxyKind.allCases) { item in
                        Text(item.displayName).tag(item)
                    }
                }
                .onChange(of: kind) { _, newKind in
                    if !newKind.supportsControlledStunUdp {
                        udpMode = .blockAll
                    }
                }

                TextField(
                    kind.requiresStrictPublicIPv4Host ? "住宅网关公网 IPv4（如 38.147.20.11）" : "代理主机（公网 IPv4 或域名）",
                    text: $host
                )

                TextField("端口（1–65535）", text: $portText)

                TextField(kind.requiresAuth ? "用户名（必填）" : "用户名（可选）", text: $username)

                SecureField(
                    existing == nil ? "密码（保存至 macOS 钥匙串）" : "密码（不改地址和账号时留空可沿用原密码）",
                    text: $password
                )

                if kind.supportsControlledStunUdp {
                    Picker("UDP 策略", selection: $udpMode) {
                        ForEach(UdpPolicyMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    Text(udpMode.detailText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("HTTP CONNECT 代理将自动启用「严格拦截全部 UDP」。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)

            if let err = errorMessage {
                Text(err)
                    .font(.callout)
                    .foregroundStyle(JingTheme.danger)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(JingTheme.dangerSoft)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            HStack {
                Text("敏感密码绝不写入 JSON 或日志，仅通过 macOS Keychain 加密保存。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("加密保存") {
                    save()
                }
                .buttonStyle(.borderedProminent)
                .tint(JingTheme.accent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 500)
        .onAppear {
            if let old = existing {
                name = old.name
                kind = old.kind
                host = old.host
                portText = String(old.port)
                username = old.username
                udpMode = old.udpMode
            }
        }
    }

    private func save() {
        errorMessage = nil
        guard let portNum = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)), portNum >= 1 else {
            errorMessage = "请填写 1 到 65535 之间的有效端口号。"
            return
        }
        do {
            try onSave(name, kind, host, portNum, username, password, udpMode)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
