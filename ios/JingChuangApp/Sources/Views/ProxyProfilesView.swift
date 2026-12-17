import SwiftUI
import JingCore

struct ProxyProfilesView: View {
    private enum EditorTarget: Identifiable {
        case create
        case edit(ProxyProfile)

        var id: String {
            switch self {
            case .create: return "create"
            case .edit(let p): return p.id.uuidString
            }
        }

        var profile: ProxyProfile? {
            switch self {
            case .create: return nil
            case .edit(let p): return p
            }
        }
    }

    @Bindable var appState: AppState
    @State private var editorTarget: EditorTarget?
    @State private var deleteTarget: ProxyProfile?

    var body: some View {
        NavigationStack {
            Group {
                if appState.profiles.isEmpty {
                    emptyStateView
                } else {
                    List {
                        Section {
                            ForEach(appState.profiles) { profile in
                                profileRow(profile)
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        appState.selectProfile(profile.id)
                                    }
                                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                        Button(role: .destructive) {
                                            deleteTarget = profile
                                        } label: {
                                            Label("删除", systemImage: "trash")
                                        }
                                        Button {
                                            editorTarget = .edit(profile)
                                        } label: {
                                            Label("编辑", systemImage: "pencil")
                                        }
                                        .tint(JingTheme.accent)
                                    }
                            }
                        } header: {
                            Text("已保存的代理路线（点击选中）")
                        } footer: {
                            Text("所有账号密码均使用系统 Keychain 硬件加密保存，绝不明文写入配置文件。更换运行中路线前请先停止 VPN 隧道。")
                        }
                    }
                    .listStyle(.insetGrouped)
                }
            }
            .navigationTitle("代理路线")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        editorTarget = .create
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                    }
                    .accessibilityLabel("新增代理路线")
                }
            }
            .sheet(item: $editorTarget) { target in
                ProxyProfileEditorSheet(appState: appState, editing: target.profile)
            }
            .confirmationDialog(
                "确认删除代理路线？",
                isPresented: Binding(
                    get: { deleteTarget != nil },
                    set: { if !$0 { deleteTarget = nil } }
                ),
                titleVisibility: .visible
            ) {
                if let target = deleteTarget {
                    Button("删除「\(target.name)」并清除钥匙串凭据", role: .destructive) {
                        appState.deleteProfile(target.id)
                        deleteTarget = nil
                    }
                }
                Button("取消", role: .cancel) {
                    deleteTarget = nil
                }
            }
        }
    }

    private func profileRow(_ profile: ProxyProfile) -> some View {
        let isSelected = (profile.id == appState.selectedProfileID)
        return HStack(spacing: 12) {
            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                .font(.title3)
                .foregroundStyle(isSelected ? JingTheme.accent : .secondary)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(profile.name)
                        .font(.body.weight(.semibold))
                    Text(profile.kind.shortBadge)
                        .font(.caption2.weight(.bold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(profile.kind == .residentialSocks5 ? JingTheme.mintSoft : Color(uiColor: .tertiarySystemFill))
                        .foregroundStyle(profile.kind == .residentialSocks5 ? JingTheme.accentDark : .secondary)
                        .clipShape(Capsule())
                }
                Text(profile.endpointSummary)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                Text("\(profile.effectiveUdpMode.displayName) · \(profile.hasPassword ? "Keychain 已加密凭据" : "无认证")")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                editorTarget = .edit(profile)
            } label: {
                Image(systemName: "slider.horizontal.3")
                    .foregroundStyle(.secondary)
                    .padding(6)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("编辑路线 \(profile.name)")
        }
        .padding(.vertical, 4)
    }

    private var emptyStateView: some View {
        VStack(spacing: 16) {
            Image(systemName: "network.badge.shield.half.filled")
                .font(.system(size: 52))
                .foregroundStyle(JingTheme.accent)
            Text("尚未添加住宅或代理路线")
                .font(.headline)
            Text("点击下方按钮添加住宅 SOCKS5 专线（推荐）或通用 HTTP / SOCKS5 代理，凭据将加密存入系统钥匙串。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)
            Button {
                editorTarget = .create
            } label: {
                Label("添加首条住宅专线", systemImage: "plus")
                    .font(.headline)
                    .padding(.horizontal, 18)
                    .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .tint(JingTheme.accent)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(uiColor: .systemGroupedBackground))
    }
}
