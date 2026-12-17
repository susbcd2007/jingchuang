import Foundation

/// 持久化档案文件结构（仅存非敏感元数据、应用设置与自定义应用列表，凭据全部隔离在 macOS Keychain）。
public struct StoredWorkspace: Codable, Equatable, Sendable {
    public var profiles: [ProxyProfile]
    public var selectedProfileID: UUID?
    public var settings: AppSettings

    public init(
        profiles: [ProxyProfile] = [],
        selectedProfileID: UUID? = nil,
        settings: AppSettings = AppSettings()
    ) {
        self.profiles = profiles
        self.selectedProfileID = selectedProfileID
        self.settings = settings
    }
}

/// 管理多组代理路线、安全偏好设置、运行态快照与加密凭据协调。
public final class ProfileStore: @unchecked Sendable {
    private let directoryURL: URL
    private let credentials: CredentialStoring
    private let lock = NSLock()
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public var workspaceFileURL: URL {
        directoryURL.appendingPathComponent("profiles.v1.json")
    }

    public var runtimeStateFileURL: URL {
        directoryURL.appendingPathComponent("tunnel_state.v1.json")
    }

    public init(
        directoryURL: URL = AppGroupConfig.appSupportDirectoryURL(),
        credentials: CredentialStoring = KeychainStore()
    ) {
        self.directoryURL = directoryURL
        self.credentials = credentials
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        self.encoder = enc
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    public func loadWorkspace() -> StoredWorkspace {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: workspaceFileURL),
              let ws = try? decoder.decode(StoredWorkspace.self, from: data) else {
            return StoredWorkspace()
        }
        return ws
    }

    public func saveWorkspace(_ workspace: StoredWorkspace) throws {
        lock.lock()
        defer { lock.unlock() }
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        let data = try encoder.encode(workspace)
        try data.write(to: workspaceFileURL, options: [.atomic])
    }

    /// 新增或更新一条代理路线，复刻桌面版防误发旧密码原则：
    /// 更换网关地址、端口、协议类型或用户名时必须重新填写密码。
    @discardableResult
    public func upsertProfile(
        existingID: UUID? = nil,
        name: String,
        kind: ProxyKind,
        host: String,
        port: UInt16,
        username: String,
        passwordInput: String,
        udpMode: UdpPolicyMode
    ) throws -> ProxyProfile {
        var workspace = loadWorkspace()
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)

        let existing = existingID.flatMap { id in workspace.profiles.first(where: { $0.id == id }) }
        let profileID = existing?.id ?? UUID()

        let finalCredentials: ProxyCredentials?
        if let old = existing {
            let endpointChanged = old.host.caseInsensitiveCompare(trimmedHost) != .orderedSame
                || old.port != port
                || old.kind != kind
            if endpointChanged {
                if kind.requiresAuth && passwordInput.isEmpty {
                    throw JingError.invalidProfile("更换网关、端口或协议类型时，请重新填写账号与密码。")
                }
                if !trimmedUser.isEmpty && passwordInput.isEmpty {
                    throw JingError.invalidProfile("更换网关或端口时，若启用认证请重新填写密码。")
                }
                finalCredentials = (!trimmedUser.isEmpty || !passwordInput.isEmpty)
                    ? ProxyCredentials(username: trimmedUser, password: passwordInput)
                    : nil
            } else if passwordInput.isEmpty {
                if trimmedUser.isEmpty {
                    if kind.requiresAuth {
                        throw JingError.invalidProfile("住宅专线必须填写用户名和密码。")
                    }
                    finalCredentials = nil
                } else if trimmedUser == old.username, let saved = try credentials.load(for: old.id) {
                    finalCredentials = saved
                } else {
                    throw JingError.invalidProfile("更换账号时，请同时填写新密码。")
                }
            } else {
                finalCredentials = ProxyCredentials(username: trimmedUser, password: passwordInput)
            }
        } else {
            if trimmedUser.isEmpty && passwordInput.isEmpty {
                if kind.requiresAuth {
                    throw JingError.invalidProfile("住宅专线必须填写用户名和密码。")
                }
                finalCredentials = nil
            } else {
                finalCredentials = ProxyCredentials(username: trimmedUser, password: passwordInput)
            }
        }

        if let creds = finalCredentials {
            try creds.validate(for: kind)
        }

        let now = Date()
        let profile = ProxyProfile(
            id: profileID,
            name: trimmedName,
            kind: kind,
            host: trimmedHost,
            port: port,
            username: finalCredentials?.username ?? "",
            hasPassword: finalCredentials != nil,
            udpMode: udpMode,
            createdAt: existing?.createdAt ?? now,
            updatedAt: now
        )
        try profile.validateMetadata()

        if let creds = finalCredentials {
            try credentials.save(credentials: creds, for: profileID)
        } else {
            try credentials.delete(for: profileID)
        }

        if let idx = workspace.profiles.firstIndex(where: { $0.id == profileID }) {
            workspace.profiles[idx] = profile
        } else {
            workspace.profiles.append(profile)
        }
        if workspace.selectedProfileID == nil {
            workspace.selectedProfileID = profileID
        }
        try saveWorkspace(workspace)
        return profile
    }

    public func deleteProfile(id: UUID) throws {
        var workspace = loadWorkspace()
        workspace.profiles.removeAll { $0.id == id }
        if workspace.selectedProfileID == id {
            workspace.selectedProfileID = workspace.profiles.first?.id
        }
        try? credentials.delete(for: id)
        try saveWorkspace(workspace)
    }

    public func selectProfile(id: UUID) throws {
        var workspace = loadWorkspace()
        guard workspace.profiles.contains(where: { $0.id == id }) else {
            throw JingError.invalidProfile("所选代理路线不存在。")
        }
        workspace.selectedProfileID = id
        try saveWorkspace(workspace)
    }

    public func updateSettings(_ settings: AppSettings) throws {
        var workspace = loadWorkspace()
        workspace.settings = settings
        try saveWorkspace(workspace)
    }

    public func addCustomApp(_ app: CustomDesktopApp) throws {
        var workspace = loadWorkspace()
        if !workspace.settings.customApps.contains(where: { $0.bundlePath == app.bundlePath }) {
            workspace.settings.customApps.append(app)
            try saveWorkspace(workspace)
        }
    }

    public func removeCustomApp(id: UUID) throws {
        var workspace = loadWorkspace()
        workspace.settings.customApps.removeAll { $0.id == id }
        try saveWorkspace(workspace)
    }

    public func loadCredentials(for profileID: UUID) throws -> ProxyCredentials? {
        try credentials.load(for: profileID)
    }

    public func loadSelectedProfile() -> ProxyProfile? {
        let ws = loadWorkspace()
        if let id = ws.selectedProfileID, let match = ws.profiles.first(where: { $0.id == id }) {
            return match
        }
        return ws.profiles.first
    }

    public func saveRuntimeState(_ state: TunnelRuntimeState) {
        lock.lock()
        defer { lock.unlock() }
        try? FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        if let data = try? encoder.encode(state) {
            try? data.write(to: runtimeStateFileURL, options: [.atomic])
        }
    }

    public func loadRuntimeState() -> TunnelRuntimeState {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: runtimeStateFileURL),
              let state = try? decoder.decode(TunnelRuntimeState.self, from: data) else {
            return TunnelRuntimeState()
        }
        return state
    }
}
