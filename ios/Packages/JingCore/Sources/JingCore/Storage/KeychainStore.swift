import Foundation
import Security

/// 凭据安全存储协议，便于主程序、隧道扩展与离线单元测试解耦。
public protocol CredentialStoring: Sendable {
    func save(credentials: ProxyCredentials, for profileID: UUID) throws
    func load(for profileID: UUID) throws -> ProxyCredentials?
    func delete(for profileID: UUID) throws
    func persistentPasswordRef(for profileID: UUID) -> Data?
}

public extension CredentialStoring {
    func persistentPasswordRef(for profileID: UUID) -> Data? { nil }
}

/// 基于 iOS / macOS Keychain 的加密凭据存储（对应 Windows 版的 DPAPI CurrentUser 加密文件）。
/// 同时兼容两种跨进程安全共享通道：
/// 1. `keychain-access-groups`（Xcode / 完整证书签名）；
/// 2. `NETunnelProviderProtocol.passwordReference`（`kSecReturnPersistentRef` 系统授权持久引用，即便第三方重签工具剥离了 `keychain-access-groups` 也可零明文落盘安全交付给 `NEPacketTunnelProvider`）。
public final class KeychainStore: CredentialStoring, @unchecked Sendable {
    private let service: String
    private let passwordRefService: String
    private let accessGroup: String?

    public init(service: String = "com.jingchuang.ios.credentials", accessGroup: String? = nil) {
        self.service = service
        self.passwordRefService = service + ".vpnref"
        self.accessGroup = accessGroup
    }

    public func save(credentials: ProxyCredentials, for profileID: UUID) throws {
        let account = profileID.uuidString
        let payload = "\(credentials.username)\n\(credentials.password)"
        guard let data = payload.data(using: .utf8),
              let passData = credentials.password.data(using: .utf8) else {
            throw JingError.storageFailed("无法编码代理凭据。")
        }

        try? delete(for: profileID)

        // 1. 写入完整凭据记录（若配置了 accessGroup 但重签证书缺少该权限，自动回退默认 Keychain 避免崩溃）
        try addItem(service: service, account: account, data: data)
        // 2. 单独写入供 `NEVPNProtocol.passwordReference` 使用的密码条目
        try addItem(service: passwordRefService, account: account, data: passData)
    }

    public func load(for profileID: UUID) throws -> ProxyCredentials? {
        let account = profileID.uuidString
        guard let data = try copyData(service: service, account: account) else {
            return nil
        }
        guard let text = String(data: data, encoding: .utf8),
              let splitIndex = text.firstIndex(of: "\n") else {
            throw JingError.credentialsUnreadable
        }
        let user = String(text[..<splitIndex])
        let pass = String(text[text.index(after: splitIndex)...])
        return ProxyCredentials(username: user, password: pass)
    }

    public func delete(for profileID: UUID) throws {
        let account = profileID.uuidString
        deleteItem(service: service, account: account)
        deleteItem(service: passwordRefService, account: account)
    }

    /// 获取供 `NETunnelProviderProtocol.passwordReference` 传递的 Keychain 持久引用（不含明文密码）。
    public func persistentPasswordRef(for profileID: UUID) -> Data? {
        let account = profileID.uuidString
        if let group = accessGroup, !group.isEmpty,
           let ref = copyPersistentRef(service: passwordRefService, account: account, group: group) {
            return ref
        }
        return copyPersistentRef(service: passwordRefService, account: account, group: nil)
    }

    /// 在 `NEPacketTunnelProvider` 内通过系统传入的 `protocolConfiguration.passwordReference` 读取钥匙串密码。
    public static func loadPassword(fromPersistentRef ref: Data) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecValuePersistentRef as String: ref,
            kSecReturnData as String: true
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess,
              let data = result as? Data,
              let password = String(data: data, encoding: .utf8) else {
            return nil
        }
        return password
    }

    // MARK: - 内部 Keychain 封装

    private func addItem(service: String, account: String, data: Data) throws {
        var status = addItemOnce(service: service, account: account, data: data, group: accessGroup)
        if status == errSecMissingEntitlement, accessGroup != nil {
            status = addItemOnce(service: service, account: account, data: data, group: nil)
        }
        guard status == errSecSuccess else {
            throw JingError.storageFailed("无法保存加密凭据到系统钥匙串（状态码：\(status)）。")
        }
    }

    private func addItemOnce(service: String, account: String, data: Data, group: String?) -> OSStatus {
        let base = makeQuery(service: service, account: account, group: group)
        var query = base
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        var status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            SecItemDelete(base as CFDictionary)
            status = SecItemAdd(query as CFDictionary, nil)
        }
        return status
    }

    private func copyData(service: String, account: String) throws -> Data? {
        if let group = accessGroup, !group.isEmpty {
            var query = makeQuery(service: service, account: account, group: group)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            if status == errSecSuccess, let data = result as? Data {
                return data
            }
            if status != errSecItemNotFound && status != errSecMissingEntitlement {
                throw JingError.credentialsUnreadable
            }
        }
        var fallback = makeQuery(service: service, account: account, group: nil)
        fallback[kSecReturnData as String] = true
        fallback[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(fallback as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw JingError.credentialsUnreadable
        }
        return data
    }

    private func copyPersistentRef(service: String, account: String, group: String?) -> Data? {
        var query = makeQuery(service: service, account: account, group: group)
        query[kSecReturnPersistentRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let ref = result as? Data else {
            return nil
        }
        return ref
    }

    private func deleteItem(service: String, account: String) {
        if let group = accessGroup, !group.isEmpty {
            SecItemDelete(makeQuery(service: service, account: account, group: group) as CFDictionary)
        }
        SecItemDelete(makeQuery(service: service, account: account, group: nil) as CFDictionary)
    }

    private func makeQuery(service: String, account: String, group: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        if let group = group, !group.isEmpty {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}

/// 内存凭据库（专用于单元测试，绝不用于生产落盘）。
public final class InMemoryCredentialStore: CredentialStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var map: [UUID: ProxyCredentials] = [:]

    public init() {}

    public func save(credentials: ProxyCredentials, for profileID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        map[profileID] = credentials
    }

    public func load(for profileID: UUID) throws -> ProxyCredentials? {
        lock.lock()
        defer { lock.unlock() }
        return map[profileID]
    }

    public func delete(for profileID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        map.removeValue(forKey: profileID)
    }
}
