import Foundation
import Security

/// 凭据安全存储协议，便于主程序与离线单元测试解耦。
public protocol CredentialStoring: Sendable {
    func save(credentials: ProxyCredentials, for profileID: UUID) throws
    func load(for profileID: UUID) throws -> ProxyCredentials?
    func delete(for profileID: UUID) throws
}

/// 基于 macOS 原生 Keychain（登录钥匙串）的加密凭据存储（对应 Windows DPAPI 与 iOS Keychain）。
/// 兼容开源无付费证书 Ad-Hoc 签名与正式 Developer ID 签名，绝不明文落盘或写入日志。
public final class KeychainStore: CredentialStoring, @unchecked Sendable {
    private let service: String
    private let accessGroup: String?

    public init(service: String = "com.jingchuang.macos.credentials", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func save(credentials: ProxyCredentials, for profileID: UUID) throws {
        let account = profileID.uuidString
        let payload = "\(credentials.username)\n\(credentials.password)"
        guard let data = payload.data(using: .utf8) else {
            throw JingError.storageFailed("无法编码代理凭据。")
        }

        try? delete(for: profileID)
        try addItem(service: service, account: account, data: data)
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
    }

    // MARK: - 内部 Keychain 封装

    private func addItem(service: String, account: String, data: Data) throws {
        var query = makeQuery(service: service, account: account, group: accessGroup)
        query[kSecValueData as String] = data
        query[kSecAttrLabel as String] = "净窗 macOS 代理凭据"
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        var status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecMissingEntitlement, accessGroup != nil {
            var fallback = makeQuery(service: service, account: account, group: nil)
            fallback[kSecValueData as String] = data
            fallback[kSecAttrLabel as String] = "净窗 macOS 代理凭据"
            fallback[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(fallback as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw JingError.storageFailed("无法保存加密凭据到 macOS 钥匙串（状态码：\(status)）。")
        }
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
