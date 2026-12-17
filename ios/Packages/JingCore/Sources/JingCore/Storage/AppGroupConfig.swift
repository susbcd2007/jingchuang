import Foundation
import Security

/// 构建变体类型。
public enum BuildFlavor: String, Sendable {
    case full
    case lite
}

/// 动态解析 Bundle ID、隧道扩展 ID、App Group 与共享 Keychain 组，兼容未签名 IPA 及全能签/轻松签改包名重签场景。
public enum AppGroupConfig {
    private static let fallbackMainBundleID = "com.jingchuang.ios"
    private static let prefixLock = NSLock()
    private static var cachedAppIdentifierPrefix: String?

    public static var buildFlavor: BuildFlavor {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "JingBuildFlavor") as? String,
           let parsed = BuildFlavor(rawValue: raw.lowercased()) {
            return parsed
        }
        return .full
    }

    public static var mainBundleID: String {
        let current = Bundle.main.bundleIdentifier ?? fallbackMainBundleID
        if current.hasSuffix(".tunnel") {
            return String(current.dropLast(".tunnel".count))
        }
        if Bundle.main.bundleURL.pathExtension.lowercased() == "appex",
           let lastDot = current.lastIndex(of: "."),
           lastDot > current.startIndex {
            return String(current[..<lastDot])
        }
        return current
    }

    public static var tunnelBundleID: String {
        resolveTunnelBundleID(
            configured: Bundle.main.object(forInfoDictionaryKey: "JingTunnelBundleID") as? String,
            mainBundleID: mainBundleID
        )
    }

    public static var appGroupID: String {
        resolveAppGroupID(
            configured: Bundle.main.object(forInfoDictionaryKey: "JingAppGroupID") as? String,
            mainBundleID: mainBundleID,
            containerExists: { groupID in
                FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupID) != nil
            }
        )
    }

    /// 运行时动态探测 `AppIdentifierPrefix`（`<TeamID>.`）并构造 `"\(prefix)\(mainBundleID).shared"`；
    /// 仅当 `Info.plist` 中手动配置了合法覆盖值（不以 `.` 开头、不含 `$` 且与当前 Team 前缀一致）时采用覆盖值。
    public static var keychainAccessGroup: String? {
        resolveKeychainAccessGroup(
            buildFlavor: buildFlavor,
            configured: Bundle.main.object(forInfoDictionaryKey: "JingKeychainAccessGroup") as? String,
            mainBundleID: mainBundleID,
            runtimePrefix: { detectAppIdentifierPrefix() }
        )
    }

    /// 优先返回 App Group 共享目录；若当前为免 VPN 轻量版或未配置 App Group（例如单元测试），回退至本地 Application Support 目录。
    public static func sharedDirectoryURL() -> URL {
        if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            let dir = groupURL.appendingPathComponent("JingChuang", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = support.appendingPathComponent("JingChuang", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    public static var hasActiveAppGroupContainer: Bool {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) != nil
    }

    // MARK: - 内部可测解析辅助与运行时 Keychain Prefix 探测

    internal static func resolveTunnelBundleID(configured: String?, mainBundleID: String) -> String {
        if let configured = configured,
           !configured.isEmpty,
           !configured.contains("$"),
           configured.hasPrefix("\(mainBundleID).") {
            return configured
        }
        return "\(mainBundleID).tunnel"
    }

    internal static func resolveAppGroupID(
        configured: String?,
        mainBundleID: String,
        containerExists: (String) -> Bool
    ) -> String {
        if let configured = configured,
           !configured.isEmpty,
           !configured.contains("$"),
           containerExists(configured) {
            return configured
        }
        return "group.\(mainBundleID)"
    }

    internal static func extractAppIdentifierPrefix(from accessGroup: String) -> String? {
        guard let dotIndex = accessGroup.firstIndex(of: ".") else { return nil }
        let teamID = String(accessGroup[..<dotIndex])
        let suffix = accessGroup[accessGroup.index(after: dotIndex)...]
        guard !teamID.isEmpty,
              !suffix.isEmpty,
              !teamID.contains("$"),
              teamID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            return nil
        }
        return "\(teamID)."
    }

    internal static func resolveKeychainAccessGroup(
        buildFlavor: BuildFlavor,
        configured: String?,
        mainBundleID: String,
        runtimePrefix: () -> String?
    ) -> String? {
        guard buildFlavor == .full else { return nil }
        let detectedPrefix = runtimePrefix()
        if let configured = configured,
           !configured.isEmpty,
           !configured.hasPrefix("."),
           !configured.contains("$") {
            if let detectedPrefix = detectedPrefix {
                if configured.hasPrefix(detectedPrefix) {
                    return configured
                }
            } else {
                return configured
            }
        }
        if let prefix = detectedPrefix {
            return "\(prefix)\(mainBundleID).shared"
        }
        return nil
    }

    /// 在 iOS 运行时通过向默认 Keychain 读写轻量探测项提取 `kSecAttrAccessGroup` 中的 `<TeamID>.` 前缀。
    private static func detectAppIdentifierPrefix() -> String? {
        #if os(iOS)
        prefixLock.lock()
        defer { prefixLock.unlock() }
        if let cached = cachedAppIdentifierPrefix {
            return cached
        }

        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.jingchuang.ios.prefix.probe",
            kSecAttrAccount as String: "app_identifier_prefix"
        ]

        var readQuery = baseQuery
        readQuery[kSecReturnAttributes as String] = true
        readQuery[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: AnyObject?
        var status = SecItemCopyMatching(readQuery as CFDictionary, &item)

        if status == errSecItemNotFound {
            var addQuery = baseQuery
            addQuery[kSecValueData as String] = Data()
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            addQuery[kSecReturnAttributes as String] = true
            status = SecItemAdd(addQuery as CFDictionary, &item)
            if status == errSecDuplicateItem {
                status = SecItemCopyMatching(readQuery as CFDictionary, &item)
            }
        }

        SecItemDelete(baseQuery as CFDictionary)

        guard status == errSecSuccess,
              let attrs = item as? [String: Any],
              let accessGroup = attrs[kSecAttrAccessGroup as String] as? String,
              let prefix = extractAppIdentifierPrefix(from: accessGroup) else {
            return nil
        }

        cachedAppIdentifierPrefix = prefix
        return prefix
        #else
        return nil
        #endif
    }
}
