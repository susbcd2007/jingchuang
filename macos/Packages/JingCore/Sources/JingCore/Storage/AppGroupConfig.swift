import Foundation

/// macOS 应用路径、内嵌助手二进制定位与会话临时目录配置。
public enum AppGroupConfig {
    public static let defaultMainBundleID = "com.jingchuang.macos"

    public static var mainBundleID: String {
        Bundle.main.bundleIdentifier ?? defaultMainBundleID
    }

    /// 持久化工作区目录（`~/Library/Application Support/JingChuang-macOS`），仅存放非敏感配置元数据。
    public static func appSupportDirectoryURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("JingChuang-macOS", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// 隔离浏览器/桌面应用的临时无痕会话根目录（每次启动独立子目录，关闭即彻底销毁）。
    public static func isolatedSessionsRootURL() -> URL {
        let dir = appSupportDirectoryURL().appendingPathComponent("IsolatedSessions", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// 定位打包在 `JingChuang.app/Contents/Helpers/` 内的配套辅助二进制。
    public static func bundledHelperURL(named binaryName: String) -> URL? {
        let fm = FileManager.default
        let bundleURL = Bundle.main.bundleURL

        let candidates: [URL] = [
            bundleURL.appendingPathComponent("Contents/Helpers/\(binaryName)"),
            bundleURL.appendingPathComponent("Contents/Resources/Helpers/\(binaryName)"),
            bundleURL.appendingPathComponent("Contents/MacOS/\(binaryName)")
        ]
        for url in candidates where fm.isExecutableFile(atPath: url.path) {
            return url
        }
        return nil
    }

    public static var tunnelHelperURL: URL? {
        bundledHelperURL(named: "jing-tunnel-helper")
    }

    public static var hevTunnelBinaryURL: URL? {
        bundledHelperURL(named: "hev-socks5-tunnel")
    }
}
