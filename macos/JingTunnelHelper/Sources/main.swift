import Foundation
import Darwin
import JingCore

/// `jing-tunnel-helper` CLI 入口（打包于 `JingChuang.app/Contents/Helpers/jing-tunnel-helper`）。
/// 按需通过 macOS 管理员授权临时启动，关闭隧道后彻底退出，不在 `/Library/LaunchDaemons` 留任何常驻服务。
private enum HelperEntry {
    static let version = "1.0.0"

    static func main() -> Int32 {
        let args = CommandLine.arguments
        guard args.count >= 2 else {
            fputs("Usage: jing-tunnel-helper [--version | --recover | --daemonize --config <path> | --serve --config <path>]\n", stderr)
            return 2
        }

        switch args[1] {
        case "--version":
            print("jing-tunnel-helper \(version)")
            return 0

        case "--recover":
            guard geteuid() == 0 else {
                fputs("错误：--recover 需要管理员权限执行。\n", stderr)
                return 1
            }
            let summary = SystemNetworkManager.emergencyRecover()
            print(summary)
            return 0

        case "--daemonize":
            guard geteuid() == 0 else {
                fputs("错误：需要管理员权限以建立 utun 与 pf 防泄露规则。\n", stderr)
                return 1
            }
            guard let configPath = parseConfigArg(args) else {
                fputs("错误：缺少 --config 参数。\n", stderr)
                return 2
            }
            return runDaemonize(configPath: configPath)

        case "--serve":
            guard geteuid() == 0 else {
                fputs("错误：--serve 需要管理员权限执行。\n", stderr)
                return 1
            }
            guard let configPath = parseConfigArg(args) else {
                fputs("错误：缺少 --config 参数。\n", stderr)
                return 2
            }
            return runServe(configPath: configPath)

        default:
            fputs("未知参数：\(args[1])\n", stderr)
            return 2
        }
    }

    private static func parseConfigArg(_ args: [String]) -> String? {
        guard let idx = args.firstIndex(of: "--config"), idx + 1 < args.count else {
            return nil
        }
        return args[idx + 1]
    }

    /// 通过 `Process`（底层 `posix_spawn`，规避 `fork()` 多线程未定义行为）拉起独立 `--serve` 子进程，
    /// 同步等待其写入就绪文件后立即退出，使上层 `osascript` 迅速返回结果给主应用。
    private static func runDaemonize(configPath: String) -> Int32 {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: configPath))
            let config = try JSONDecoder().decode(HelperLaunchConfig.self, from: data)
            try config.validate()

            try? FileManager.default.removeItem(atPath: config.readyFilePath)

            let selfExec = resolveSelfExecutablePath()
            let child = Process()
            child.executableURL = URL(fileURLWithPath: selfExec)
            child.arguments = ["--serve", "--config", configPath]
            child.standardInput = FileHandle.nullDevice
            child.standardOutput = FileHandle.nullDevice
            child.standardError = FileHandle.nullDevice
            try child.run()

            let deadline = Date().addingTimeInterval(12.0)
            while Date() < deadline {
                if FileManager.default.fileExists(atPath: config.readyFilePath),
                   let readyData = try? Data(contentsOf: URL(fileURLWithPath: config.readyFilePath)),
                   let payload = try? JSONDecoder().decode(HelperReadyPayload.self, from: readyData) {
                    if let text = String(data: readyData, encoding: .utf8) {
                        print(text)
                    }
                    return payload.ok ? 0 : 1
                }
                if !child.isRunning {
                    break
                }
                usleep(80_000)
            }

            if child.isRunning {
                child.terminate()
            }
            fputs("错误：隧道守护进程启动超时，请检查 hev-socks5-tunnel 与系统网络状态。\n", stderr)
            return 1
        } catch {
            fputs("错误：\(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    private static func runServe(configPath: String) -> Int32 {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: configPath))
            let config = try JSONDecoder().decode(HelperLaunchConfig.self, from: data)
            // 读取完毕立即销毁临时启动配置文件
            try? FileManager.default.removeItem(atPath: configPath)
            let daemon = TunnelSessionDaemon(config: config)
            return daemon.run()
        } catch {
            fputs("错误：\(error.localizedDescription)\n", stderr)
            return 1
        }
    }

    private static func resolveSelfExecutablePath() -> String {
        if let url = Bundle.main.executableURL {
            return url.resolvingSymlinksInPath().path
        }
        return URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
    }
}

exit(HelperEntry.main())
