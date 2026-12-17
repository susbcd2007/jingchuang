import SwiftUI
import AppKit
import Darwin

/// 管理应用退出生命周期，确保关闭「净窗」时自动停止全部隔离进程并撤销 `pf` 锚点与虚拟 DNS。
@MainActor
final class JingAppDelegate: NSObject, NSApplicationDelegate {
    weak var appState: AppState?

    func applicationWillFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
    }

    func applicationWillTerminate(_ notification: Notification) {
        appState?.cleanupOnApplicationTerminate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // 允许关闭主窗口后继续在顶部菜单栏常驻守护全机隧道
        false
    }
}

@main
struct JingChuangMacApp: App {
    @NSApplicationDelegateAdaptor(JingAppDelegate.self) private var appDelegate
    @State private var appState: AppState

    init() {
        signal(SIGPIPE, SIG_IGN)
        _appState = State(initialValue: AppState())
    }

    var body: some Scene {
        WindowGroup("净窗 · JingChuang", id: "main") {
            MainShellView(appState: appState)
                .frame(minWidth: 960, minHeight: 660)
                .onAppear {
                    appDelegate.appState = appState
                    appState.refreshPhysicalNetwork()
                }
        }
        .defaultSize(width: 1080, height: 740)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("防护操作") {
                Button(appState.tunnel.isActiveOrTripped ? "关闭全机防泄露隧道" : "开启全机防泄露隧道") {
                    Task { await appState.toggleSystemTunnel() }
                }
                .keyboardShortcut("t", modifiers: [.command, .shift])

                Button("执行本机离线自检") {
                    appState.runSelfCheck()
                }
                .keyboardShortcut("k", modifiers: [.command, .shift])

                Button("执行实机出口核验") {
                    Task { await appState.runExitAudit() }
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])

                Divider()

                Button("紧急停止全部隔离会话与隧道") {
                    Task { await appState.emergencyStopAll() }
                }
            }
        }

        MenuBarExtra {
            MenuBarView(appState: appState)
        } label: {
            Label("净窗", systemImage: appState.menuBarIconName)
        }
        .menuBarExtraStyle(.window)
    }
}
